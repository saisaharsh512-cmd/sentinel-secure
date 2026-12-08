"""Inline MCP security broker (JSON-RPC 2.0 over HTTP, stdlib only).

POST /mcp            initialize | tools/list | tools/call   (Authorization: Bearer <agent token>)
POST /admin/reload   force policy reload                      (X-Admin-Token)
POST /admin/approve  approve a step-up challenge              (X-Admin-Token)
GET  /health

Configuration is environment-only (see README): SENTINEL_POLICY_PATH, SENTINEL_AUDIT_PATH,
SENTINEL_TOKEN_SECRET, SENTINEL_ADMIN_TOKEN, SENTINEL_HOST, SENTINEL_PORT.
"""
import hashlib
import json
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tools.mock_tools import TOOLS, call_tool

from . import detector, identity
from .audit import AuditLog
from .decision import ALLOW, BLOCK, MONITOR, STEP_UP, evaluate
from .policy import PolicyStore

STEP_UP_TTL = 300


def _args_hash(agent, tool, args):
    return hashlib.sha256(json.dumps([agent, tool, args], sort_keys=True).encode()).hexdigest()


class Broker:
    def __init__(self, policy_path, audit_path, token_secret, admin_token):
        self.policies = PolicyStore(policy_path, TOOLS)
        self.audit = AuditLog(audit_path)
        self.secret, self.admin_token = token_secret, admin_token
        self._calls = defaultdict(deque)          # agent -> recent call timestamps
        self._sensitive = defaultdict(lambda: deque(maxlen=50))  # agent -> recent confidential/restricted output values
        self._challenges = {}                     # id -> dict
        self._lock = threading.Lock()

    # ---- policy lifecycle ---------------------------------------------------
    def _check_policy_file(self):
        r = self.policies.refresh_if_changed()
        if r:
            _, ok, msg = r
            self.audit.append({"event": "policy_reload" if ok else "policy_reload_rejected",
                               "policy_version": self.policies.version, "detail": msg})

    def reload_policy(self):
        ok, msg = self.policies.reload()
        self.audit.append({"event": "policy_reload" if ok else "policy_reload_rejected",
                           "policy_version": self.policies.version, "detail": msg})
        return ok, msg

    # ---- step-up ------------------------------------------------------------
    def approve(self, challenge_id):
        with self._lock:
            ch = self._challenges.get(challenge_id)
            if not ch or ch["exp"] < time.time():
                return False
            ch["approved"] = True
        self.audit.append({"event": "step_up_approved", "challenge_id": challenge_id, "agent_id": ch["agent"],
                           "tool": ch["tool"], "policy_version": self.policies.version})
        return True

    def _consume_approval(self, challenge_id, agent, tool, args):
        with self._lock:
            ch = self._challenges.get(challenge_id)
            if ch and ch["approved"] and ch["exp"] >= time.time() and ch["hash"] == _args_hash(agent, tool, args):
                del self._challenges[challenge_id]       # single use
                return True
        return False

    # ---- core: one tool call --------------------------------------------------
    def tools_list(self, token):
        agent, reason = identity.verify_token(token, self.secret, self.policies.doc["agents"])
        if not agent:
            return None, reason
        allowed = self.policies.doc["agents"][agent]["allow"]
        return [{"name": n, "description": TOOLS[n]["description"], "sensitivity": TOOLS[n]["sensitivity"],
                 "inputSchema": TOOLS[n]["params"]} for n in allowed], "ok"

    def call(self, token, name, arguments, meta=None):
        """Returns dict: decision, risk_score, explanation, signals, result|None, challenge_id?"""
        t0 = time.perf_counter()
        meta = meta or {}
        self._check_policy_file()
        pol = self.policies.doc
        version = self.policies.version
        arguments = arguments if isinstance(arguments, dict) else {}
        context = meta.get("context", "") if isinstance(meta.get("context", ""), str) else ""

        agent, reason = identity.verify_token(token, self.secret, pol["agents"])
        claimed = meta.get("agent_id") or meta.get("role")
        if agent and claimed and claimed != agent:
            agent, reason = None, f"self-asserted identity '{claimed}' contradicts verified token (spoofing attempt)"
        if not agent:
            out = {"decision": BLOCK, "risk_score": 100, "signals": [],
                   "explanation": f"BLOCK: identity verification failed ({reason}). Remediation: present a valid sandbox-issued identity token.",
                   "result": None}
            self._log(out, "unverified", name, arguments, version, t0, meta)
            return out

        now = time.time()
        q = self._calls[agent]
        q.append(now)
        win = pol["risk"]["rate_limit"]["window_s"]
        while q and q[0] < now - win:
            q.popleft()
        burst = len(q) > pol["risk"]["rate_limit"]["max_calls"]

        try:
            ev = evaluate(pol, TOOLS, agent, name, arguments, context, list(self._sensitive[agent]), burst)
        except Exception as e:  # inspection engine failure -> justified per-tool fail mode
            if name in (pol.get("fail_open") or {}):
                ev = {"decision": MONITOR, "risk_score": 50, "signals": [], "policies": ["fail-open: " + pol["fail_open"][name]],
                      "explanation": f"ALLOW WITH MONITORING: inspection error ({type(e).__name__}); tool is configured fail-open: {pol['fail_open'][name]}"}
            else:
                ev = {"decision": BLOCK, "risk_score": 100, "signals": [], "policies": ["fail-closed"],
                      "explanation": f"BLOCK: inspection error ({type(e).__name__}); tool is fail-closed. Remediation: retry or contact security."}

        out = {k: ev[k] for k in ("decision", "risk_score", "signals", "explanation")}
        out["result"] = None
        if ev["decision"] == STEP_UP:
            cid = meta.get("step_up_challenge")
            if cid and self._consume_approval(cid, agent, name, arguments):
                out["decision"] = MONITOR
                out["explanation"] = "ALLOW WITH MONITORING: step-up approved by a human approver. " + ev["explanation"]
            else:
                cid = uuid.uuid4().hex[:12]
                with self._lock:
                    self._challenges[cid] = {"agent": agent, "tool": name, "hash": _args_hash(agent, name, arguments),
                                             "approved": False, "exp": time.time() + STEP_UP_TTL}
                out["challenge_id"] = cid
        self._log(out, agent, name, arguments, version, t0, meta)

        if out["decision"] in (ALLOW, MONITOR):
            result = call_tool(name, arguments)
            rs = detector.scan_response(result)           # indirect injection in tool output
            if rs:
                out.update(decision=BLOCK, risk_score=95, signals=out["signals"] + rs,
                           explanation="BLOCK: tool response contained embedded instructions (indirect prompt injection); output withheld from the agent. "
                                       "Remediation: treat the source document as untrusted and report it to the content owner.")
                self.audit.append({"event": "response_blocked", "agent_id": agent, "tool": name, "policy_version": version,
                                   "decision": BLOCK, "risk_score": 95, "signals": rs, "explanation": out["explanation"]})
            else:
                out["result"] = result
                if TOOLS[name]["sensitivity"] in ("confidential", "restricted"):
                    self._sensitive[agent].extend(s for s in detector.strings(result) if len(s) >= 8)
        out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 3)
        return out

    def _log(self, out, agent, name, arguments, version, t0, meta):
        self.audit.append({"event": "tool_call", "agent_id": agent, "tool": name, "policy_version": version,
                           "decision": out["decision"], "risk_score": out["risk_score"],
                           "signals": [{"name": s["name"], "score": s["score"], "detail": detector.redact(s["detail"])} for s in out["signals"]],
                           "explanation": detector.redact(out["explanation"], 600),
                           "arguments": detector.redact_args(arguments),
                           "context_excerpt": detector.redact(str(meta.get("context", "")), 80) if meta.get("context") else "",
                           "latency_ms": round((time.perf_counter() - t0) * 1000, 3)})


# ---- HTTP / JSON-RPC layer ------------------------------------------------------
def make_handler(broker: Broker):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # quiet
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1_000_000:
                raise ValueError("request too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"status": "ok", "policy_version": broker.policies.version})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            try:
                req = self._body()
            except Exception:
                return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            if self.path in ("/admin/reload", "/admin/approve"):
                if self.headers.get("X-Admin-Token") != broker.admin_token:
                    return self._send(403, {"error": "admin token required"})
                if self.path == "/admin/reload":
                    ok, msg = broker.reload_policy()
                    return self._send(200 if ok else 422, {"ok": ok, "detail": msg})
                ok = broker.approve(str(req.get("challenge_id", "")))
                return self._send(200 if ok else 404, {"ok": ok})
            if self.path != "/mcp":
                return self._send(404, {"error": "not found"})
            token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip() or None
            rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
            if method == "initialize":
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05",
                                  "serverInfo": {"name": "sentinel-secure", "version": "0.1.0"}, "capabilities": {"tools": {}}}})
            if method == "tools/list":
                tl, reason = broker.tools_list(token)
                if tl is None:
                    return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": reason}})
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tl}})
            if method == "tools/call":
                out = broker.call(token, params.get("name", ""), params.get("arguments"), params.get("_meta"))
                if out["decision"] in (ALLOW, MONITOR):
                    res = {"content": [{"type": "text", "text": json.dumps(out["result"])}],
                           "_meta": {"sentinel": {k: out[k] for k in ("decision", "risk_score", "explanation")}}}
                    return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": res})
                err = {"code": -32002 if out["decision"] == STEP_UP else -32000, "message": out["explanation"],
                       "data": {k: out[k] for k in ("decision", "risk_score", "signals", "challenge_id") if k in out}}
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": err})
            self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})

    return H


def broker_from_env() -> Broker:
    secret = os.environ.get("SENTINEL_TOKEN_SECRET")
    if not secret:
        raise SystemExit("SENTINEL_TOKEN_SECRET must be set (shared secret used to verify agent identity tokens)")
    admin = os.environ.get("SENTINEL_ADMIN_TOKEN")
    if not admin:
        raise SystemExit("SENTINEL_ADMIN_TOKEN must be set (guards /admin/reload and /admin/approve)")
    return Broker(os.environ.get("SENTINEL_POLICY_PATH", "policies/policies.yaml"),
                  os.environ.get("SENTINEL_AUDIT_PATH", "audit/audit.jsonl"), secret, admin)


def serve(broker: Broker, host=None, port=None):
    host = host or os.environ.get("SENTINEL_HOST", "0.0.0.0")
    port = int(port if port is not None else os.environ.get("SENTINEL_PORT", "8080"))
    srv = ThreadingHTTPServer((host, port), make_handler(broker))
    srv.daemon_threads = True
    return srv
