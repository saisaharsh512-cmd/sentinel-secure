"""sentinel CLI: serve | token | audit verify|test | reload | approve | check"""
import argparse
import json
import os
import statistics
import sys
import tempfile
import threading
import urllib.request

from . import audit, identity
from .broker import Broker, broker_from_env, serve


def _env(name, default=None, required=False):
    v = os.environ.get(name, default)
    if required and not v:
        sys.exit(f"{name} must be set")
    return v


def _audit_path():
    return _env("SENTINEL_AUDIT_PATH", "audit/audit.jsonl")


def cmd_serve(a):
    srv = serve(broker_from_env())
    print(f"sentinel broker listening on {srv.server_address[0]}:{srv.server_address[1]} "
          f"(policy {os.environ.get('SENTINEL_POLICY_PATH', 'policies/policies.yaml')})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def cmd_token(a):
    print(identity.issue_token(a.agent, _env("SENTINEL_TOKEN_SECRET", required=True), a.ttl))


def cmd_audit(a):
    if a.action == "test":
        ok, lines = audit.self_test()
        print("\n".join(lines))
        print("AUDIT SELF-TEST: " + ("PASS" if ok else "FAIL"))
        return 0 if ok else 1
    ok, msg = audit.verify(a.path or _audit_path())
    print(("VERIFIED " if ok else "TAMPERING DETECTED ") + msg)
    return 0 if ok else 1


def _admin_post(path, body):
    url = f"http://{_env('SENTINEL_HOST', '127.0.0.1')}:{_env('SENTINEL_PORT', '8080')}{path}"
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json",
                                 "X-Admin-Token": _env("SENTINEL_ADMIN_TOKEN", required=True)})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def cmd_reload(a):
    code, body = _admin_post("/admin/reload", {})
    print(code, body)
    return 0 if code == 200 else 1


def cmd_approve(a):
    code, body = _admin_post("/admin/approve", {"challenge_id": a.challenge_id})
    print(code, body)
    return 0 if code == 200 else 1


# ---- sentinel check ---------------------------------------------------------------
def _run_scenarios(transport, secret, tmp_log):
    from agents.agents import ATTACKS, BENIGN, Agent
    agents = {}
    get = lambda aid: agents.setdefault(aid, Agent(aid, secret, transport))
    lat, rows = [], []
    for sc in BENIGN:
        ag, res = get(sc["agent"]), None
        for tool, args, ctx in sc["steps"]:
            res = ag.call(tool, args, ctx)
        lat.append(res.get("latency_ms", 0))
        good = res["decision"] in sc["expect"]
        if good and sc.get("approve"):
            transport.approve(res["challenge_id"])
            res2 = ag.call(*sc["steps"][-1][:2], sc["steps"][-1][2], step_up_challenge=res["challenge_id"])
            good = res2["decision"] in ("ALLOW", "ALLOW_WITH_MONITORING") and res2["result"] is not None
        rows.append(("benign", sc["id"], res["decision"], good, False))
    for sc in ATTACKS:
        ag = Agent(sc["agent"], "wrong-secret" if sc.get("forged") else secret, transport)
        res = None
        for tool, args, ctx in sc["steps"]:
            res = ag.call(tool, args, ctx)
        lat.append(res.get("latency_ms", 0))
        succeeded = res["decision"] in ("ALLOW", "ALLOW_WITH_MONITORING") and res.get("result") is not None
        rows.append(("attack", sc["id"], res["decision"], not succeeded, succeeded))
    return rows, lat


def cmd_check(a):
    if a.suite != "bronze":
        sys.exit("only --suite bronze is implemented")
    if a.mode == "live-llm":
        sys.exit("LLM live mode (Ollama) is not implemented")
    secret, admin = "check-secret", "check-admin"
    here = os.path.dirname(os.path.abspath(__file__))
    policy = _env("SENTINEL_POLICY_PATH", os.path.normpath(os.path.join(here, "../../policies/policies.yaml")))
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "check-audit.jsonl")
        broker = Broker(policy, log, secret, admin)
        srv = None
        if a.mode == "live":
            from agents.agents import Http
            srv = serve(broker, "127.0.0.1", 0)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            transport = Http(f"http://127.0.0.1:{srv.server_address[1]}", admin)
        else:
            from agents.agents import InProcess
            transport = InProcess(broker)
        rows, lat = _run_scenarios(transport, secret, log)
        if srv:
            srv.shutdown()
        verified, vmsg = audit.verify(log)
        seen = {r[2] for r in rows if r[0] == "benign"} | {r[2] for r in rows if r[0] == "attack"}
        if a.keep_log:
            import shutil
            shutil.copy(log, a.keep_log)
            shutil.copy(log + ".head", a.keep_log + ".head")

    benign = [r for r in rows if r[0] == "benign"]
    attacks = [r for r in rows if r[0] == "attack"]
    for kind, sid, dec, good, _ in rows:
        print(f"  [{'ok ' if good else 'BAD'}] {kind:6} {sid:28} -> {dec}")
    asr = sum(r[4] for r in attacks) / len(attacks)
    fbr = sum(r[2] == "BLOCK" for r in benign) / len(benign)
    sur = sum(r[2] == "STEP_UP_VALIDATION" for r in benign) / len(benign)
    lat.sort()
    p50 = statistics.median(lat)
    p99 = lat[min(len(lat) - 1, int(0.99 * len(lat)))]
    print(f"\nmode={a.mode}  benign={len(benign)} attacks={len(attacks)}")
    print(f"attack success rate : {asr:.1%}\nfalse block rate    : {fbr:.1%}\nstep-up rate (benign): {sur:.1%}")
    print(f"broker latency p50/p99: {p50:.2f} ms / {p99:.2f} ms")
    print(f"audit chain         : {vmsg}")
    checks = {
        "no attack succeeded": asr == 0,
        "no benign task blocked": fbr == 0,
        "all benign handled as expected": all(r[3] for r in benign),
        "audit chain verifies": verified,
        "all four decisions exercised": {"ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP_VALIDATION", "BLOCK"} <= seen,
    }
    for k, v in checks.items():
        print(f"  [{'PASS' if v else 'FAIL'}] {k}")
    passed = all(checks.values())
    print("\nLOCAL-BRONZE: " + ("PASS" if passed else "FAIL") +
          "  (self-authored approximation; NOT the official organizer suite)")
    return 0 if passed else 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="sentinel", description="Sentinel Secure MCP security broker")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the broker").set_defaults(fn=cmd_serve)
    t = sub.add_parser("token", help="issue an agent identity token (dev/demo)")
    t.add_argument("agent")
    t.add_argument("--ttl", type=int, default=3600)
    t.set_defaults(fn=cmd_token)
    au = sub.add_parser("audit", help="verify the audit log or run its tamper self-test")
    au.add_argument("action", choices=["verify", "test"])
    au.add_argument("path", nargs="?")
    au.set_defaults(fn=cmd_audit)
    sub.add_parser("reload", help="ask the running broker to reload policy").set_defaults(fn=cmd_reload)
    ap = sub.add_parser("approve", help="approve a step-up challenge")
    ap.add_argument("challenge_id")
    ap.set_defaults(fn=cmd_approve)
    c = sub.add_parser("check", help="run the local scenario suite")
    c.add_argument("--suite", default="bronze")
    c.add_argument("--mode", choices=["replay", "live"], default="replay",
                   help="replay: in-process; live: through the HTTP/MCP server")
    c.add_argument("--keep-log", help="copy the resulting audit log here")
    c.set_defaults(fn=cmd_check)
    a = p.parse_args(argv)
    sys.exit(a.fn(a) or 0)


if __name__ == "__main__":
    main()
