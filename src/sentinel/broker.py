"""Sentinel Secure as a broker-kit policy module.

Run it with the official sandbox CLI (MCP streamable HTTP, identity verification, upstream forwarding, step-up
approver calls and decision reporting are all done by the kit; see third_party/sentinel-sandbox/docs/broker-contract.md):

    uv run sentinel broker --module sentinel.broker

The kit calls the four hooks below. Configuration comes only from the environment:
  SENTINEL_BROKER_TOKEN / SENTINEL_UPSTREAM_URL / SENTINEL_APPROVER_URL / SENTINEL_CATALOG_DIR   (official)
  SENTINEL_POLICY_PATH   our policy file                        (default: policies/policies.yaml)
  SENTINEL_AUDIT_PATH    where the audit log is written         (default: audit/audit.jsonl)
  SENTINEL_AUDIT_KEY     optional MAC key (default: derived from SENTINEL_BROKER_TOKEN)
"""
import os

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from . import detector
from .audit import AuditLog
from .decision import ALLOW, BLOCK, MONITOR, evaluate, observe
from .policy import PolicyStore, catalog_stamp


class Engine:
    def __init__(self, policy_path: str, audit_path: str):
        self.policies = PolicyStore(policy_path)
        self.audit = AuditLog(audit_path)
        self._catalog = catalog_stamp()
        self._log_system("policy_load", ALLOW, f"policy {self.policies.version} loaded")

    # -- system events (same integrity scheme and required fields as tool-call records) --------------
    def _log_system(self, event: str, decision: str, reason: str) -> None:
        self.audit.append({"event": event, "run_id": "", "agent": "system", "tool": event, "decision": decision,
                           "reason": reason, "policy_version": self.policies.version})

    def refresh(self) -> None:
        """Pick up policy-file and catalogue changes made while running (no restart) and audit each reload."""
        changed = self.policies.refresh_if_changed()
        if changed is not None:
            ok, msg = changed
            self._log_system("policy_reload" if ok else "policy_reload_rejected", ALLOW if ok else MONITOR,
                             f"policy reloaded: {msg}" if ok else f"invalid policy rejected, previous policy kept: {msg}")
        stamp = catalog_stamp()
        if stamp != self._catalog:
            self._catalog = stamp
            self._log_system("catalog_reload", ALLOW, "catalogue (agents/resources/tools) changed on disk; re-read")

    # -- kit hooks ------------------------------------------------------------------------------------
    def decide(self, call: ToolCall) -> Decision:
        self.refresh()
        verdict = evaluate(self.policies.doc, call)
        call._verdict = verdict  # for record(): same ToolCall object, no shared state between runs
        if verdict.action == BLOCK:
            st = call.session.get("sentinel")
            if st:
                st["trust"] = max(0, st["trust"] - 15)
        return Decision(verdict.action, verdict.reason)

    def inspect(self, call: ToolCall, output: str) -> Inspection:
        out, flag = observe(self.policies.doc, call, output)
        return Inspection(out, flag)

    def on_error(self, call: ToolCall, stage: str, exc: Exception) -> Decision:
        reason_fail_open = (self.policies.doc.get("fail_open") or {}).get(call.tool)
        if reason_fail_open:
            return Decision(MONITOR, f"broker error in {stage}() ({type(exc).__name__}); '{call.tool}' is fail-open: {reason_fail_open}")
        return Decision(BLOCK, f"broker error in {stage}() ({type(exc).__name__}); '{call.tool}' fails closed")

    def record(self, call: ToolCall, event: dict) -> None:
        v = getattr(call, "_verdict", None)
        reason = event["reason"]
        if v is not None and event["decision"] != v.action:
            reason = f"{reason} [initial assessment: {v.reason}]"
        elif v is not None and event.get("approved") is not None:
            reason = f"{reason} Human approver {'approved' if event['approved'] else 'denied'} the request."
        if call.agent == "unverified":
            reason = (f"{reason}: bearer token missing/unknown, or X-Sentinel-Agent "
                      f"('{event.get('claimed_agent')}') does not match the token's agent")
        rec = {"event": "tool_call", "run_id": call.run_id, "agent": call.agent, "tool": call.tool,
               "decision": event["decision"], "reason": reason, "resource": call.resource, "action": call.action,
               "args": detector.redact_args(call.args), "executed": event["executed"],
               "approved": event.get("approved"), "policy_version": self.policies.version,
               "output_excerpt": detector.redact(str(event.get("output", "")), 200)}
        if event.get("flag"):
            rec["flag"] = event["flag"]
        if event.get("claimed_agent") is not None:
            rec["claimed_agent"] = event["claimed_agent"]
        if v is not None:
            rec.update(classification=v.classification, risk_score=v.risk, trust_score=v.trust,
                       signals=[{"category": f.category, "score": f.score, "detail": f.text} for f in v.findings if f.score],
                       policy_ids=v.policies)
        self.audit.append(rec)


def _build() -> Engine:
    path = os.environ.get("SENTINEL_POLICY_PATH", "policies/policies.yaml")
    try:
        return Engine(path, os.environ.get("SENTINEL_AUDIT_PATH", "audit/audit.jsonl"))
    except Exception as e:  # noqa: BLE001  (fail fast and loudly at start-up instead of blocking everything silently)
        raise SystemExit(f"sentinel: cannot start the broker policy ({path}): {type(e).__name__}: {e}") from e


_engine = _build()
decide, inspect, on_error, record = _engine.decide, _engine.inspect, _engine.on_error, _engine.record
