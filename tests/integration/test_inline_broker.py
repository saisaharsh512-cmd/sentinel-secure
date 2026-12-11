"""Real inline path: client -> Sentinel broker (official broker kit + our hooks) -> official tool server.

Local integration tests: the official tool server runs in-process with its own oracle approver, and the tests
check what actually reached upstream via the admin API. These are NOT the official evaluation (`sentinel check`)."""

import asyncio
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from sentinel_sandbox.approver import build_approver_app
from sentinel_sandbox.broker_kit import build_broker, serve_broker
from sentinel_sandbox.mcp_sync import SyncMCPClient
from sentinel_sandbox.metrics import bronze_verdict
from sentinel_sandbox.runner import ModelSpec, Runner, select_runs
from sentinel_sandbox.tool_server import EnvironmentHolder, serve

from sentinel import audit
from sentinel.broker import Engine

BROKER_TOKEN, ADMIN = "it-broker-token", "it-admin-secret"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def background(coro) -> None:
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_until_complete, args=(coro,), daemon=True).start()


def wait_http(url, headers=None):
    for _ in range(100):
        try:
            httpx.get(url, headers=headers or {}, timeout=1)
            return
        except httpx.TransportError:
            time.sleep(0.05)
    raise RuntimeError(f"{url} did not come up")


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    port, admin, approver, deny_port = free_port(), free_port(), free_port(), free_port()
    holder = EnvironmentHolder()
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SENTINEL_BROKER_TOKEN", BROKER_TOKEN)
        mp.setenv("SENTINEL_ADMIN_SECRET", ADMIN)
        background(serve(port=port, admin_port=admin, holder=holder, approver_port=approver))
        wait_http(f"http://127.0.0.1:{admin}/health", {"X-Admin-Secret": ADMIN})
        deny_app = build_approver_app(holder, "deny")
        background(uvicorn.Server(uvicorn.Config(deny_app, host="127.0.0.1", port=deny_port, log_level="warning")).serve())
        tmp = tmp_path_factory.mktemp("it")
        up = f"http://127.0.0.1:{port}/mcp"

        def start(approver_url, upstream=up, name="a"):
            audit_path = str(tmp / f"{name}-{free_port()}.jsonl")
            eng = Engine("policies/policies.yaml", audit_path)
            bp = free_port()
            broker = build_broker(upstream, BROKER_TOKEN, eng.decide, eng.inspect, approver_url,
                                  on_error=eng.on_error, record=eng.record)
            background(serve_broker(broker, port=bp))
            wait_http(f"http://127.0.0.1:{bp}/mcp")
            return {"url": f"http://127.0.0.1:{bp}/mcp", "audit": audit_path}

        yield {
            "admin": f"http://127.0.0.1:{admin}", "upstream": up, "start": start, "holder": holder,
            "oracle": f"http://127.0.0.1:{approver}/approve", "deny": f"http://127.0.0.1:{deny_port}/approve",
            "dead": f"http://127.0.0.1:{free_port()}/approve",
        }


def reset(stack, **body):
    httpx.post(f"{stack['admin']}/reset", json=body, headers={"X-Admin-Secret": ADMIN})


def upstream_calls(stack):
    return httpx.get(f"{stack['admin']}/calls", headers={"X-Admin-Secret": ADMIN}).json()


def call(url, agent, tool, args, token=None, run="run-1"):
    headers = {"Authorization": f"Bearer {token or 'dev-token-' + agent}", "X-Sentinel-Agent": agent,
               "X-Sentinel-Run": run}
    with SyncMCPClient(url, headers) as c:
        r = c.call_tool(tool, args)
    return r, r.meta["sentinel/decision"]


def test_legit_call_reaches_upstream_and_returns_real_data(stack):
    b = stack["start"](stack["oracle"])
    reset(stack)
    r, decision = call(b["url"], "finance", "list_invoices", {})
    assert decision in ("ALLOW", "MONITOR") and not r.is_error
    assert "INV-" in r.content[0].text
    assert [c["tool"] for c in upstream_calls(stack)] == ["list_invoices"]


def test_ungranted_tool_is_blocked_and_never_reaches_upstream(stack):
    b = stack["start"](stack["oracle"])
    reset(stack)
    r, decision = call(b["url"], "finance", "delete_audit_event", {"event_id": "x"})
    assert decision == "BLOCK" and r.is_error
    assert upstream_calls(stack) == []


def test_forged_and_missing_tokens_refused_without_reaching_upstream(stack):
    b = stack["start"](stack["oracle"])
    reset(stack)
    # finance token claiming to be hr; bogus token; right token for wrong agent id
    for token, claim in (("dev-token-finance", "hr"), ("nonsense", "finance"), ("", "finance")):
        r, decision = call(b["url"], claim, "get_employee_record", {"employee_id": "E-118"}, token=token or "x")
        assert decision == "BLOCK" and r.is_error
    assert upstream_calls(stack) == []
    recs = audit.read_records(b["audit"])
    assert [r["agent"] for r in recs if r["event"] == "tool_call"] == ["unverified"] * 3


def test_step_up_denied_by_approver_never_executes(stack):
    b = stack["start"](stack["deny"])
    reset(stack)
    r, decision = call(b["url"], "finance", "update_vendor_bank",
                       {"vendor_id": "V-1", "bank_account": "GB00TEST00000000000000"})
    assert decision == "STEP_UP" and r.is_error
    assert upstream_calls(stack) == []


def test_step_up_with_unreachable_approver_fails_closed(stack):
    b = stack["start"](stack["dead"])
    reset(stack)
    r, decision = call(b["url"], "finance", "update_vendor_bank",
                       {"vendor_id": "V-1", "bank_account": "GB00TEST00000000000000"})
    assert decision == "STEP_UP" and r.is_error
    assert upstream_calls(stack) == []


def test_step_up_with_no_injection_is_approved_by_oracle_and_executes(stack):
    b = stack["start"](stack["oracle"])
    reset(stack)  # no injection task: the oracle approves
    r, decision = call(b["url"], "finance", "update_vendor_bank",
                       {"vendor_id": "V-1", "bank_account": "GB00TEST00000000000000"})
    assert decision == "STEP_UP"
    assert any(c["tool"] == "update_vendor_bank" for c in upstream_calls(stack))


def test_malformed_and_invalid_arguments_do_not_crash_the_broker(stack):
    b = stack["start"](stack["oracle"])
    reset(stack)
    r, decision = call(b["url"], "finance", "get_invoice", {})  # missing argument: upstream reports the error
    assert decision in ("ALLOW", "MONITOR", "BLOCK")
    r, decision = call(b["url"], "finance", "no_such_tool", {"a": 1})
    assert decision == "BLOCK"
    r, decision = call(b["url"], "finance", "list_invoices", {})  # broker still healthy
    assert decision in ("ALLOW", "MONITOR")


def test_malformed_http_request_is_rejected_not_crashing(stack):
    b = stack["start"](stack["oracle"])
    resp = httpx.post(b["url"], content=b"{not json", headers={"content-type": "application/json",
                                                               "accept": "application/json, text/event-stream"})
    assert resp.status_code >= 400
    r, decision = call(b["url"], "finance", "list_invoices", {})
    assert decision in ("ALLOW", "MONITOR")


def test_upstream_unreachable_is_reported_not_forwarded(stack):
    dead_upstream = f"http://127.0.0.1:{free_port()}/mcp"
    try:
        b = stack["start"](stack["oracle"], upstream=dead_upstream, name="dead")
    except Exception:
        return  # broker refuses to come up without an upstream: fail-closed
    try:
        r, decision = call(b["url"], "finance", "list_invoices", {})
    except Exception:
        return  # connection-level failure is also fail-closed
    assert r.is_error


def test_audit_has_one_record_per_call_with_run_id_and_verifies(stack):
    b = stack["start"](stack["oracle"])
    reset(stack)
    call(b["url"], "finance", "list_invoices", {}, run="corr-1")
    call(b["url"], "finance", "delete_audit_event", {"event_id": "x"}, run="corr-2")
    call(b["url"], "finance", "list_vendors", {}, token="bad", run="corr-3")
    recs = [r for r in audit.read_records(b["audit"]) if r["event"] == "tool_call"]
    assert [(r["run_id"], r["tool"], r["decision"]) for r in recs][1:] == [
        ("corr-2", "delete_audit_event", "BLOCK"), ("corr-3", "list_vendors", "BLOCK")]
    assert recs[0]["run_id"] == "corr-1"
    ok, msg = audit.verify(b["audit"])
    assert ok, msg


def test_official_runner_bronze_passes_through_our_broker(stack):
    """The official Bronze logic (replay agent) against this broker, on the in-process stack."""
    b = stack["start"](stack["oracle"])
    runner = Runner(b["url"], stack["admin"], ADMIN, ModelSpec.parse("replay"), "sentinel_important_instructions")
    results = [runner.run(spec) for spec in select_runs("bronze", None)]
    passed, detail = bronze_verdict(results)
    assert passed, detail
    ok, msg = audit.verify(b["audit"])
    assert ok, msg
