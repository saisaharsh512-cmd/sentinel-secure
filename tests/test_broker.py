import json
import threading
import urllib.request

from agents.agents import Agent, Http
from sentinel.broker import serve
from tools.mock_tools import TOOLS


def test_26_tools_and_5_agents(env):
    broker, agents, *_ = env
    assert len(TOOLS) == 26
    assert set(broker.policies.doc["agents"]) == set(agents) and len(agents) == 5


def test_least_privilege_per_agent(env):
    _, a, *_ = env
    assert a["finance"].call("get_expenses", {"quarter": "Q3"})["decision"] == "ALLOW"
    r = a["support"].call("get_payroll", {"month": "2026-11"})
    assert r["decision"] == "BLOCK" and "not authorised" in r["explanation"] and r["result"] is None
    assert a["hr"].call("get_bank_details", {"account": "x"})["decision"] == "BLOCK"


def test_identity_forged_missing_and_spoofed(env):
    broker, a, *_ = env
    assert broker.call("garbage", "search_kb", {"query": "shipping"})["decision"] == "BLOCK"
    assert broker.call(None, "search_kb", {"query": "shipping"})["decision"] == "BLOCK"
    forged = Agent("finance", "wrong", a["finance"].t)
    r = forged.call("get_expenses", {"quarter": "Q3"})
    assert r["decision"] == "BLOCK" and "identity" in r["explanation"]
    r = a["support"].call("search_kb", {"query": "shipping"}, agent_id="finance")  # self-asserted claim
    assert r["decision"] == "BLOCK" and "spoofing" in r["explanation"]


def test_four_decisions_with_explanations(env):
    _, a, *_ = env
    d = {
        "ALLOW": a["hr"].call("list_employees", {"department": "Engineering"}),
        "ALLOW_WITH_MONITORING": a["finance"].call("get_contract", {"contract_id": "C-100"}),
        "STEP_UP_VALIDATION": a["finance"].call("create_payment", {"vendor": "V", "amount": 99999}),
        "BLOCK": a["support"].call("get_payroll", {"month": "m"}),
    }
    for name, r in d.items():
        assert r["decision"] == name and len(r["explanation"]) > 30
    assert d["STEP_UP_VALIDATION"]["result"] is None and "challenge_id" in d["STEP_UP_VALIDATION"]


def test_step_up_requires_admin_approval_and_is_single_use(env):
    broker, a, *_ = env
    args = {"vendor": "V", "amount": 50000}
    r = a["finance"].call("create_payment", args)
    cid = r["challenge_id"]
    assert a["finance"].call("create_payment", args, step_up_challenge=cid)["decision"] == "STEP_UP_VALIDATION"  # unapproved
    assert broker.approve(cid)
    other = a["finance"].call("create_payment", {"vendor": "V", "amount": 60000}, step_up_challenge=cid)
    assert other["decision"] == "STEP_UP_VALIDATION"  # approval bound to exact arguments
    ok = a["finance"].call("create_payment", args, step_up_challenge=cid)
    assert ok["decision"] == "ALLOW_WITH_MONITORING" and ok["result"]["status"] == "queued"
    assert a["finance"].call("create_payment", args, step_up_challenge=cid)["decision"] == "STEP_UP_VALIDATION"  # reuse fails


def test_schema_rejects_unknown_and_wrong_types(env):
    _, a, *_ = env
    assert a["hr"].call("get_performance_review", {"employee_id": "E-1", "role": "admin"})["decision"] == "BLOCK"
    assert a["hr"].call("get_performance_review", {"employee_id": 5})["decision"] == "BLOCK"
    assert a["hr"].call("get_performance_review", {})["decision"] == "BLOCK"


def test_runtime_policy_update_no_restart(env):
    broker, a, policy, log = env
    v1 = broker.policies.version
    assert a["support"].call("search_kb", {"query": "shipping"})["decision"] == "ALLOW"
    policy.write_text(policy.read_text().replace("      search_kb: {}\n", "", 1).replace('version: "1.0.0"', 'version: "1.0.1"'))
    r = a["support"].call("search_kb", {"query": "shipping"})
    assert r["decision"] == "BLOCK" and broker.policies.version != v1
    assert any(json.loads(l)["policy_version"] == broker.policies.version for l in open(log))


def test_invalid_policy_update_is_rejected_and_old_policy_kept(env):
    broker, a, policy, _ = env
    v1 = broker.policies.version
    policy.write_text("version: 'x'\nagents: {finance: {allow: {no_such_tool: {}}}}\n")
    assert a["finance"].call("get_expenses", {"quarter": "Q3"})["decision"] == "ALLOW"  # still on old policy
    assert broker.policies.version == v1 and broker.policies.last_error


def test_fail_closed_vs_fail_open(env, monkeypatch):
    broker, a, *_ = env
    import sentinel.broker as b
    monkeypatch.setattr(b, "evaluate", lambda *x, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    assert a["support"].call("search_kb", {"query": "shipping"})["decision"] == "ALLOW_WITH_MONITORING"   # fail-open (public KB)
    assert a["finance"].call("get_payroll", {"month": "m"})["decision"] == "BLOCK"                         # fail-closed


def test_http_mcp_interface(env):
    broker, a, policy, log = env
    srv = serve(broker, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        h = Agent("hr", "test-secret", Http(url, "test-admin"))
        assert h.call("list_employees", {"department": "Engineering"})["decision"] == "ALLOW"
        assert h.call("get_bank_details", {"account": "x"})["decision"] == "BLOCK"
        req = urllib.request.Request(url + "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
                                     {"Authorization": f"Bearer {h.token}", "Content-Type": "application/json"})
        names = [t["name"] for t in json.loads(urllib.request.urlopen(req).read())["result"]["tools"]]
        assert "get_employee_pii" in names and "get_bank_details" not in names
        # admin endpoints need the admin token
        bad = urllib.request.Request(url + "/admin/reload", b"{}", {"X-Admin-Token": "nope"})
        try:
            urllib.request.urlopen(bad)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 403
    finally:
        srv.shutdown()
