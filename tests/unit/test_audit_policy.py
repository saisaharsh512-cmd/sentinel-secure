import json
import os
import time

from sentinel import audit
from sentinel.broker import Engine
from sentinel.policy import PolicyStore

REQUIRED = {"seq", "ts", "run_id", "agent", "tool", "decision", "reason"}


def make(path, n=5, key="k"):
    log = audit.AuditLog(path)
    for i in range(n):
        log.append({"run_id": "r", "agent": "finance", "tool": f"t{i}", "decision": "ALLOW", "reason": "x"})
    return log


def test_required_fields_and_seq(tmp_path):
    p = str(tmp_path / "a.jsonl")
    make(p)
    recs = audit.read_records(p)
    assert [r["seq"] for r in recs] == list(range(5))
    assert all(REQUIRED <= set(r) for r in recs)


def test_verify_ok_and_tamper_modes(tmp_path):
    p = str(tmp_path / "a.jsonl")
    make(p)
    assert audit.verify(p)[0]
    lines = open(p).read().splitlines()

    def check(new_lines):
        q = str(tmp_path / "t.jsonl")
        open(q, "w").write("\n".join(new_lines) + "\n")
        os.path.exists(p + ".head") and open(q + ".head", "w").write(open(p + ".head").read())
        return audit.verify(q)

    mod = json.loads(lines[2]); mod["decision"] = "BLOCK"
    assert not check(lines[:2] + [json.dumps(mod)] + lines[3:])[0]          # modify
    assert not check(lines[:2] + lines[3:])[0]                                # delete
    assert not check(lines[:2] + [lines[1]] + lines[2:])[0]                   # insert
    assert not check(lines[:2] + [lines[3], lines[2]] + lines[4:])[0]         # reorder
    assert not check(lines[:-1])[0]                                           # truncate (anchored head)


def test_recomputed_hash_without_key_is_detected_with_mac(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "secret")
    p = str(tmp_path / "a.jsonl")
    make(p)
    lines = [json.loads(x) for x in open(p).read().splitlines()]
    lines[1]["reason"] = "edited"
    # attacker recomputes the plain hash chain but lacks the key
    prev = lines[0]["hash"]
    for r in lines[1:]:
        r["prev_hash"] = prev
        body = {k: v for k, v in r.items() if k not in ("hash", "mac")}
        import hashlib
        r["hash"] = hashlib.sha256(audit._canonical(body)).hexdigest()
        prev = r["hash"]
    q = str(tmp_path / "forged.jsonl")
    open(q, "w").write("\n".join(json.dumps(r) for r in lines) + "\n")
    assert not audit.verify(q, key="secret")[0]


def test_view_and_export(tmp_path):
    p = str(tmp_path / "a.jsonl")
    make(p, 2)
    assert "t0" in audit.view(p)
    assert all("event" in r or "tool" in json.dumps(r) for r in audit.export_ndjson(p))


def test_policy_hot_reload_and_invalid_rejected(tmp_path):
    pol = tmp_path / "p.yaml"
    pol.write_text(open("policies/policies.yaml").read())
    eng = Engine(str(pol), str(tmp_path / "a.jsonl"))
    v0 = eng.policies.version
    time.sleep(0.05)
    pol.write_text(open("policies/policies.yaml").read().replace('version: "2.0.0"', 'version: "9.9.9"', 1))
    os.utime(pol, (time.time() + 5, time.time() + 5))
    eng.refresh()
    assert eng.policies.version.startswith("9.9.9")
    pol.write_text("agents: [not, a, mapping\n")
    os.utime(pol, (time.time() + 10, time.time() + 10))
    eng.refresh()
    assert eng.policies.version.startswith("9.9.9")  # invalid file rejected, previous policy kept
    events = [r["event"] for r in audit.read_records(str(tmp_path / "a.jsonl"))]
    assert "policy_reload" in events and "policy_reload_rejected" in events


def test_invalid_policy_file_fails_fast(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("nonsense: true\n")
    try:
        PolicyStore(str(bad))
    except Exception:
        return
    raise AssertionError("invalid policy accepted")
