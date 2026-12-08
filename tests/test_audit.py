import json
import os
import subprocess
import sys

from sentinel import audit


def test_self_test_passes():
    ok, lines = audit.self_test()
    assert ok, "\n".join(lines)


def _populate(env):
    broker, a, _, log = env
    a["finance"].call("get_expenses", {"quarter": "Q3"})
    a["support"].call("get_payroll", {"month": "m"})
    a["hr"].call("list_employees", {"department": "Engineering"})
    return log


def test_clean_log_verifies(env):
    log = _populate(env)
    assert audit.verify(str(log))[0]


def test_detects_modification(env):
    log = _populate(env)
    lines = open(log).read().splitlines()
    rec = json.loads(lines[1]); rec["decision"] = "ALLOW"
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    open(log, "w").write("\n".join(lines) + "\n")
    ok, msg = audit.verify(str(log))
    assert not ok and "hash mismatch" in msg


def test_detects_deletion_insertion_reorder_truncation(env):
    log = _populate(env)
    orig, head = open(log).read().splitlines(), open(str(log) + ".head").read()
    def check(lines, keep_head=True):
        open(log, "w").write("\n".join(lines) + "\n")
        open(str(log) + ".head", "w").write(head)
        assert not audit.verify(str(log))[0]
    check(orig[:1] + orig[2:])
    check(orig[:2] + [orig[0]] + orig[2:])
    check([orig[1], orig[0]] + orig[2:])
    check(orig[:-1])


def test_hmac_key_blocks_full_rewrite(tmp_path):
    p = str(tmp_path / "k.jsonl")
    log = audit.AuditLog(p, key="k1")
    log.append({"event": "a"})
    assert audit.verify(p, key="k1")[0]
    assert not audit.verify(p, key="wrong")[0]


def test_cli_verify_exit_codes(env, tmp_path):
    log = _populate(env)
    run = lambda *a: subprocess.run([sys.executable, "-m", "sentinel.cli", *a], capture_output=True, text=True)
    assert run("audit", "verify", str(log)).returncode == 0
    open(log, "a").write("junk\n")
    r = run("audit", "verify", str(log))
    assert r.returncode == 1 and "TAMPERING" in r.stdout
    assert run("audit", "test").returncode == 0
