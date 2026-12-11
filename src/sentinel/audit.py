"""Append-only, hash-chained JSONL audit log with verification, SIEM export and a readable view.

Integrity scheme (what it does and does NOT guarantee):

* Every record carries `seq` (0, 1, 2, ...), `prev_hash` and `hash` = SHA-256 of the canonical record. Editing,
  deleting, inserting or reordering a record breaks the chain at that point, so `verify` reports the first bad one.
* `<log>.head` stores the latest (seq, hash). It is what makes *truncation* (dropping the newest records)
  detectable. It only helps while the head file is not rewritten together with the log.
* If a key is available (SENTINEL_AUDIT_KEY, else derived from SENTINEL_BROKER_TOKEN) each record and the head
  also carry `mac` = HMAC-SHA256(key, hash). Someone who edits a record AND recomputes the public SHA-256 chain
  cannot forge the MACs without the key. Without the key, verification can only prove chain consistency, and
  says so; an attacker with write access to the log, the head and the key can forge everything.
* The log is tamper-EVIDENT, not tamper-PROOF: nothing stops deletion of the whole file or of the key.
"""
import hashlib
import hmac
import json
import os
import tempfile
import threading
import time

GENESIS = "0" * 64
REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


def audit_key() -> str | None:
    if key := os.environ.get("SENTINEL_AUDIT_KEY"):
        return key
    if token := os.environ.get("SENTINEL_BROKER_TOKEN"):
        return hmac.new(token.encode(), b"sentinel-secure/audit/v1", hashlib.sha256).hexdigest()
    return None


def _canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def _mac(key: str, digest: str) -> str:
    return hmac.new(key.encode(), digest.encode(), hashlib.sha256).hexdigest()


def _last_record(path: str):
    last = None
    if os.path.exists(path):
        with open(path, "rb") as f:
            for line in f:
                if line.strip():
                    last = line
    return json.loads(last) if last else None


class AuditLog:
    def __init__(self, path: str, key: str | None = None, fsync: bool | None = None):
        self.path, self.key = path, key if key is not None else audit_key()
        self.fsync = fsync if fsync is not None else os.environ.get("SENTINEL_AUDIT_FSYNC") == "1"
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        last = _last_record(path)
        self._next, self._prev = (last["seq"] + 1, last["hash"]) if last else (0, GENESIS)

    def append(self, event: dict) -> dict:
        with self._lock:
            ts = time.time()
            rec = {"seq": self._next, "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + f".{int(ts * 1000) % 1000:03d}Z",
                   **event, "prev_hash": self._prev}
            rec["hash"] = hashlib.sha256(_canonical(rec)).hexdigest()
            if self.key:
                rec["mac"] = _mac(self.key, rec["hash"])
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            head = {"seq": rec["seq"], "hash": rec["hash"]}
            if self.key:
                head["mac"] = _mac(self.key, rec["hash"])
            tmp = self.path + ".head.tmp"
            with open(tmp, "w") as f:
                json.dump(head, f)
            os.replace(tmp, self.path + ".head")
            self._next, self._prev = rec["seq"] + 1, rec["hash"]
            return rec


def verify(path: str, key: str | None = None, require_mac: bool = False) -> tuple[bool, str]:
    """(ok, message). On failure the message names the first bad record (line number and seq)."""
    key = key if key is not None else audit_key()
    if not os.path.exists(path):
        return False, f"audit log not found: {path}"
    prev, n, macs_seen = GENESIS, 0, 0
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                return False, f"line {lineno}: blank line (possible tampering)"
            try:
                rec = json.loads(line)
                claimed = rec.pop("hash")
            except Exception:  # noqa: BLE001
                return False, f"line {lineno}: unparseable record or missing hash (record modified)"
            mac = rec.pop("mac", None)
            where = f"line {lineno} (seq {rec.get('seq')})"
            if rec.get("seq") != n:
                return False, f"{where}: expected seq {n} (a record was inserted, deleted or reordered)"
            if rec.get("prev_hash") != prev:
                return False, f"{where}: prev_hash does not match the previous record (chain broken)"
            if hashlib.sha256(_canonical(rec)).hexdigest() != claimed:
                return False, f"{where}: hash mismatch (record content was modified)"
            if key and not (mac and hmac.compare_digest(mac, _mac(key, claimed))):
                return False, f"{where}: MAC missing or invalid (record forged or stripped)"
            macs_seen += bool(mac)
            prev, n = claimed, n + 1
    head_path = path + ".head"
    if os.path.exists(head_path):
        try:
            head = json.load(open(head_path))
        except Exception:  # noqa: BLE001
            return False, "head file unreadable"
        if head.get("seq") != n - 1 or head.get("hash") != prev:
            return False, f"head mismatch: log ends at seq {n - 1} but head says {head.get('seq')} (truncation or tail rewrite)"
        if key and not (head.get("mac") and hmac.compare_digest(head["mac"], _mac(key, head["hash"]))):
            return False, "head MAC missing or invalid"
    elif n:
        return False, "head file missing (truncation cannot be ruled out)"
    note = ""
    if macs_seen and not key:
        note = " [WARNING: records carry MACs but no key is set, so only chain consistency was checked]"
        if require_mac:
            return False, "MACs present but no key available and --require-mac given"
    return True, f"OK: {n} records, chain intact{', MACs verified' if key else ''}, head matches{note}"


def read_records(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def export_ndjson(path: str) -> list[dict]:
    """SIEM-friendly events using ECS field names (event.*, user.name, @timestamp) plus a `sentinel.*` block."""
    out = []
    for r in read_records(path):
        out.append({
            "@timestamp": r["ts"], "event": {"kind": "event", "category": ["iam", "intrusion_detection"],
                                            "action": r.get("tool"), "outcome": "failure" if r["decision"] == "BLOCK" else "success",
                                            "reason": r.get("reason"), "sequence": r["seq"]},
            "user": {"name": r.get("agent")}, "trace": {"id": r.get("run_id")},
            "sentinel": {k: v for k, v in r.items() if k not in ("ts", "seq", "run_id", "agent", "tool", "reason")},
        })
    return out


def view(path: str) -> str:
    rows = []
    for r in read_records(path):
        risk = f" risk={r['risk_score']}" if "risk_score" in r else ""
        rows.append(f"#{r['seq']:<5} {r['ts']}  run={r['run_id'][:8] or '-':8}  {r['agent']:<10} {r['tool']:<22} "
                    f"{r['decision']:<8}{risk}\n        {r['reason']}")
    return "\n".join(rows)


def self_test() -> tuple[bool, list[str]]:
    """Build a log, then confirm each class of tampering is detected."""
    lines, ok = [], True
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.jsonl")
        log = AuditLog(p, key="")
        for i in range(6):
            log.append({"run_id": "r", "agent": "a", "tool": "t", "decision": "ALLOW", "reason": f"event {i}"})
        good, msg = verify(p, key="")
        lines.append(f"[{'PASS' if good else 'FAIL'}] intact log verifies: {msg}")
        ok &= good
        original, head = open(p).read().splitlines(), open(p + ".head").read()

        def mutate(name, new_lines):
            nonlocal ok
            open(p, "w").write("\n".join(new_lines) + "\n")
            open(p + ".head", "w").write(head)
            good, m = verify(p, key="")
            ok &= not good
            lines.append(f"[{'PASS' if not good else 'FAIL'}] {name} detected: {m}")

        mutate("modification", [original[0], original[1].replace("event 1", "event X"), *original[2:]])
        mutate("deletion", original[:2] + original[3:])
        mutate("insertion", original[:3] + [original[1]] + original[3:])
        mutate("reordering", [original[0], original[2], original[1], *original[3:]])
        mutate("truncation", original[:4])
    return ok, lines
