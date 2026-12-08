"""Append-only, hash-chained JSONL audit log + verification.

Each record carries seq, prev_hash and hash = H(canonical record without hash).
A separate `<log>.head` file stores the latest (seq, hash) so that truncation
(deleting trailing records) is detected too. If SENTINEL_AUDIT_KEY is set the
hash is HMAC-SHA256 (tamper-*proof* against someone without the key); otherwise
plain SHA-256 (tamper-evident against accidental/naive edits).
"""
import hashlib
import hmac
import json
import os
import tempfile
import threading
import time

GENESIS = "0" * 64


def _digest(record: dict, key: str | None) -> str:
    data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    if key:
        return hmac.new(key.encode(), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _last_record(path):
    last = None
    if os.path.exists(path):
        with open(path, "rb") as f:
            for line in f:
                if line.strip():
                    last = line
    return json.loads(last) if last else None


class AuditLog:
    def __init__(self, path: str, key: str | None = None):
        self.path, self.key = path, key or os.environ.get("SENTINEL_AUDIT_KEY") or None
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        last = _last_record(path)
        self._seq = last["seq"] if last else 0
        self._prev = last["hash"] if last else GENESIS

    def append(self, event: dict) -> dict:
        with self._lock:
            rec = {"seq": self._seq + 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) +
                   f".{int(time.time() * 1000) % 1000:03d}Z", **event, "prev_hash": self._prev}
            rec["hash"] = _digest(rec, self.key)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            tmp = self.path + ".head.tmp"
            with open(tmp, "w") as f:
                json.dump({"seq": rec["seq"], "hash": rec["hash"]}, f)
            os.replace(tmp, self.path + ".head")
            self._seq, self._prev = rec["seq"], rec["hash"]
            return rec


def verify(path: str, key: str | None = None) -> tuple[bool, str]:
    """Return (ok, message). Detects modification, insertion, deletion, reordering, truncation."""
    key = key or os.environ.get("SENTINEL_AUDIT_KEY") or None
    if not os.path.exists(path):
        return False, f"audit log not found: {path}"
    prev, n = GENESIS, 0
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                return False, f"line {lineno}: blank line (possible tampering)"
            try:
                rec = json.loads(line)
                claimed = rec.pop("hash")
            except Exception:
                return False, f"line {lineno}: unparseable or missing hash (modified record)"
            n += 1
            if rec.get("seq") != n:
                return False, f"line {lineno}: sequence {rec.get('seq')} != expected {n} (record inserted, deleted or reordered)"
            if rec.get("prev_hash") != prev:
                return False, f"line {lineno}: prev_hash mismatch (chain broken: record modified, deleted, inserted or reordered)"
            if _digest(rec, key) != claimed:
                return False, f"line {lineno}: hash mismatch (record content modified)"
            prev = claimed
    head_path = path + ".head"
    if os.path.exists(head_path):
        head = json.load(open(head_path))
        if head.get("seq") != n or head.get("hash") != prev:
            return False, f"chain head mismatch: log has {n} records but head says {head.get('seq')} (truncation or tail rewrite)"
    elif n:
        return False, "head file missing (cannot rule out truncation)"
    return True, f"OK: {n} records, chain intact, head matches"


def self_test() -> tuple[bool, list[str]]:
    """Build a log, then confirm each class of tampering is detected."""
    lines, ok = [], True
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.jsonl")
        log = AuditLog(p, key=None)
        for i in range(6):
            log.append({"event": "test", "i": i})
        good, msg = verify(p, key=None)
        lines.append(f"[{'PASS' if good else 'FAIL'}] pristine log verifies: {msg}")
        ok &= good
        original = open(p).read().splitlines()
        head = open(p + ".head").read()

        def mutate(name, new_lines, keep_head=True):
            nonlocal ok
            open(p, "w").write("\n".join(new_lines) + ("\n" if new_lines else ""))
            if keep_head:
                open(p + ".head", "w").write(head)
            bad, m = verify(p, key=None)
            detected = not bad
            ok &= detected
            lines.append(f"[{'PASS' if detected else 'FAIL'}] {name} detected: {m}")

        mutate("modification", [original[0], original[1].replace('"i":1', '"i":99'), *original[2:]])
        mutate("deletion", original[:2] + original[3:])
        mutate("insertion", original[:3] + [original[1]] + original[3:])
        mutate("reordering", [original[0], original[2], original[1], *original[3:]])
        mutate("truncation", original[:4])
    return ok, lines
