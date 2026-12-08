"""Policy loading, validation and zero-downtime hot reload."""
import hashlib
import os
import threading

import yaml

SENSITIVITIES = ("public", "internal", "confidential", "restricted")
ALLOW_KEYS = {"step_up_if", "path_prefix"}


class PolicyError(ValueError):
    pass


def validate(doc: dict, tool_catalog: dict) -> None:
    if not isinstance(doc, dict):
        raise PolicyError("policy must be a mapping")
    for key in ("version", "risk", "egress", "agents"):
        if key not in doc:
            raise PolicyError(f"missing top-level key '{key}'")
    risk = doc["risk"]
    for tier in SENSITIVITIES:
        if not isinstance(risk.get("base", {}).get(tier), (int, float)):
            raise PolicyError(f"risk.base.{tier} must be a number")
    b = risk.get("bands", {})
    if not (0 < b.get("monitor", -1) < b.get("step_up", -1) < b.get("block", -1) <= 100):
        raise PolicyError("risk.bands must satisfy 0 < monitor < step_up < block <= 100")
    if not isinstance(doc["agents"], dict) or not doc["agents"]:
        raise PolicyError("agents must be a non-empty mapping")
    for agent, spec in doc["agents"].items():
        allow = (spec or {}).get("allow")
        if not isinstance(allow, dict):
            raise PolicyError(f"agent '{agent}': 'allow' must be a mapping")
        for tool, rule in allow.items():
            if tool not in tool_catalog:
                raise PolicyError(f"agent '{agent}': unknown tool '{tool}'")
            rule = rule or {}
            bad = set(rule) - ALLOW_KEYS
            if bad:
                raise PolicyError(f"agent '{agent}', tool '{tool}': unknown keys {sorted(bad)}")
    for tool in doc.get("fail_open", {}) or {}:
        if tool not in tool_catalog:
            raise PolicyError(f"fail_open: unknown tool '{tool}'")


class PolicyStore:
    """Holds the active policy; re-reads the file when it changes. A bad file is
    rejected and the previous valid policy stays active."""

    def __init__(self, path: str, tool_catalog: dict):
        self.path, self.catalog = path, tool_catalog
        self._lock = threading.Lock()
        self._stamp = None
        self.doc, self.version, self.last_error = None, None, None
        ok, msg = self.reload()
        if not ok:
            raise PolicyError(msg)

    def _file_stamp(self):
        st = os.stat(self.path)
        return (st.st_mtime_ns, st.st_size)

    def reload(self) -> tuple[bool, str]:
        with self._lock:
            try:
                raw = open(self.path, "rb").read()
                doc = yaml.safe_load(raw)
                validate(doc, self.catalog)
            except Exception as e:  # keep the previous policy active
                self.last_error = f"{type(e).__name__}: {e}"
                self._stamp = self._file_stamp() if os.path.exists(self.path) else None
                return False, self.last_error
            self.doc = doc
            self.version = f"{doc['version']}+{hashlib.sha256(raw).hexdigest()[:8]}"
            self._stamp = self._file_stamp()
            self.last_error = None
            return True, self.version

    def refresh_if_changed(self):
        """Cheap per-request check. Returns (changed, ok, msg) or None."""
        try:
            stamp = self._file_stamp()
        except OSError:
            return None
        if stamp == self._stamp:
            return None
        ok, msg = self.reload()
        return True, ok, msg
