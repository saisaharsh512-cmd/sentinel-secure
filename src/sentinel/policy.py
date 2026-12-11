"""Policy loading/validation with zero-downtime reload, plus catalogue lookups.

Two sources of truth, both re-read when they change on disk (no restart):
  * the catalogue in $SENTINEL_CATALOG_DIR (agents, resource classifications, tool->resource map), owned by the
    organisers; read through `sentinel_sandbox.catalog.load`, which re-reads a file when its mtime changes;
  * our own policy file ($SENTINEL_POLICY_PATH): per-agent grants, resource ACLs, thresholds, fail modes.
An invalid policy file is rejected and the previous valid policy stays active.
"""
import hashlib
import os
import threading

import yaml
from sentinel_sandbox.catalog import catalog_dir, load

RANK = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
ACL_KEYS = {"read", "write", "egress"}
RULE_KEYS = {"note"}


class PolicyError(ValueError):
    pass


def validate(doc: dict) -> None:
    tools = load("tools")
    if not isinstance(doc, dict):
        raise PolicyError("policy must be a mapping")
    for key in ("version", "corporate_domains", "risk", "agents"):
        if key not in doc:
            raise PolicyError(f"missing top-level key '{key}'")
    risk = doc["risk"]
    if any(not isinstance(risk.get("base", {}).get(c), (int, float)) for c in RANK):
        raise PolicyError("risk.base needs a number for Public, Internal, Confidential and Restricted")
    b = risk.get("bands", {})
    if not (0 < b.get("monitor", -1) < b.get("step_up", -1) < b.get("block", -1) <= 100):
        raise PolicyError("risk.bands must satisfy 0 < monitor < step_up < block <= 100")
    profiles = dict(doc["agents"])
    if "default_agent" in doc:
        profiles["<default_agent>"] = doc["default_agent"]
    for agent, spec in profiles.items():
        allow = (spec or {}).get("allow")
        if not isinstance(allow, dict):
            raise PolicyError(f"agent '{agent}': 'allow' must be a mapping of tool -> {{}}")
        for tool, rule in allow.items():
            if tool not in tools:
                raise PolicyError(f"agent '{agent}': unknown tool '{tool}' (not in the catalogue)")
            if set(rule or {}) - RULE_KEYS:
                raise PolicyError(f"agent '{agent}', tool '{tool}': unknown keys {sorted(set(rule) - RULE_KEYS)}")
    for res, acl in (doc.get("resource_acl") or {}).items():
        if not isinstance(acl, dict) or set(acl) - ACL_KEYS or any(not isinstance(v, list) for v in acl.values()):
            raise PolicyError(f"resource_acl.{res}: expected keys {sorted(ACL_KEYS)} each with a list of agent ids")
    for tool in doc.get("fail_open") or {}:
        if tool not in tools:
            raise PolicyError(f"fail_open: unknown tool '{tool}'")


class PolicyStore:
    def __init__(self, path: str):
        self.path = path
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
                validate(doc)
            except Exception as e:  # noqa: BLE001  (keep the previous policy active)
                self.last_error = f"{type(e).__name__}: {e}"
                self._stamp = self._file_stamp() if os.path.exists(self.path) else None
                return False, self.last_error
            self.doc = doc
            self.version = f"{doc['version']}+{hashlib.sha256(raw).hexdigest()[:8]}"
            self._stamp, self.last_error = self._file_stamp(), None
            return True, self.version

    def refresh_if_changed(self):
        """Cheap per-call check. None if unchanged, else (ok, message)."""
        try:
            stamp = self._file_stamp()
        except OSError:
            return None
        return None if stamp == self._stamp else self.reload()


def catalog_stamp() -> tuple:
    """Modification times of the catalogue files, to notice (and audit) a runtime catalogue change."""
    d = catalog_dir()
    try:
        return tuple((n, (d / f"{n}.yaml").stat().st_mtime_ns) for n in ("agents", "resources", "tools"))
    except OSError:
        return ()


def resource_info(resource: str, default: str) -> dict:
    """Classification, owner and external-content flag of a resource; unlisted (runtime-created) resources get
    the policy's default classification and no owner."""
    entry = (load("resources").get("resources") or {}).get(resource)
    if entry is None:
        return {"classification": default, "owner": None, "external": False, "known": False}
    return {"classification": entry["classification"], "owner": entry.get("owner"),
            "external": bool(entry.get("contains_external_content")), "known": True}
