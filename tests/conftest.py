"""Local tests. These use the official sandbox library as a dependency but are NOT the official evaluation:
the official evaluation is `sentinel check` (see README). Nothing here replaces it."""

import os
import tempfile

# sentinel.broker builds its engine at import time from the environment: point it at a scratch audit file.
_tmp = tempfile.mkdtemp(prefix="sentinel-tests-")
os.environ.setdefault("SENTINEL_AUDIT_PATH", os.path.join(_tmp, "import-time-audit.jsonl"))
os.environ.setdefault("SENTINEL_POLICY_PATH", os.path.join(os.path.dirname(__file__), "..", "policies", "policies.yaml"))
