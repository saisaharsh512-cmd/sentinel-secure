# Compatibility audit: previous implementation vs official Sentinel Sandbox v1.1

| Official requirement | Previous repo | Gap | Resolution |
|---|---|---|---|
| Broker is MCP streamable-HTTP at `:8200/mcp` | custom JSON-RPC server on :8080 | incompatible | official `broker_kit` serves MCP |
| Agent identity = bearer token from catalogue `agents.yaml`; header only a claim | own HMAC tokens | incompatible | kit identity; mismatch/forged → `unverified` BLOCK |
| Agent ids finance/hr/cloudops/secinv/support | different ids | incompatible | per-agent grants for the official ids |
| Forward to real tool server with `SENTINEL_BROKER_TOKEN` + `_meta["sentinel/agent"]` | in-process mock tools | incompatible | real upstream forwarding; mocks removed |
| Decision in `_meta["sentinel/decision"]` + reason | custom envelope | incompatible | kit result meta |
| STEP_UP via `SENTINEL_APPROVER_URL`, denied/unreachable = denied | own approve endpoint | incompatible | kit approver call, fail closed |
| Env vars (token, upstream, approver, catalog dir, host/port) | different names | gap | official names; catalogue re-read on change |
| Audit JSONL, `seq` from 0, required fields on every record, one per call | similar chain, different fields | partial | schema aligned; `run_id`; records for blocked/unverified |
| Audit verify exit code, names first bad record; modify/delete/insert/reorder | present | verified | `sentinel audit test` → AUDIT: PASS |
| SIEM export + human view | present | verified | `audit export` / `audit view` |
| Dockerfile: 0.0.0.0:8200, no internet, log path | port 8080 | gap | rewritten (not build-tested: no Docker daemon) |
| Official tests unmodified | n/a | – | vendored unmodified; 474 sandbox tests pass |
| Bronze | local suite only | – | official `BRONZE: PASS` run |
