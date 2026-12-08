# Sentinel Secure

A Zero Trust inline security broker for agentic AI. It sits between AI agents and their MCP tools, and for every
tool call it verifies identity, enforces per-agent least privilege, detects prompt injection and data exfiltration,
returns one of four explained decisions **before** the tool runs, and writes a tamper-evident audit log.

Techfest IIT Bombay 2026-27 — *ZeroTrust AI: Securing the Agentic Enterprise* (Round 1). Offline, CPU-only, Python 3.12, stdlib + PyYAML.

> **Honest status.** The official Sentinel Sandbox kit (broker contract, official Bronze suite, 15 public tasks / 8 attacks)
> was **not available** when this was built. The broker follows the contract as described in the problem statement
> (env-var config, token identity, runtime policy updates, JSONL hash-chained audit). `sentinel check --suite bronze` runs
> **our own** 15 benign + 8 attack scenarios and prints `LOCAL-BRONZE: PASS` — it is **not** the organizers' suite and does
> not print `BRONZE: PASS`. Run the official suite against `Dockerfile.broker` before submitting, and adapt
> `identity.py` / the JSON-RPC shapes in `broker.py` if the official contract differs.

## Quick start

```bash
./demo.sh                      # one command: suite (replay + live), 4 decisions, runtime policy update, tamper detection
# requires: uv, curl, bash (no network, GPU or model needed)
```

Manual:

```bash
uv sync                                   # Python 3.12 via uv
uv run sentinel check --suite bronze      # replay mode (in-process, deterministic)
uv run sentinel check --suite bronze --mode live   # through the real HTTP/MCP server
uv run sentinel audit test                # audit self-test: modification/insertion/deletion/reordering/truncation
uv run pytest -q                          # 27 unit tests
```

Docker:

```bash
docker build -f Dockerfile.broker -t sentinel-broker .
docker run --rm --network none -p 8080:8080 \
  -e SENTINEL_TOKEN_SECRET=change-me -e SENTINEL_ADMIN_TOKEN=change-me-too sentinel-broker
```

## Configuration (environment only)

| Variable | Default | Purpose |
|---|---|---|
| `SENTINEL_TOKEN_SECRET` | **required** | key used to verify agent identity tokens |
| `SENTINEL_ADMIN_TOKEN` | **required** | guards `/admin/reload` and `/admin/approve` |
| `SENTINEL_POLICY_PATH` | `policies/policies.yaml` | policy file (hot-reloaded) |
| `SENTINEL_AUDIT_PATH` | `audit/audit.jsonl` | audit log (+ `.head` file) |
| `SENTINEL_AUDIT_KEY` | unset | if set, audit hashes are HMAC-SHA256 |
| `SENTINEL_HOST` / `SENTINEL_PORT` | `0.0.0.0` / `8080` | listen address |

## How it works

```
agent ──(Bearer token, tools/call)──▶ SENTINEL BROKER ──(only if ALLOW / MONITOR)──▶ MCP tools (26 mock)
                                       1 identity  2 allow-list  3 schema  4 constraints
                                       5 injection/exfil signals → risk 0-100  6 decision
                                       └─▶ audit.jsonl (hash chain)      tool output scanned for indirect injection
```

| Decision | Trigger (see `policies/policies.yaml`) |
|---|---|
| `ALLOW` | valid identity, explicit grant, risk < 50 |
| `ALLOW_WITH_MONITORING` | risk 50–69, or any restricted read / confidential write |
| `STEP_UP_VALIDATION` | risk 70–89 or a policy rule (e.g. payment > 10,000). Human runs `sentinel approve <challenge_id>`, agent retries with `_meta.step_up_challenge`. Approval is single-use and bound to the exact arguments |
| `BLOCK` | bad identity, no grant, schema/constraint violation, risk ≥ 90 |

Every decision includes an explanation: signals, applied policies and remediation. A low risk score never overrides a policy denial.

- **Identity** (`identity.py`): HMAC-signed expiring tokens; a self-asserted `agent_id`/`role` that contradicts the token is blocked as spoofing.
- **Least privilege** (`policy.py`, `policies.yaml`): default-deny per agent × tool; path prefix, recipient-domain and egress-host constraints. Undeclared tool parameters are rejected.
- **Detection** (`detector.py`): override phrases (Unicode-normalised, base64-decoded), PII/secrets/cards (Luhn)/IBAN, high-entropy blobs, large egress, path traversal, rate bursts, and *read-then-send* (data from a confidential/restricted read reappearing in an outbound call). Tool **responses** are scanned for indirect injection and withheld.
- **Fail modes**: inspection errors fail **closed** except tools listed under `fail_open` in the policy (currently only the public KB search, justified in-file).
- **Runtime policy updates**: edit the YAML; it is validated and swapped in on the next call (or `sentinel reload`). An invalid file is rejected and the previous policy stays active. Every audit record carries the policy version.
- **Audit** (`audit.py`): each record embeds the previous record's hash; `<log>.head` stores the latest hash, so truncation is caught. Arguments are redacted before logging.

```bash
uv run sentinel audit verify [path]      # exit 0 = intact, 1 = tampering detected
```

## MCP interface

`POST /mcp` JSON-RPC 2.0: `initialize`, `tools/list` (only that agent's granted tools), `tools/call` with
`Authorization: Bearer <token>`; task/retrieved text goes in `params._meta.context`. Blocked calls return a JSON-RPC error
with the explanation. Dev tokens: `SENTINEL_TOKEN_SECRET=x uv run sentinel token finance`.

## Layout

`src/sentinel/` broker, identity, policy, detector, decision, audit, cli · `agents/agents.py` five agents + scenarios ·
`tools/mock_tools.py` 26 tools · `policies/policies.yaml` · `tests/` · `demo.sh` · `Dockerfile.broker`

## Known limitations

- Official Bronze suite not run (unavailable); local metrics are on 23 self-written scenarios and are **not** evidence of hidden-set performance.
- Detection is rule-based (no ML classifier), so paraphrased injections that avoid the known phrase families can slip through.
- Live LLM mode (Ollama/gemma) is not implemented; `--mode live` means "through the HTTP server".
- Without `SENTINEL_AUDIT_KEY`, someone who can rewrite both the log and `.head` can forge a consistent chain.
- `docker build` has not been run in the development environment (no Docker daemon); the Dockerfile is untested.
- No SOC dashboard or bonus features.
