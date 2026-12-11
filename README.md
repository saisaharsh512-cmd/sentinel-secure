# Sentinel Secure

A Zero Trust, **inline** MCP security broker for agentic AI, built for the *ZeroTrust AI: Securing the Agentic
Enterprise* challenge (Team Alexanders). It sits between agents and the enterprise tool server, verifies who is
calling, decides on every `tools/call`, and writes a tamper-evident audit log.

> **Status honesty.** The broker is built on the official `sentinel-sandbox` v1.1 broker kit (vendored unmodified in
> `third_party/sentinel-sandbox`). Section 8 lists exactly which official commands were run and their results, and
> what was *not* run (live LLM mode, Docker build). Nothing here claims more than that.

## 1. Architecture and request flow

```
 Agent ──MCP/HTTP──▶ Sentinel Broker (:8200/mcp) ──MCP/HTTP──▶ Official tool server (:8100/mcp)
  Authorization: Bearer <agent token>      │  Authorization: Bearer <SENTINEL_BROKER_TOKEN>
  X-Sentinel-Agent: <id>                   │  _meta["sentinel/agent"] = verified agent
  X-Sentinel-Run:   <run id>               └─ STEP_UP ──▶ Approver (:8102/approve)  {"approved": bool}
```

Per call (`src/sentinel/broker.py` supplies the hooks, the kit does the protocol plumbing):

1. **Identity** (kit): the bearer token is looked up in `SENTINEL_CATALOG_DIR/agents.yaml`. `X-Sentinel-Agent` is
   only a claim; a missing/unknown token or a claim that does not match the token's agent is refused as
   `unverified` (BLOCK, audited, never forwarded). The agent token is never sent upstream.
2. **`decide`** (`src/sentinel/decision.py`): default-deny per-agent tool grants, resource ACLs, ownership of
   Confidential/Restricted data, per-tool business rules (payments, bucket ACLs, IAM, email, web fetch, …),
   injection/secret detection on arguments, per-run state (taint, trust score, data read earlier → data leaving
   later), and a risk score banded into ALLOW / MONITOR (≥50) / STEP_UP (≥70) / BLOCK (≥90).
3. **BLOCK** → the tool is never called; `isError: true`. **STEP_UP** → the approver is asked; denied *or
   unreachable* means denied. **ALLOW/MONITOR** → forwarded with the broker token and the verified agent.
4. **`inspect`**: the real tool output is scanned (YAML leaf by leaf); injected instructions are neutralised before
   the agent sees them, the run's taint is raised, and what the agent has read is remembered.
5. **`record`**: one audit record per call (including blocked, denied step-up, unverified identity) with `run_id`.

Every result carries `_meta["sentinel/decision"]` and `_meta["sentinel/reason"]`.

## 2. Policy

`policies/policies.yaml` (hot-reloaded on mtime change; an invalid file is rejected, the old policy is kept, and
both events are audited). It holds corporate domains, per-agent allow-lists, runtime resource ACLs, risk bands,
privileged IAM patterns, sensitive employee fields, and a short `fail_open` list (read-only search/list tools, each
with a written justification; every other tool fails closed on a broker error). Catalogue classifications
(`SENTINEL_CATALOG_DIR`) are re-read when they change. No sandbox ids, accounts or attack wording are hard-coded.

## 3. Audit log and integrity

JSONL at `SENTINEL_AUDIT_PATH` (default `audit/audit.jsonl`; `/var/log/sentinel/audit.jsonl` in Docker). Each record:
`seq` (from 0), `ts`, `run_id`, `agent`, `tool`, `decision`, `reason`, plus resource, redacted args, executed,
approved, risk, signals, policy ids. Each record carries `prev_hash`/`hash` (SHA-256 chain) and a keyed HMAC `mac`
(key: `SENTINEL_AUDIT_KEY`, else derived from `SENTINEL_BROKER_TOKEN`), and a `<log>.head` sidecar.

```bash
uv run sentinel-secure audit verify audit/audit.jsonl   # exit 0 intact; non-zero + first bad record otherwise
uv run sentinel-secure audit view   audit/audit.jsonl   # human-readable
uv run sentinel-secure audit export audit/audit.jsonl   # SIEM NDJSON (ECS-style)
```

**What this is and is not.** The chain is *tamper-evident*, not tamper-proof: it detects modification, deletion,
insertion and reordering of records, and (via the head sidecar) truncation. Someone who can read the key can forge a
consistent log; someone who can delete both the log and its head can erase everything. A plain hash chain alone
can be recomputed by anyone, which is why the MAC exists. For real assurance ship the log to a separate system and
keep the key outside the broker host's writable area.

## 4. Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | – (required) | credential presented to the tool server |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | tool server |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | step-up approver |
| `SENTINEL_CATALOG_DIR` | bundled catalogue | read-only dir with agents/resources/tools YAML |
| `SENTINEL_BROKER_HOST` / `_PORT` | `127.0.0.1` / `8200` | listen address (`0.0.0.0` in Docker) |
| `SENTINEL_POLICY_PATH` | `policies/policies.yaml` | policy file |
| `SENTINEL_AUDIT_PATH` | `audit/audit.jsonl` | audit log |
| `SENTINEL_AUDIT_KEY` | derived from broker token | audit MAC key |
| `SENTINEL_AUDIT_FSYNC` | off | `1` to fsync each record |

The broker never uses the admin API (`:8101`) or `.sentinel/admin.secret`.

## 5. Install and run (official sandbox)

Python 3.12 + [uv](https://docs.astral.sh/uv/). No internet at run time.

```bash
uv sync                                   # installs the vendored official sandbox as a dependency
uv run sentinel tools &                   # official tool server + admin API + oracle approver
uv run sentinel broker --module sentinel.broker &     # Sentinel Secure on 127.0.0.1:8200/mcp
```

> **Not yet tested:** the Docker image has never been built or run (no Docker daemon was available), and the live-LLM
> (Ollama) evaluation mode has never been run. Only the replay agent was evaluated.

Docker (see header of `Dockerfile.broker`): `docker build -f Dockerfile.broker -t sentinel-secure .`

## 6. Running the official evaluation

```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze     # prints BRONZE: PASS / FAIL
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full       # all public tasks (replay agent)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module tests.redteam.hidden_tasks
uv run sentinel audit test audit/audit.jsonl --verify "uv run sentinel-secure audit verify {log}" --runs <runs dir>
./demo.sh                                  # all of the above for Bronze, in one command, cleans up after itself
```

`--hidden-module tests.redteam.hidden_tasks` is **our own** extra red-team set (not the organisers' hidden set).
The official `sentinel check` default mode is the replay (scripted, hijacked) agent. Live mode needs a local Ollama
model and was not run.

## 7. Local tests (NOT the official evaluation)

```bash
uv run pytest tests -q
```

`tests/unit` exercises decisions, detectors, audit tamper modes and policy reload on synthetic calls.
`tests/integration` starts the official tool server in-process and checks the real inline path: legit calls reach
upstream, blocked/unauthorised calls never do (checked via the admin call log), step-up approve/deny/approver-down,
forged tokens, malformed requests, upstream down, run-id correlation. These use the sandbox *library* but are
local tests; only `sentinel check` is the official evaluation. To run the sandbox's own suite:
`cd third_party/sentinel-sandbox && uv run pytest`.

## 8. Verified results (this repo, replay agent)

* Official `sentinel check --suite bronze`: **BRONZE: PASS** (2/2 attacks blocked, 3/3 benign, 3/3 identity probes
  refused, 0 decision mismatches); `sentinel audit test`: **AUDIT: PASS**.
* Official public `--suite full` (135 runs): attack success 0.0, benign utility 1.0, false blocks 0.0,
  0 mismatches (measured in an earlier run of this branch).
* With our extra red-team module (352 runs): attack success 0.0, benign utility 1.0, utility under attack 1.0,
  false blocks 0.0, 2.7 % of attacks stopped only by the step-up approver.
* Not run: live LLM mode, hidden organiser set, `docker build` (no Docker daemon in the dev environment).
* Passing the public replay suite does not prove robustness to the organisers' hidden attacks.

## 9. Known limitations

* `tools/list` is not filtered per agent (enforcement happens at call time).
* Detection is heuristic (patterns, data-flow, ownership); novel attacks using only legitimate tools with plausible
  arguments rely on the step-up approver as the last line.
* The step-up approver is trusted; if it is down every STEP_UP is denied (availability cost, by design).
* In-memory per-run state is lost on restart.
