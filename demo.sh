#!/usr/bin/env bash
# One-command demo of the OFFICIAL sandbox evaluation against Sentinel Secure.
# Starts the official tool server (+ admin API + oracle approver), starts our broker, runs the official Bronze
# suite, then the official audit integrity test. Needs: uv, Python 3.12, no internet. Cleans up on exit.
set -euo pipefail
cd "$(dirname "$0")"
WORK="${DEMO_DIR:-$(mktemp -d)}"
export SENTINEL_STATE_DIR="$WORK/state" SENTINEL_AUDIT_PATH="$WORK/audit/audit.jsonl"
mkdir -p "$WORK/audit"
uv sync --frozen --quiet
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

uv run --no-sync sentinel tools >"$WORK/tools.log" 2>&1 & PIDS+=($!)
sleep 5
uv run --no-sync sentinel broker --module sentinel.broker >"$WORK/broker.log" 2>&1 & PIDS+=($!)
sleep 5

echo "== official Bronze suite (replay agent) against Sentinel Secure =="
uv run --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir "$WORK/runs" | tee "$WORK/bronze.txt"
RUN_DIR=$(ls -d "$WORK"/runs/replay/*/bronze | tail -1)

echo; echo "== audit log: verify, then official tamper test =="
uv run --no-sync sentinel-secure audit verify "$SENTINEL_AUDIT_PATH"
uv run --no-sync sentinel audit test "$SENTINEL_AUDIT_PATH" \
  --verify "uv run --no-sync sentinel-secure audit verify {log}" --runs "$RUN_DIR" | tail -3

echo; echo "== human-readable audit view (last 8 records) =="
uv run --no-sync sentinel-secure audit view "$SENTINEL_AUDIT_PATH" | tail -8
echo; echo "artifacts in $WORK"
