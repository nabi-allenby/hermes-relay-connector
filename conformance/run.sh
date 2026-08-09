#!/usr/bin/env bash
# Conformance runner: build the connector, boot it on a scratch port + database, and
# drive it with the REAL pinned hermes-agent relay transport.
#
# Requires: cargo, uv, curl, and a hermes-agent checkout at the pinned commit
# (see conformance/HERMES_PIN):
#
#   HERMES_CHECKOUT=/path/to/hermes-agent ./conformance/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."

HERMES_CHECKOUT="${HERMES_CHECKOUT:?set HERMES_CHECKOUT to a hermes-agent checkout at the pinned commit}"
PORT="${HRC_PORT:-8437}"
export HRC_ADMIN_TOKEN="${HRC_ADMIN_TOKEN:-conformance-admin-$RANDOM$RANDOM}"

SCRATCH="$(mktemp -d)"
trap 'kill "${HRC_PID:-}" 2>/dev/null || true; rm -rf "$SCRATCH"' EXIT

cargo build --quiet
HRC_LISTEN="127.0.0.1:$PORT" HRC_DB="$SCRATCH/hrc.db" ./target/debug/hrc &
HRC_PID=$!

for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done

HRC_URL="http://127.0.0.1:$PORT" PYTHONPATH="$HERMES_CHECKOUT" \
  uv run --quiet --python 3.13 --with websockets --with pyyaml --with httpx --no-project \
  python conformance/probe_transport.py
