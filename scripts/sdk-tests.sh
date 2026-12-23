#!/usr/bin/env bash
# Starts an Ekant server on the Docker backend and runs the Python and
# TypeScript clients' tests and the MCP smoke test against it.
#
#   scripts/sdk-tests.sh EKANT_BIN AGENT_BIN
set -euo pipefail
ekant=$(realpath "$1")
agent=$(realpath "$2")
work=$(mktemp -d)
export EKANT_URL=http://127.0.0.1:7080
export EKANT_API_KEY=sdk-tests-key-0123456789
"$ekant" serve --listen 127.0.0.1:7080 --agent-path "$agent" --work-dir "$work" 2> "$work/server.log" &
server=$!
trap 'kill $server 2> /dev/null || true; wait 2> /dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 100); do
  curl -sf --noproxy '*' "$EKANT_URL/healthz" > /dev/null && break
  sleep 0.2
done

python3 -m unittest discover -v -s sdk/python/tests
(cd sdk/typescript && npm ci --no-audit --no-fund && npm test)
python3 scripts/mcp-smoke.py "$ekant"
