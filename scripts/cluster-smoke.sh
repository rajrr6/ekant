#!/usr/bin/env bash
# Starts two Ekant nodes on the Docker backend and a coordinator in front,
# then creates, runs and removes sandboxes through the coordinator.
#
#   scripts/cluster-smoke.sh EKANT_BIN AGENT_BIN
set -euo pipefail

ekant=$1
agent=$2
key=cluster-smoke-key-0123456789
work=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2> /dev/null || true; done
  wait 2> /dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

for n in a b; do
  port=$([ "$n" = a ] && echo 7071 || echo 7072)
  "$ekant" serve --listen "127.0.0.1:$port" --api-key "$key" --node-name "$n" \
    --agent-path "$agent" --work-dir "$work/$n" --max-sandboxes 4 2> "$work/$n.log" &
  pids+=($!)
done
"$ekant" coordinator --listen 127.0.0.1:7070 --api-key "$key" \
  --node a=http://127.0.0.1:7071 --node b=http://127.0.0.1:7072 --health-secs 1 2> "$work/coordinator.log" &
pids+=($!)

api() { curl -sS --noproxy '*' -H "Authorization: Bearer $key" "$@"; }
for _ in $(seq 100); do
  healthy=$(api http://127.0.0.1:7070/healthz 2> /dev/null | jq -r .healthy_nodes 2> /dev/null || echo 0)
  [ "$healthy" = 2 ] && break
  sleep 0.2
done
[ "$healthy" = 2 ] || { cat "$work"/*.log; echo "nodes did not come up"; exit 1; }

ids=()
for _ in 1 2 3 4; do
  ids+=("$(api -X POST http://127.0.0.1:7070/v1/sandboxes | jq -r .id)")
done
printf '%s\n' "${ids[@]}"
a=$(printf '%s\n' "${ids[@]}" | grep -c '^sb_a-' || true)
b=$(printf '%s\n' "${ids[@]}" | grep -c '^sb_b-' || true)
[ "$a" = 2 ] && [ "$b" = 2 ] || { echo "expected 2 sandboxes per node, got $a and $b"; exit 1; }

for id in "${ids[@]}"; do
  out=$(api -X POST "http://127.0.0.1:7070/v1/sandboxes/$id/exec" -d '{"cmd": "hostname"}' | jq -r .stdout)
  [ "$out" = "ekant" ] || { echo "exec in $id gave: $out"; exit 1; }
done
count=$(api http://127.0.0.1:7070/v1/sandboxes | jq '.sandboxes | length')
[ "$count" = 4 ] || { echo "list gave $count sandboxes"; exit 1; }
for id in "${ids[@]}"; do
  api -X DELETE "http://127.0.0.1:7070/v1/sandboxes/$id" -o /dev/null -w '%{http_code}\n'
done
echo "cluster smoke test passed"
