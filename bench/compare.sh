#!/usr/bin/env bash
# Times other sandboxing tools on this machine, for comparison with
# `ekant bench`. Each run starts a sandbox, runs `true` and removes it.
# Tools that are not installed are reported as such.
#
#   bench/compare.sh [RUNS] [IMAGE]
set -uo pipefail

runs=${1:-10}
image=${2:-alpine:3.20}

percentile() { # p values...
  local p=$1; shift
  printf '%s\n' "$@" | sort -n | awk -v p="$p" '{a[NR]=$1} END {i=int((p/100)*(NR-1)+0.5)+1; print a[i]}'
}

measure() { # name command...
  local name=$1; shift
  if ! "$@" > /dev/null 2>&1; then # warm-up run, also pulls images
    echo "| $name | not available on this machine | | |"
    return
  fi
  local times=() s e
  for _ in $(seq "$runs"); do
    s=$(date +%s%N); "$@" > /dev/null 2>&1; e=$(date +%s%N)
    times+=($(( (e - s) / 1000000 )))
  done
  echo "| $name | $(percentile 50 "${times[@]}") ms | $(percentile 95 "${times[@]}") ms | $runs |"
}

echo "### Other tools on the same machine"
echo
echo "| Start, run \`true\`, remove | p50 | p95 | Runs |"
echo "|---|---|---|---|"
measure "Docker (runc), \`docker run --rm\`" docker run --rm --network none "$image" true
# gVisor reports its own kernel version, so a different one inside means it
# really ran.
inner=$(docker run --rm --runtime=runsc --network none "$image" uname -r 2> /dev/null)
if [ -n "$inner" ] && [ "$inner" != "$(uname -r)" ]; then
  measure "gVisor (runsc), \`docker run --runtime=runsc\`" docker run --rm --runtime=runsc --network none "$image" true
else
  echo "| gVisor (runsc) | not installed, or did not start | | |"
fi
if command -v msb > /dev/null; then
  measure "Microsandbox, \`msb run\`" msb run alpine -- true
else
  echo "| Microsandbox | not installed | | |"
fi

echo
echo "| Command round trip in a running sandbox | p50 | p95 | Runs |"
echo "|---|---|---|---|"
cid=$(docker run -d --network none "$image" sleep 600 2> /dev/null) && {
  measure "\`docker exec\` (runc)" docker exec "$cid" true
  docker rm -f "$cid" > /dev/null
}
