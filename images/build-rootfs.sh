#!/usr/bin/env bash
# Builds an ext4 root filesystem for the Firecracker backend from a
# container image, with ekant-agent installed as the VM's init.
#
#   images/build-rootfs.sh AGENT OUTPUT [IMAGE] [SIZE_MB]
#
# AGENT is a statically linked ekant-agent binary. IMAGE defaults to
# alpine:3.20. Run as root so file owners inside the image are kept.
set -euo pipefail

agent=${1:?usage: build-rootfs.sh AGENT OUTPUT [IMAGE] [SIZE_MB]}
out=${2:?usage: build-rootfs.sh AGENT OUTPUT [IMAGE] [SIZE_MB]}
image=${3:-alpine:3.20}
size_mb=${4:-512}

work=$(mktemp -d)
cleanup() { rm -rf -- "${work:?}"; }
trap cleanup EXIT

mkdir "$work/root"
cid=$(docker create "$image" /bin/true)
docker export "$cid" | tar -x -C "$work/root" --exclude='dev/*'
docker rm "$cid" > /dev/null

install -D -m 0755 "$agent" "$work/root/sbin/ekant-agent"
for d in proc sys dev tmp run; do mkdir -p "$work/root/$d"; done
echo ekant > "$work/root/etc/hostname"

rm -f -- "$out"
truncate -s "${size_mb}M" "$out"
mkfs.ext4 -q -F -L ekant-root -d "$work/root" "$out"
echo "built $out from $image (${size_mb} MiB)"
