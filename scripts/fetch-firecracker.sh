#!/usr/bin/env bash
# Downloads a Firecracker release (firecracker and jailer) and a guest kernel built by the
# Firecracker project's CI into DIR (default: ./.firecracker).
#
#   FC_VERSION=v1.x.y   pin a Firecracker release (default: latest)
#   KERNEL_SERIES=6.1   kernel series to pick from the CI artifacts
set -euo pipefail

dir=${1:-.firecracker}
arch=$(uname -m)
series=${KERNEL_SERIES:-6.1}
mkdir -p "$dir"

release_url=https://github.com/firecracker-microvm/firecracker/releases
version=${FC_VERSION:-$(basename "$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$release_url/latest")")}
echo "firecracker $version"
tmp=$(mktemp -d)
curl -fsSL "$release_url/download/$version/firecracker-$version-$arch.tgz" | tar -xz -C "$tmp"
install -m 0755 "$tmp/release-$version-$arch/firecracker-$version-$arch" "$dir/firecracker"
install -m 0755 "$tmp/release-$version-$arch/jailer-$version-$arch" "$dir/jailer"
rm -rf -- "${tmp:?}"

s3=https://s3.amazonaws.com/spec.ccfc.min
prefix=$(curl -fsSL "$s3?list-type=2&prefix=firecracker-ci/&delimiter=/" \
  | grep -oP '(?<=<Prefix>)firecracker-ci/[0-9]{8}-[^/]+/(?=</Prefix>)' | sort | tail -1)
key=$(curl -fsSL "$s3?list-type=2&prefix=${prefix}${arch}/vmlinux-${series}." \
  | grep -oP "(?<=<Key>)${prefix}${arch}/vmlinux-${series//./\\.}\\.[0-9]+(?=</Key>)" | sort -V | tail -1)
if [ -z "$key" ]; then
  echo "no vmlinux-${series}.* kernel found under ${prefix}" >&2
  exit 1
fi
echo "kernel $key"
curl -fsSL -o "$dir/vmlinux" "$s3/$key"
echo "done: $dir/firecracker $dir/jailer $dir/vmlinux"
