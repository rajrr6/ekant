# Running VMs under the jailer

Firecracker ships a second program, `jailer`, that locks each Firecracker
process down before it starts. With `--jailer`, Ekant starts every VM through
it. A guest that broke out of its VM into the Firecracker process would then
find itself:

- **in a folder of its own as its root**: a chroot with a fresh mount
  namespace that holds only that VM's disk, sockets and read-only links to
  the kernel and snapshot it starts from;
- **as a user of its own**: each running VM gets a separate user id from a
  range (`--jailer-uid`, `--jailer-uid-count`), so it owns nothing on the
  host and cannot touch another VM's files;
- **inside its own cgroup**: CPU capped at the sandbox's CPU count and
  memory at its size plus 128 MiB for Firecracker itself (cgroup v2, under
  `/sys/fs/cgroup/ekant/`).

```sh
sudo ekant serve --backend firecracker \
  --firecracker-bin /usr/local/bin/firecracker \
  --jailer /usr/local/bin/jailer \
  --kernel vmlinux --rootfs rootfs.ext4
```

`scripts/fetch-firecracker.sh` downloads `jailer` with `firecracker`. Use the
two from the same release.

## What it needs

- **Root.** The jailer makes device nodes, mounts, cgroups and changes user,
  so Ekant must run as root. It refuses to start with `--jailer` otherwise.
- **A free range of user ids.** By default VMs use users 900000 to 909999
  and group 900000. Pick a range no real account uses.
- **cgroup v2**, the default on current distributions. Pass
  `--jailer-no-cgroups` to skip the limits on hosts without it.
- **The chroot base on the work dir's filesystem.** Jails are built under
  `<work-dir>/jail` (`--jailer-chroot-base`). Snapshots are hard linked into
  each jail; on another filesystem they would be copied, which is slow.
  Keep the path short: Unix socket paths inside it must fit in 107 bytes,
  and Ekant checks this at startup.

## Files and owners

| File | Owner | Mode | Why |
|---|---|---|---|
| The jail's root folder | the VM's user | 0700 | Firecracker makes its sockets there |
| `rootfs.ext4` (the VM's own disk copy) | the VM's user | 0600 | read and written by that VM only |
| `vmlinux`, `snapshot.state`, `snapshot.mem` | root, VM group | 0640 | hard links shared by every VM, read-only |
| `<work-dir>/jail` | root | 0700 | no other host user can reach any jail |

Snapshots that a jailed VM writes (templates and forks) are written inside
its own jail, then moved out and handed to root before other VMs use them,
so no VM can change a snapshot another VM reads.

## What changes

- **Forks still work in memory.** A jail cannot see `/dev/shm`, so each
  jail gets its own private folder there, mounted at `out` inside it. A VM
  being forked writes its snapshot to `out`; Ekant then moves the files to
  a folder of their own and hands them to root. Each copy mounts that
  folder read-only at `snap` just while it loads, then the mount goes. No
  jail can see another VM's `out` folder, and Ekant undoes every mount in
  a jail before deleting it. Where mounting fails (for example inside a
  container without the right to mount), forks fall back to disk.
- **Starts cost a little more**: the jailer copies the Firecracker binary
  into each jail and sets up the namespace and cgroup. In CI that was about
  10 ms more per start (90 ms against 79 ms to start, run and remove), and
  a fork into 10 took 402 ms against 376 ms.

The CI benchmark runs with and without the jailer on every change; see
[BENCHMARKS.md](BENCHMARKS.md).
