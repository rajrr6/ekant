# Benchmarks

Every change runs `ekant bench` and `bench/compare.sh` in CI and posts the
tables in the run's summary. These are from the run on `main` at commit
`c125c9a`, on December 23, 2026: GitHub's standard Linux runner (4 vCPUs,
16 GB) with nested virtualization for Firecracker. Shared CI machines are
noisy, so treat these as a first look and measure on your own hardware.

## Ekant vs other sandboxes

Start a sandbox, run `true` in it and remove it, measured end to end on the
same machine.

| Sandbox | p50 | p95 |
|---|---|---|
| **Ekant, Firecracker restored from a snapshot** | **71 ms** | 79 ms |
| gVisor, `docker run --runtime=runsc` | 119 ms | 131 ms |
| Docker, `docker run --rm` | 128 ms | 134 ms |
| Ekant, Docker backend | 173 ms | 177 ms |
| Ekant, Firecracker cold boot | 1,023 ms | 1,038 ms |
| Microsandbox, `msb run` | 1,267 ms | 1,303 ms |

Running a command in a sandbox that is already up:

| | p50 |
|---|---|
| **Ekant, Docker backend** (agent on a socket) | **0.44 ms** |
| **Ekant, Firecracker** (agent on vsock) | **0.75 ms** |
| `docker exec` | 35 ms |

Only Ekant forks a running sandbox here:

| Fork a running sandbox into 10 copies, all answering | p50 |
|---|---|
| Ekant, Firecracker (memory and running processes kept) | 332 ms |
| Ekant, Docker (files only) | 612 ms |

E2B and other hosted sandboxes are not in these tables: they run on their
own clouds, so a fair comparison needs the same machine.

## All Ekant measures

### Firecracker, restored from a snapshot

| Measure | p50 | p95 | Runs |
|---|---|---|---|
| Start a sandbox (until its agent answers) | 35.8 ms | 39.8 ms | 20 |
| First command in a new sandbox | 19.9 ms | 22.3 ms | 20 |
| Start, run `true`, remove (end to end) | 70.9 ms | 78.9 ms | 20 |
| Command round trip (`true`) | 0.75 ms | 1.54 ms | 200 |
| Fork a running sandbox into 10 (all answering) | 331.5 ms | 454.4 ms | 3 |
| Hand out a sandbox from the warm pool | 0.02 ms | 0.03 ms | 5 |

- 10 sandboxes started at once in 129 ms (77 per second)
- One-time warm-up (boot and snapshot the template): 3.7 s

### Firecracker, cold boot

| Measure | p50 | p95 | Runs |
|---|---|---|---|
| Start a sandbox (until its agent answers) | 1009.5 ms | 1012.3 ms | 10 |
| First command in a new sandbox | 3.41 ms | 3.94 ms | 10 |
| Start, run `true`, remove (end to end) | 1022.9 ms | 1038.2 ms | 10 |
| Command round trip (`true`) | 0.64 ms | 0.83 ms | 200 |

### Docker backend

| Measure | p50 | p95 | Runs |
|---|---|---|---|
| Start a sandbox (until its agent answers) | 123.1 ms | 128.7 ms | 20 |
| First command in a new sandbox | 0.75 ms | 0.82 ms | 20 |
| Start, run `true`, remove (end to end) | 173.0 ms | 177.3 ms | 20 |
| Command round trip (`true`) | 0.44 ms | 0.53 ms | 200 |
| Fork a running sandbox into 10 (all answering) | 611.6 ms | 629.9 ms | 3 |
| Hand out a sandbox from the warm pool | 0.03 ms | 0.04 ms | 5 |

- 10 sandboxes started at once in 454 ms (22 per second)
- Host memory per idle sandbox: about 4 MiB

### Firecracker under the jailer

From a later CI run (pull request #11, December 23, 2026), with and without
`--jailer` on the same runner, one after the other:

| Measure (p50) | Direct | Under the jailer |
|---|---|---|
| Start a sandbox (until its agent answers) | 42.2 ms | 51.5 ms |
| Start, run `true`, remove (end to end) | 78.6 ms | 90.0 ms |
| Fork a running sandbox into 10 (all answering) | 376 ms | 402 ms |
| Sandboxes started at once, per second | 68 | 57 |

The jailer adds about 10 ms to a start. Jailed forks write their snapshot
to memory through a private folder in each jail, so they are nearly as fast
as direct ones (1,333 ms before that change, in pull request #10;
[JAILER.md](JAILER.md)).

## Run it yourself

```sh
ekant bench --agent-path target/x86_64-unknown-linux-musl/release/ekant-agent    # Docker
ekant bench --backend firecracker --kernel vmlinux --rootfs rootfs.ext4         # Firecracker
bench/compare.sh                                                                 # Docker, gVisor, Microsandbox
```

The red-team results are in [REDTEAM.md](REDTEAM.md).
