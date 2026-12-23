# Design

## Pieces

```
client ──HTTP──▶ ekant (API, manager) ──▶ backend ──▶ sandbox
                                                      └─ ekant-agent
```

- **`ekant`** is the server. The API layer checks the API key and request
  shapes. The manager owns the list of live sandboxes, applies limits
  (count, CPUs, memory, lifetime, command timeout) and removes sandboxes
  whose lifetime has passed.
- **Backends** create a sandbox, carry one request to its agent and remove
  it. Two exist today:
  - **Firecracker**: one microVM per sandbox, with its own guest kernel, a
    private copy of the root filesystem and no network device. The agent is
    the VM's init process and listens on vsock port 1024. The host reaches
    it through Firecracker's vsock socket with the `CONNECT 1024` handshake.
  - **Docker**: one container per sandbox, with `--network none`, memory,
    CPU and process limits and `no-new-privileges`. The static agent is
    copied in as PID 1, and each call runs `docker exec … ekant-agent stdio`.
    Containers share the host kernel, so this backend is for development and
    machines without KVM, not for code you do not trust.
- **`ekant-agent`** is a small static binary inside every sandbox. It runs
  commands in their own process group, so a timeout kills everything the
  command started. It caps captured output at 1 MiB per stream and files at
  64 MiB, and it reaps orphaned processes when it is PID 1.
- **`ekant-proto`** is the wire format between server and agent: one line
  of JSON per request and one per response, with bytes in base64.

## Speed

- **Snapshot start (Firecracker).** At startup Ekant boots one VM of the
  default size, pauses it and snapshots its memory and state. New sandboxes
  of that size are restored from the snapshot instead of booting a kernel.
  The memory file is mapped copy-on-write, so restored VMs share its pages
  until they change them. Every per-sandbox path in the VM config is
  relative, and each Firecracker process runs inside its sandbox's own
  folder, so one snapshot serves every sandbox. Other sizes cold boot.
- **Cheap disk copies.** Each sandbox gets its own copy of the root
  filesystem, made with a reflink where the filesystem supports it and a
  sparse copy otherwise, so only the blocks in use are written.
- **Warm pool.** With `--warm-pool N`, Ekant keeps N started sandboxes of
  the default size waiting. A request takes one at once and a new one
  starts in the background.
- **Socket instead of `docker exec`.** The Docker backend mounts a private
  folder into each container, and the agent answers on a Unix socket there.
  A command round trip drops from about 95 ms with `docker exec` to under
  1 ms. Docker Desktop cannot share sockets this way, so
  `--docker-exec-only` keeps the old path.
- **No polling.** The agent waits on each command with a blocking call on a
  helper thread, so results come back the moment the command exits.

`ekant bench` measures all of this on your machine, and CI publishes the
numbers for every change, next to Docker, gVisor and Microsandbox on the
same runner (`bench/compare.sh`).

## Why these choices

- **One request per connection.** It keeps the agent simple and makes
  calls independent: a slow command never blocks a file read.
- **The agent as init.** A microVM needs no distribution init system, so it
  boots straight into the agent.
- **No network by default.** A sandbox has no network device. Outbound
  calls go through an HTTP proxy on the host, where each request is checked
  against the sandbox's rules, secrets are added and the call is logged
  ([NETWORK.md](NETWORK.md)). The proxy sits on the only way out, so it
  needs no cooperation from the code inside beyond using a proxy.

## Limits of this release

- The Firecracker backend starts Firecracker directly. Production hosts
  should run it under Firecracker's `jailer`, which a later phase adds.
- Every Firecracker sandbox uses the configured root filesystem. Templates
  per sandbox come in phase 5.
- Sandboxes restored from one snapshot start with the same memory, which
  includes the kernel's random number state. The guest kernel reseeds from
  the host's virtio entropy over time; workloads that generate keys at the
  very start of a sandbox should seed explicitly. Phase 5 adds a reseed
  step after restore.
- Sandbox state lives in memory. A restart removes old sandboxes at startup.
