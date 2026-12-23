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

## Why these choices

- **One request per connection.** It keeps the agent simple and makes
  calls independent: a slow command never blocks a file read.
- **The agent as init.** A microVM needs no distribution init system, so it
  boots straight into the agent.
- **No network by default.** Phase 3 adds network access only through
  Dwarpal, where every call is checked against rules and logged.

## Limits of this release

- The Firecracker backend starts Firecracker directly. Production hosts
  should run it under Firecracker's `jailer`, which a later phase adds.
- Every Firecracker sandbox uses the configured root filesystem. Templates
  per sandbox come in phase 5.
- Sandbox state lives in memory. A restart removes old sandboxes at startup.
