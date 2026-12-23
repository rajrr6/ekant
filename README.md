# Ekant

**Self-hosted sandboxes for AI agents.** Ekant (Hindi for "isolation")
gives each agent task its own throwaway machine: a Firecracker microVM on
Linux with KVM, or a Docker container for development. Your agent creates a
sandbox, runs commands, moves files in and out, and throws it away, all
through one small HTTP API on your own hardware.

> Status: 0.1.0, not yet released. All eight phases of the
> [roadmap](ROADMAP.md) are done, with end-to-end tests in CI that boot real
> microVMs. See the [changelog](CHANGELOG.md) and the
> [security review](docs/SECURITY-REVIEW.md).

## Ekant vs others

Start a sandbox, run a command, remove it, on the same CI machine
(December 2026, [all numbers](docs/BENCHMARKS.md)):

| Sandbox | Start, run, remove (p50) |
|---|---|
| **Ekant, Firecracker microVM from a snapshot** | **71 ms** |
| gVisor (`runsc`) | 119 ms |
| Docker (`docker run --rm`) | 128 ms |
| Microsandbox (`msb run`) | 1,267 ms |

A command in a running sandbox takes 0.4 to 0.8 ms with Ekant, against
35 ms with `docker exec`. Forking a running microVM into 10 copies, with
its programs still running, takes 332 ms.

## Why

Agents now run shell commands, install packages and execute code they wrote
themselves. That code should not run on your laptop or your API server.
Hosted sandboxes exist, but many teams, banks and fintechs among them,
cannot send code or data to a third party. Ekant is a single Rust binary
you run yourself:

- **Real isolation**: one microVM per sandbox, with its own kernel.
- **No network by default**: sandboxes have no network device at all. Give
  one [network rules](docs/NETWORK.md) and it can call exactly those hosts,
  methods and paths through a proxy on the host, which adds your API keys
  on the way out so the code inside never sees them, and logs every call.
- **Hard limits**: CPUs, memory, processes, command timeouts that kill the
  whole process group, capped output, and a lifetime after which the
  sandbox is removed.
- **Fast**: sandboxes of the default size are restored from a snapshot
  instead of booted, a warm pool can hand one out at once, and a command
  round trip takes well under a millisecond on Docker. See
  [Performance](#performance).
- **Fork and save**: fork a running sandbox into up to 20 copies, with its
  memory and running processes, to try several approaches from one point.
  Save one as a template to start new sandboxes from. See
  [docs/FORK.md](docs/FORK.md).
- **Many machines, no Kubernetes**: `ekant coordinator` spreads sandboxes
  over several servers with the same API. See [docs/CLUSTER.md](docs/CLUSTER.md).
- **For any agent**: [Python and TypeScript clients](docs/SDKS.md) with no
  dependencies, and `ekant mcp`, an [MCP server](docs/MCP.md) for agents
  that use tools.
- **Dashboard**: open `/ui` on the server to see sandboxes, run commands,
  edit network rules and read the call log.
- **Small**: the server is one binary, and the agent inside each sandbox is
  a 1 MB static binary.

## Quick start (Docker backend)

```sh
# Build the server and the static agent that goes inside each sandbox.
cargo build --release -p ekant
rustup target add x86_64-unknown-linux-musl
cargo build --release -p ekant-agent --target x86_64-unknown-linux-musl

export EKANT_API_KEY=$(openssl rand -hex 24)
./target/release/ekant serve \
  --agent-path target/x86_64-unknown-linux-musl/release/ekant-agent
```

```sh
H="Authorization: Bearer $EKANT_API_KEY"

# Create a sandbox (alpine:3.20 unless you name an image).
ID=$(curl -s -H "$H" -X POST localhost:7070/v1/sandboxes \
  -d '{"image": "python:3.12-alpine", "memory_mb": 512, "ttl_secs": 600}' | jq -r .id)

# Run a command: a list of arguments, or a string run with sh -c.
curl -s -H "$H" -X POST localhost:7070/v1/sandboxes/$ID/exec \
  -d '{"cmd": ["python3", "-c", "print(6 * 7)"], "timeout_secs": 30}'
# {"exit_code":0,"stdout":"42\n","stderr":"","timed_out":false,...}

# Copy a file in, and back out.
curl -s -H "$H" -X PUT --data-binary @agent.py "localhost:7070/v1/sandboxes/$ID/files?path=/work/agent.py"
curl -s -H "$H" "localhost:7070/v1/sandboxes/$ID/files?path=/work/agent.py"

# Remove it. Sandboxes are also removed when their ttl_secs runs out.
curl -s -H "$H" -X DELETE localhost:7070/v1/sandboxes/$ID
```

## Firecracker backend

Needs Linux with KVM (`/dev/kvm`).

```sh
scripts/fetch-firecracker.sh .firecracker      # firecracker, jailer and a guest kernel
sudo images/build-rootfs.sh \
  target/x86_64-unknown-linux-musl/release/ekant-agent .firecracker/rootfs.ext4 alpine:3.20

./target/release/ekant serve --backend firecracker \
  --firecracker-bin .firecracker/firecracker \
  --kernel .firecracker/vmlinux \
  --rootfs .firecracker/rootfs.ext4 \
  --work-dir /var/lib/ekant
```

`build-rootfs.sh` turns any container image into the VM's root filesystem,
so a sandbox with Python is `images/build-rootfs.sh AGENT out.ext4 python:3.12-alpine`.

On a production host, add `--jailer .firecracker/jailer` and run as root:
each VM then runs under Firecracker's jailer, in its own root folder, as
its own user, with CPU and memory limits ([docs/JAILER.md](docs/JAILER.md)).

## Performance

```sh
ekant bench --agent-path target/x86_64-unknown-linux-musl/release/ekant-agent    # Docker
ekant bench --backend firecracker --kernel ... --rootfs ...                     # Firecracker
bench/compare.sh                                                                 # Docker, gVisor, Microsandbox
```

Full tables, with p95 and every measure, are in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

`ekant bench` prints a Markdown table: time to start a sandbox, its first
command, a full start-run-remove cycle, a command round trip, a hand-out
from the warm pool, and how many sandboxes start per second. CI runs it on
every change and posts the tables in the run summary, next to
`bench/compare.sh` for other tools on the same runner. CI runners are
shared machines with nested virtualization, so treat those numbers as a
first look and measure on your own hardware.

Useful flags for `ekant serve`:

- `--warm-pool N` keeps N started sandboxes of the default size ready.
- `--default-cpus` and `--default-memory-mb` set the default size, which is
  the size the Firecracker snapshot and the warm pool use.
- `--no-snapshots` makes every Firecracker sandbox cold boot.
- `--docker-exec-only` sends Docker calls through `docker exec`, for Docker
  Desktop on macOS and Windows.

## API

All routes under `/v1` need `Authorization: Bearer <key>`.

| Method | Path | What it does |
|---|---|---|
| `POST` | `/v1/sandboxes` | Create. Body (all optional): `image`, `cpus`, `memory_mb`, `ttl_secs`, `network`, `template`. |
| `GET` | `/v1/sandboxes` | List live sandboxes. |
| `GET` | `/v1/sandboxes/{id}` | One sandbox. |
| `DELETE` | `/v1/sandboxes/{id}` | Remove now. |
| `POST` | `/v1/sandboxes/{id}/exec` | Run a command. Body: `cmd`, `env`, `cwd`, `stdin`, `timeout_secs`. |
| `POST` | `/v1/sandboxes/{id}/pause` | Stop its CPUs; memory and processes stay. |
| `POST` | `/v1/sandboxes/{id}/resume` | Start them again. |
| `POST` | `/v1/sandboxes/{id}/fork` | Copy a running sandbox. Body: `count` (up to 20), `ttl_secs`. |
| `POST` | `/v1/sandboxes/{id}/template` | Save it as a template. Body: `name`. |
| `GET` | `/v1/templates` | List templates. Create from one with `{"template": "name"}`. |
| `DELETE` | `/v1/templates/{name}` | Delete a template. |
| `POST` | `/v1/sandboxes/{id}/kill` | Stop every process in the sandbox, for example after a fork bomb. |
| `PUT` | `/v1/sandboxes/{id}/files?path=/abs/path&mode=755` | Write the request body to a file (up to 64 MiB). |
| `GET` | `/v1/sandboxes/{id}/files?path=/abs/path` | Read a file. |
| `PUT` | `/v1/sandboxes/{id}/network` | Replace the [network rules](docs/NETWORK.md). |
| `GET` | `/v1/sandboxes/{id}/network` | The rules, without secret values. |
| `GET` | `/v1/sandboxes/{id}/network/log` | Recent outbound calls. |
| `GET` | `/healthz` | Health check, no key needed. |

Errors come back as `{"error": "..."}` with a fitting status: 400 for a bad
request, 404 for an unknown sandbox, 422 when the command or file operation
fails inside the sandbox, 429 when the sandbox limit is reached.

## Security model

- Use the **Firecracker** backend for code you do not trust. The Docker
  backend shares the host kernel and is meant for development.
- Sandboxes have no network device. Outbound HTTP and HTTPS go only through
  the host's proxy, under rules per sandbox; private addresses, including
  cloud metadata, are refused unless you allow them. Secrets stay on the
  host. See [docs/NETWORK.md](docs/NETWORK.md), and
  [docs/REDTEAM.md](docs/REDTEAM.md) for 13 attacks tried in CI on every
  change.
- The API listens on `127.0.0.1` by default and
  refuses to start without an API key unless you pass `--no-auth`, which
  only works on a loopback address.
- With `--jailer`, every Firecracker VM runs under Firecracker's `jailer`:
  its own folder as its root, its own unprivileged user and its own cgroup
  with CPU and memory limits. Use it on production hosts; see
  [docs/JAILER.md](docs/JAILER.md). Without it, run Ekant as a dedicated
  user with access only to `/dev/kvm` and its work folder.
- Use `--allow-image` to limit which images the Docker backend may pull.

See [docs/DESIGN.md](docs/DESIGN.md) for how the pieces fit together.

## Development

```sh
cargo test --workspace                     # unit and API tests

# End to end with Docker
cargo build --release -p ekant-agent --target x86_64-unknown-linux-musl
EKANT_TEST_DOCKER=1 \
EKANT_AGENT_PATH=$PWD/target/x86_64-unknown-linux-musl/release/ekant-agent \
  cargo test -p ekant --test backends -- --nocapture
```

CI runs formatting, clippy, all tests, a license and advisory check, and
both end-to-end tests, the Firecracker one on a runner with KVM.

## License

Apache 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
