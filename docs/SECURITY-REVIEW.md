# Security review, version 0.1.0

This review covers every part of Ekant as of version 0.1.0: the API, the
agent, both backends, network rules, forks and templates, the coordinator,
the MCP server, the clients and the dashboard. It lists what each part
trusts, what was checked, what was fixed during the review, and the limits
that remain. The red-team test ([REDTEAM.md](REDTEAM.md)) runs the attacks
below on every change.

## Threat model

- **Untrusted**: everything that runs inside a sandbox. Assume it is hostile
  and wants to escape, reach other systems, steal secrets, or use up the
  host.
- **Partly trusted**: the agent or program that calls the API. It holds an
  API key and may create sandboxes and run code in them, but it should not
  be able to reach the host's network, secrets it was not given, or other
  machines. Through MCP, the model itself is in this group, and its prompts
  may be injected.
- **Trusted**: the operator who starts Ekant and writes its flags, network
  files and templates, and the host itself.

## Parts and findings

### API

- Every `/v1` route needs `Authorization: Bearer <key>`, compared in
  constant time. Keys must be at least 16 characters. The server refuses to
  start without a key unless `--no-auth` is given, and `--no-auth` works
  only on a loopback address. The default listen address is `127.0.0.1`.
- Bodies are limited to 64 MiB plus a small margin. Sizes, lifetimes and
  timeouts are checked against limits the operator sets.
- **Fixed: cross-site calls.** The API reads JSON without a `Content-Type`,
  so a web page could make a browser send a "simple" POST to a local Ekant
  and run code. Calls that carry an `Origin` from another site are now
  refused. Without a key, only loopback host names are accepted, which
  stops DNS rebinding.
- **Added: image allow list.** `--allow-image` limits which images a request
  may pull on the Docker backend, so a caller cannot run an arbitrary image
  from the internet.

### Agent

- The agent runs inside the sandbox, so it is no more trusted than the code
  there. It only answers requests from the host. Output is capped at 1 MiB
  per stream and files at 64 MiB.
- Commands run in their own process group, and a timeout kills the whole
  group.
- **Fixed (found by the red-team test): fork bomb.** When a sandbox ran out
  of processes, the agent could not start a thread to answer and the
  sandbox stopped responding until its time ran out. The agent now answers
  on its accepting thread when it cannot start one, reports "out of
  processes", and `POST /v1/sandboxes/{id}/kill` stops everything but the
  agent without starting any process.

### Firecracker backend

- One microVM per sandbox, with its own kernel, no network device, a
  private copy of the disk, and vsock as the only channel to the host.
  Firecracker applies its own seccomp filters.
- **Fixed: folder permissions.** Each sandbox folder holds the sockets of
  Firecracker's API, the agent and the network proxy, and saved memory for
  forks and templates sits on disk or in `/dev/shm`. Those folders were
  readable by other users of the host. The work folder, the template folder
  and the fork folder in `/dev/shm` are now private to the user running
  Ekant.
- **Shared random state.** Copies restored from one snapshot would start
  with the same kernel random state. Every new sandbox now gets fresh
  randomness from the host, and the tests check that forks read different
  bytes.
- **Jailer.** With `--jailer`, each VM runs under Firecracker's `jailer`:
  a chroot of its own, a user id of its own and a cgroup with CPU and
  memory limits ([JAILER.md](JAILER.md)). CI checks the user, the root
  folder and the cgroup of every jailed VM, and runs the red-team attacks
  under it. Without `--jailer`, Firecracker runs as the user who runs
  Ekant; then run Ekant as a dedicated user that only has access to
  `/dev/kvm` and its work folder.

### Docker backend

- Containers share the host kernel. They run with `--network none`, no new
  privileges, memory and CPU limits and a process limit. Use this backend
  for development and for code you trust more than not.
- The per-sandbox folder that holds the agent's sockets is open to the
  container's own user, so images that run as non-root work, and its parent
  folder is private to the user running Ekant.
- Templates are images named `ekant-template:<name>`. Anyone with access to
  the Docker daemon can read them, as with any image.

### Network rules

- A sandbox has no network device. The only way out is the proxy on
  `127.0.0.1:3128` in the sandbox, which the agent passes to the host, so
  code that ignores the proxy cannot connect at all.
- Every request is checked by host, method, path and port. For HTTPS the
  proxy terminates TLS with a certificate from an authority made for that
  one sandbox, whose key never leaves the host, and verifies the real
  server against the public web roots. The name inside TLS must match the
  `CONNECT` host, and the `Host` header is set from it, so a tunnel to one
  allowed host cannot carry requests for another.
- Private, loopback, link-local (including cloud metadata) and other special
  addresses are refused unless `--egress-allow-private` is set, checked on
  the resolved address at connect time, so DNS answers cannot point an
  allowed name at the host's network.
- Secrets are added on the host after the rules pass, replace any value the
  sandbox sent, are marked sensitive, and are never returned by the API or
  written to the log.
- At most 256 open proxy connections per sandbox.
- **Fixed: log size.** A sandbox could send very long paths and fill the
  host's memory through the log. Logged paths, hosts and methods are now cut
  at 1,024 bytes, and the log keeps the last 1,000 calls.
- **Limit: data inside allowed calls.** Rules limit where data can go, not
  what an allowed request carries. Code that may `GET` an allowed path can
  put data in that path or its query string, and a server that echoes
  headers would show the secret to the sandbox. Keep rules narrow.

### Fork and templates

- A fork gets its own id, certificate authority and log, and the original's
  rules. Template names are checked, and the short-lived snapshots that
  forks use cannot be named, listed or deleted through the API.

### Coordinator

- It holds no state: each sandbox id names its node, and the coordinator
  only passes calls on. Clients use the coordinator's key; nodes use their
  own, which clients never see. A node must report the name it is listed
  under, or it gets no traffic.
- **Limit: traffic between machines.** Commands, files and keys cross the
  network between the coordinator and the nodes. Use a private network, or
  `https://` node URLs behind a TLS proxy.

### MCP server

- The model decides what code to run, so it does not decide where the code
  may connect: rules and secrets come from the operator's `--network-file`,
  and `set_network` exists only with `--allow-network-changes` and never
  sets secrets.
- **Limit: output goes to the model.** Command output and file contents are
  written by untrusted code and returned to the model as tool results. MCP
  clients should treat them as untrusted text, as with any tool output.

### Clients and dashboard

- The Python and TypeScript clients send the key only to the configured
  server. The Python client ignores proxy settings from the environment, so
  the key is not sent through a proxy by accident.
- The dashboard is three static files built into the binary. It has no
  access of its own: it asks for the key, keeps it for the browser tab only,
  and calls the same API. It is served with a content security policy that
  allows only its own files (no inline code), cannot be framed, and inserts
  every value from the server as text, never as HTML.

## Dependencies

`cargo deny` checks licenses, sources and known advisories on every change.
During this review it caught RUSTSEC-2026-0009 in `time`, fixed by updating
it (and raising the minimum Rust version to 1.88).
