# Roadmap

Ekant grows in eight phases. Each one ends with tests in CI.

1. **Core** (done): create a sandbox, run commands, copy files in
   and out, remove it. Firecracker microVMs on Linux with KVM, Docker for
   development. REST API with an API key. CI boots a real microVM.
2. **Speed** (done): snapshot restore, a warm pool of started sandboxes,
   a socket channel for Docker, and `ekant bench` with a comparison against
   Docker, gVisor and Microsandbox in CI.
3. **Network rules** (done): optional network access through an egress proxy
   with rules in the style of [Dwarpal](https://github.com/rajrr6/dwarpal):
   calls allowed by domain, method and path, API keys added on the way out
   so the code never sees them, and every call logged.
4. **Red-team demo** (done): an agent inside a sandbox tries to leak a secret and
   reach blocked sites, and every attempt is stopped and logged.
5. **Pause, resume and fork** (done): save a running VM, copy it, and start new
   sandboxes from saved templates.
6. **Many machines** (done): spread sandboxes over several hosts without
   Kubernetes.
7. **SDKs** (done): Python and TypeScript clients, and an MCP server so any agent
   can use Ekant as a tool.
8. **Release** (done, publishing is the owner's step): dashboard,
   documentation, a security review and release steps for v0.1.0.
9. **Jailer** (done): every Firecracker VM can run under Firecracker's
   `jailer`, with its own root folder, user and cgroup
   ([JAILER.md](docs/JAILER.md)).

## Next

- Faster forks with diff snapshots, so the original pauses only for the
  memory it changed.
- HTTP/2 and WebSockets through the network proxy, and rules for raw TCP.
- Images per sandbox on Firecracker, built from container images.
- Benchmarks on dedicated hardware.
