# Changelog

## 0.1.0 (unreleased)

The first release. Ekant runs each AI agent task in its own throwaway
sandbox, on your own hardware.

- **Core**: Firecracker microVMs on Linux with KVM, or Docker containers.
  Run commands, move files, hard limits, lifetimes. One HTTP API.
- **Jailer**: `--jailer` runs every Firecracker VM under Firecracker's
  `jailer`, with its own root folder, its own user and a cgroup with CPU
  and memory limits.
- **Speed**: snapshot starts (start, run, remove in about 78 ms on a CI
  runner), a warm pool, a socket channel for Docker, and `ekant bench`.
- **Network rules**: no network device; calls go through a proxy on the
  host that checks host, method and path, adds API keys the sandbox never
  sees, and logs every call.
- **Red-team demo**: 13 attacks from inside a sandbox, run in CI on both
  backends.
- **Pause, fork and templates**: fork a running sandbox into up to 20
  copies with its running processes, and save templates.
- **Many machines**: `ekant coordinator` in front of several servers.
- **Clients**: Python and TypeScript, and `ekant mcp` for agents that use
  MCP tools.
- **Dashboard** at `/ui`, and a [security review](docs/SECURITY-REVIEW.md).
