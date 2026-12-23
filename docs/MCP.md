# MCP server

`ekant mcp` serves Ekant to an AI agent as [Model Context
Protocol](https://modelcontextprotocol.io) tools over stdio. It talks to an
Ekant server or coordinator, so the agent's code runs there and never on
the machine running the agent.

```json
{
  "mcpServers": {
    "ekant": {
      "command": "ekant",
      "args": ["mcp", "--network-file", "/etc/ekant/agent-network.json"],
      "env": { "EKANT_URL": "http://127.0.0.1:7070", "EKANT_API_KEY": "..." }
    }
  }
}
```

Tools, in this order: `create_sandbox`, `run_command`, `write_file`,
`read_file`, `list_sandboxes`, `fork_sandbox`, `network_log`,
`delete_sandbox`, and `set_network` when allowed. Each answer is text for
the model plus `structuredContent` with the full result. Errors from Ekant
come back as tool errors the model can read and recover from.

## Network

The agent decides what code to run, so it does not decide where that code
may connect:

- `--network-file` gives every sandbox the agent creates the same rules,
  in the format of `PUT /v1/sandboxes/{id}/network`, secrets included.
  Without it, the agent's sandboxes have no network.
- `--allow-network-changes` adds a `set_network` tool that replaces the
  allow rules. Secrets always come from the file; the agent can neither set
  nor see them.

## Protocol versions

The server speaks the stateless 2026-07-28 revision (`server/discover`,
version and identity in each request's `_meta`, `resultType` on every
result, cacheable `tools/list`) and the earlier revisions that open with
`initialize` (2025-11-25, 2025-06-18, 2025-03-26), so current and older
clients both work. A request for any other version gets
`UnsupportedProtocolVersionError` with the supported list.
