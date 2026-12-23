#!/usr/bin/env python3
"""Drives `ekant mcp` over stdio against a running Ekant server, in both
protocol eras, and checks each tool.

    scripts/mcp-smoke.py EKANT_BIN    (with EKANT_URL and EKANT_API_KEY set)
"""
import json
import subprocess
import sys

p = subprocess.Popen([sys.argv[1], "mcp", "--ttl-secs", "120"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
next_id = 0


def call(method, params=None, modern=False):
    global next_id
    next_id += 1
    params = dict(params or {})
    if modern:
        params["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": next_id, "method": method, "params": params}) + "\n")
    p.stdin.flush()
    msg = json.loads(p.stdout.readline())
    assert msg["id"] == next_id, msg
    return msg


def tool(name, **args):
    r = call("tools/call", {"name": name, "arguments": args})["result"]
    assert not r["isError"], (name, r)
    return r


# Legacy handshake.
r = call("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}})
assert r["result"]["protocolVersion"] == "2025-11-25", r
p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
# Modern discovery.
r = call("server/discover", modern=True)
assert "2026-07-28" in r["result"]["supportedVersions"], r
names = [t["name"] for t in call("tools/list", modern=True)["result"]["tools"]]
assert names[0] == "create_sandbox" and "set_network" not in names, names

sb = tool("create_sandbox")["structuredContent"]["id"]
out = tool("run_command", sandbox_id=sb, command="echo hi; exit 3")
assert out["structuredContent"]["exit_code"] == 3 and out["structuredContent"]["stdout"] == "hi\n", out
tool("write_file", sandbox_id=sb, path="/tmp/a b/c.txt", content="hello")
assert tool("read_file", sandbox_id=sb, path="/tmp/a b/c.txt")["content"][0]["text"] == "hello"
forks = tool("fork_sandbox", sandbox_id=sb, count=2)["structuredContent"]["sandboxes"]
assert len(forks) == 2
assert "No outbound calls" in tool("network_log", sandbox_id=sb)["content"][0]["text"]
listed = tool("list_sandboxes")["structuredContent"]["sandboxes"]
assert {s["id"] for s in listed} >= {sb, *(f["id"] for f in forks)}
bad = call("tools/call", {"name": "run_command", "arguments": {"sandbox_id": "sb_missing", "command": "true"}})
assert bad["result"]["isError"], bad
for s in [sb, *(f["id"] for f in forks)]:
    tool("delete_sandbox", sandbox_id=s)
p.stdin.close()
assert p.wait(timeout=10) == 0
print("mcp smoke test passed")
