# Many machines

Run `ekant serve` on each machine with a name, and `ekant coordinator` in
front. Clients talk to the coordinator with the same API as one server.
There is no database and no Kubernetes: each sandbox id carries the name of
its node (`sb_a-...`), so the coordinator reads where a sandbox lives from
its id and passes the call on.

```sh
# on each machine
ekant serve --node-name a --listen 0.0.0.0:7070 --api-key "$NODE_KEY" --backend firecracker ...
ekant serve --node-name b --listen 0.0.0.0:7070 --api-key "$NODE_KEY" --backend firecracker ...

# in front
ekant coordinator --listen 0.0.0.0:7070 --api-key "$CLIENT_KEY" --node-api-key "$NODE_KEY" \
  --node a=http://10.0.0.2:7070 --node b=http://10.0.0.3:7070
```

- **Placement**: a new sandbox goes to the healthy node with the lowest
  share of its sandbox limit in use, ties in turn. A node that answers
  "full" is skipped for the next one. With `template` in the request, only
  nodes that hold that template are used.
- **Health**: the coordinator asks each node `GET /v1/info` every 5 seconds
  (`--health-secs`). A node whose name does not match its `--node` entry is
  marked unhealthy, so a mixed-up address cannot route sandboxes to the
  wrong machine. `GET /v1/nodes` shows what it knows.
- **Calls**: exec, files, network rules, pause, fork and the rest go to the
  sandbox's node, and the answer carries `x-ekant-node`. Forks stay on the
  node of the original. Lists of sandboxes and templates are gathered from
  every node, each item marked with its `node`.
- **Templates** live on the node they were saved on. Save the same name on
  each node to start from it anywhere. `DELETE /v1/templates/{name}` removes
  it from every node that holds it.
- **Keys**: clients use the coordinator's key; the coordinator uses
  `--node-api-key` (by default its own key) with the nodes.

## Security

Commands, files and API keys pass between the coordinator and the nodes.
Keep that traffic on a private network, or give the nodes `https://` URLs
behind a TLS proxy (`--node-ca-file` adds a private authority to trust).
Give the nodes a key of their own that clients never see.

## Limits

- When a node goes down, its sandboxes are gone; the coordinator stops
  sending new ones there and lists the node under `errors`.
- The coordinator keeps no state, so you can restart it or run two behind a
  load balancer. Placement counts are refreshed from the nodes on every
  health check.
