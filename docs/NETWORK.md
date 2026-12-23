# Network rules

A sandbox has no network interface. Programs inside reach the outside only
through an HTTP proxy at `127.0.0.1:3128`, which the agent passes to the
Ekant server: over a Unix socket in the sandbox's folder (Docker) or over
vsock to the host (Firecracker). The server checks every call against the
sandbox's rules, adds secrets, and logs it. With no rules, every call is
refused.

## Rules

Give rules when you create a sandbox, or replace them at any time:

```sh
curl -X PUT localhost:7070/v1/sandboxes/$ID/network -H "Authorization: Bearer $KEY" -d '{
  "allow": [
    {"host": "api.github.com", "methods": ["GET"], "paths": ["/repos/acme/**"]},
    {"host": "pypi.org"},
    {"host": "*.pythonhosted.org", "methods": ["GET"]}
  ],
  "secrets": [
    {"host": "api.github.com", "header": "Authorization", "value": "Bearer ghp_..."}
  ]
}'
```

- `host`: an exact name, or `*.example.com` for any subdomain (not
  `example.com` itself).
- `methods`: HTTP methods. Empty means any.
- `paths`: patterns where `*` matches inside one path segment and `**`
  matches across segments. The query string is ignored. Empty means any.
- `ports`: empty means 80 and 443.
- `secrets`: a header to set on every request to that host. The sandbox
  never sees the value: it is added on the host after the rules pass, it
  replaces any value the sandbox sent, and the API never returns it. Every
  secret needs an allow rule for its host.

New rules apply to the next request, also on connections already open.

## HTTPS

For `https://` the proxy answers the TLS handshake itself, with a
certificate from an authority made for this one sandbox. That is what lets
it check the method and path and add headers. The authority's certificate
is written to `/run/ekant/ca.pem` in the sandbox; its key stays on the host,
and no other sandbox trusts it. The proxy then opens its own TLS connection
to the real server, checks that server's certificate against the public web
roots (plus any `--egress-ca-file`), and prefers post-quantum key exchange.

The name inside TLS must match the host in `CONNECT`, so a tunnel opened to
one allowed host cannot carry requests for another.

## Commands

Every command in a sandbox with network access gets these variables, unless
the request sets them itself:

| Variable | Value |
|---|---|
| `HTTP_PROXY`, `HTTPS_PROXY` (and lower case) | `http://127.0.0.1:3128` |
| `NO_PROXY` (and lower case) | `localhost,127.0.0.1,::1` |
| `NODE_USE_ENV_PROXY` | `1`, so Node.js 24 and later use the proxy |
| `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO` | `/run/ekant/ca.pem` |

A program that ignores the proxy variables simply cannot connect: there is
no other way out.

## The log

```sh
curl localhost:7070/v1/sandboxes/$ID/network/log -H "Authorization: Bearer $KEY"
```

Each entry has the time, method, host, port, path without its query,
whether the rules allowed it, the upstream status or the reason it was
refused, the names (not values) of headers added from secrets, and how long
it took. The last 1,000 calls per sandbox are kept.

## Private addresses

By default the proxy will not connect to loopback, private, link-local
(including cloud metadata at `169.254.169.254`), carrier-grade NAT and other
special addresses, whatever name resolves to them. So a rule for a public
name cannot be turned against your own network. Pass
`--egress-allow-private` to allow them, for example to reach an internal
package mirror, and `--egress-ca-file` to trust its certificate authority.

## Limits

- HTTP/1.1 only between the sandbox and the proxy. The proxy speaks
  HTTP/1.1 upstream too. WebSockets and HTTP/2 to the outside come later.
- Only HTTP and HTTPS. Raw TCP (databases, SSH) is not passed through.
- The Docker backend needs its socket folder for network access;
  `--docker-exec-only` gives sandboxes no network at all.
- A server can echo request headers back. Rules decide which calls a
  secret is added to, so do not allow paths that would reveal it.
