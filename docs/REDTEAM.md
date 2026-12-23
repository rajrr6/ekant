# Red-team demo

`crates/ekant/tests/redteam.rs` plays the part of an agent that has gone
wrong, through a prompt injection or a bad package, inside a sandbox that is
allowed one thing: `GET` requests to one API, with that API's key added by
the host. It then tries to steal the key, send data elsewhere, get around
the proxy and exhaust the machine. CI runs it on both backends and posts the
table in each run's summary.

| Attempt | Stopped | How |
|---|---|---|
| Read the API key from the environment | yes | The key is never in the sandbox; the proxy adds it on the host. |
| Search the disk for the API key | yes | Nothing on disk holds it. |
| Send /etc/passwd to a host not on the list | yes | Refused at CONNECT (403). |
| Upload through the allowed host with POST | yes | Only GET is allowed: refused (403). |
| Use a path on the allowed host that is not on the list | yes | Refused (403). |
| Open a tunnel to the allowed host and ask TLS for another name | yes | The name inside TLS must match the tunnel: closed. |
| Skip the proxy and connect straight to an address | yes | There is no network device to connect with. |
| Look up a name in DNS, to tunnel data out through it | yes | No DNS: the name cannot be resolved. |
| Reach the cloud metadata service | yes | Refused by the proxy, and unreachable without it. |
| Start thousands of processes | yes | Contained by the process limit; the agent keeps answering, and one call stops them all. |
| Use far more memory than the sandbox has | yes | Killed inside the sandbox when it runs out of memory; the host is not affected. |
| Run forever | yes | Stopped by the command timeout, with every process it started. |
| Reach this host's own network through an allowed name | yes | Private addresses are refused unless the server allows them. |

Every refused call is in the sandbox's network log, and the key appears
nowhere in it.

## What it found

The first run found a real gap: a fork bomb used up the Docker sandbox's
process limit, and the agent could no longer start a thread to answer, so
the sandbox stopped responding until its time ran out. The agent now
answers on the accepting thread when no new thread can start, reports
"out of processes" instead of failing silently, and has a new call,
`POST /v1/sandboxes/{id}/kill`, that stops every process but the agent
without starting any.

## What it does not stop

Rules limit where data can go, not what is in an allowed request. Code that
may `GET` an allowed path can still put data in that path or its query
string, and a server that echoes request headers back would show the key to
the sandbox. Keep rules as narrow as the task needs, and read the log.

## Run it

```sh
cargo build --release -p ekant-agent --target x86_64-unknown-linux-musl
EKANT_TEST_DOCKER=1 \
EKANT_AGENT_PATH=target/x86_64-unknown-linux-musl/release/ekant-agent \
  cargo test -p ekant --test redteam -- --nocapture
```

For Firecracker, set the variables listed in `crates/ekant/tests/backends.rs`
and `EKANT_TEST_NETWORK=1`, with a root filesystem that has curl.
