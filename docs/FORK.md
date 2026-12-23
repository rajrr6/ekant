# Pause, fork and templates

## Pause and resume

`POST /v1/sandboxes/{id}/pause` stops a sandbox's CPUs. Its memory, files
and processes stay as they are, and calls to it get `409` until
`POST /v1/sandboxes/{id}/resume`. Its lifetime keeps running while paused.

## Fork

```sh
curl -X POST localhost:7070/v1/sandboxes/$ID/fork -H "Authorization: Bearer $KEY" -d '{"count": 10}'
```

Fork copies a running sandbox into up to 20 new ones, each with its own id,
lifetime, certificate authority and network log, and the original's
network rules and secrets. Use it to let an agent try several approaches
from the same point, or to set a sandbox up once and hand out copies.

- **Firecracker**: the sandbox pauses for a moment while its memory, VM
  state and disk are saved, then carries on. Each fork restores from that
  save with its memory mapped copy-on-write, so the copies share memory
  pages until they write to them, and every process keeps running: a
  server started in the original is already running in each fork.
  The save goes to `/dev/shm` when it has room for the VM's memory, so
  the original pauses for about 0.2 s and ten forks are all answering in
  about 0.35 s on a CI runner. Without room it goes to the work dir, which
  takes seconds.
- **Docker**: the container's files are saved with `docker commit`, and
  each fork is a new container from them. Running processes are not kept.

The answer lists the new sandboxes, and any that failed to start under
`errors`, so one failure does not lose the rest. Each fork's `forked_from`
names the original.

## Templates

```sh
curl -X POST localhost:7070/v1/sandboxes/$ID/template -H "Authorization: Bearer $KEY" -d '{"name": "py-with-deps"}'
curl -X POST localhost:7070/v1/sandboxes -H "Authorization: Bearer $KEY" -d '{"template": "py-with-deps"}'
```

A template is a saved sandbox that outlives it: install your packages once,
save, and start every later sandbox from there. It keeps the same things a
fork does on each backend, and its size: a sandbox from a template takes
the template's CPUs and memory. Templates are kept on disk (Firecracker) or
as images named `ekant-template:<name>` (Docker), so they survive a server
restart. `GET /v1/templates` lists them and `DELETE /v1/templates/{name}`
removes one. Sandboxes already started from it keep running.

Names are 1 to 64 lowercase letters, digits, `-` and `_`.

## Randomness

Sandboxes restored from one snapshot would otherwise start with the same
state in the kernel's random number generator, so two forks could produce
the same "random" keys. Every new sandbox, restored or not, gets 64 bytes
from the host's generator mixed into its own before anyone can use it, and
the kernel is told to reseed at once where the agent may do so (always in
Firecracker). The end-to-end tests check that forks read different
random bytes.
