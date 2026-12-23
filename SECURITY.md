# Security

## Reporting a problem

Please report security problems privately through GitHub's
[security advisories](https://github.com/rajrr6/ekant/security/advisories/new)
for this repository, not in a public issue. Include what you found, how to
reproduce it and which version or commit you used. You will get an answer
within a week.

## What Ekant protects, and what it does not

See [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) for the threat model,
the review of each part, what was fixed, and the limits that remain. In
short: run untrusted code on the Firecracker backend, keep the API on
loopback or a private network with a key, and give sandboxes only the
network rules a task needs.
