# Releasing

These steps publish under the project owner's accounts, so the owner runs
them.

1. Update `CHANGELOG.md`, replacing "unreleased" with the date, and make
   sure `main` is green.
2. Tag and push: `git tag -a v0.1.0 -m "Ekant 0.1.0"` and
   `git push origin v0.1.0`. Then create the GitHub release from the tag
   with the changelog section as its notes.
3. Rust crates, in this order, since each depends on the one before:

   ```sh
   cargo publish -p ekant-proto
   cargo publish -p ekant-agent
   cargo publish -p ekant
   ```

4. Python, from `sdk/python`: `python3 -m build` and
   `python3 -m twine upload dist/*`.
5. TypeScript, from `sdk/typescript`: `npm ci && npm run build && npm publish`.

The names `ekant`, `ekant-proto` and `ekant-agent` were free on crates.io,
and `ekant` was free on PyPI and npm, when this was written.

For binaries, build the server for your platform with
`cargo build --release -p ekant` and the agent with
`cargo build --release -p ekant-agent --target x86_64-unknown-linux-musl`
(and `aarch64-unknown-linux-musl` for Arm hosts).
