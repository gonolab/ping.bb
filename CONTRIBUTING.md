# Contributing

Thanks for wanting to help. This page says how to build and check a change,
and what a change should look like.

## Building

You need a current stable [Rust](https://rustup.rs/) and a C compiler: SQLite
and the TLS library are compiled in. The probe builds on Linux and macOS
only.

```bash
cargo build --workspace
```

The README's "Try it locally" shows how to run the API and a probe on one
machine.

## Checking a change

These are what CI runs on every push and pull request; run them before you
send a change:

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

```bash
cargo test --workspace
```

```bash
scripts/smoke.sh
```

The tests pass on a machine that may not send ICMP at all. `scripts/smoke.sh`
is the check that does send it: it starts an API and a probe from
`target/debug` and runs a ping, a traceroute, an MTR and an HTTP measurement
against your own machine. On Linux, give the probe `CAP_NET_RAW` first (see
"Permissions" in the README).

A change to how something behaves comes with a test that would fail without
it. If you could not check something, say so in the pull request: for
example a change to the probe's sockets that you only ran on macOS.

## Code

- Comments, log messages, documentation and commit messages are in English.
- Comment the reason, not the mechanics: why the code does what it does,
  what it guards against, what would break if it were written the obvious
  way.
- Error messages are for whoever runs the program. Say what went wrong and,
  where there is one, what to do about it.
- Keep a change to one thing. A fix and an unrelated tidy-up are two pull
  requests.
- A new dependency needs a reason in the pull request. The probe ships as
  one small binary and runs on other people's machines.
- When behavior that the README describes changes, change the README with
  it, including "Current limits".
- When what the API stores or logs about a caller changes, change the
  privacy page (`crates/api/web/privacy.html`) in the same pull request. It
  is a promise to the people who use the service.

## Commit messages

Start with a lowercase type and a colon, then say what the change does in
the imperative:

```
fix: keep the reply box open after a failed post
```

| Type | For |
|---|---|
| `feat:` | Something the software could not do before. |
| `fix:` | A bug. |
| `docs:` | Documentation only. |
| `refactor:` | A change of structure that changes no behavior. |
| `test:` | Tests and what runs them, CI included. |
| `perf:` | The same behavior, faster or smaller. |
| `style:` | Formatting only. |

The body, if there is one, says why the change was needed and anything a
reader of the diff would not guess.

## Releases

A release is a tag. Set `version` in the workspace's `Cargo.toml`, run
`cargo check` so that `Cargo.lock` follows, commit, and push a tag that
names the same version with a `v` in front:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

`.github/workflows/release.yml` then builds both binaries for Linux on
x86_64 and aarch64, linked statically against musl, runs the smoke test on
what it packed, and publishes a release with the two archives and their
`SHA256SUMS`. It refuses a tag that does not name the version in
`Cargo.toml`. Started by hand from the Actions tab it only builds, which is
how to try a change to the workflow or to `scripts/package.sh`.

`scripts/install-probe.sh`, `scripts/update-api.sh` and
`scripts/update-probes.sh` install from these archives, by the names the
workflow gives them and the files `scripts/package.sh` puts in them: rename
one and the scripts have to follow.

## License

The project is licensed under either of the [Apache License, Version
2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at the choice of
whoever uses it. Unless you say otherwise, what you contribute is licensed
the same way, without any additional terms or conditions.

## Security problems

Please do not open a public issue for something that could be used against a
running service or against the people hosting probes. Report it privately
through "Report a vulnerability" on the repository's Security tab.
