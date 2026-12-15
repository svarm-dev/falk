# falk

Lightweight, zero-dependency, ultra-fast Rust CLI that wraps an AI coding agent
under a real PTY and acts as a runtime sentinel + FinOps circuit breaker.

## Install

Linux and macOS (x86_64 and arm64):

```bash
curl -fsSL https://raw.githubusercontent.com/svarm-dev/falk/main/install.sh | bash
```

That installs a prebuilt binary to `~/.local/bin/falk`. If no matching release
exists, the script builds from source with Cargo.

Pin a version or install elsewhere:

```bash
curl -fsSL https://raw.githubusercontent.com/svarm-dev/falk/main/install.sh | bash -s -- --version v0.1.0
curl -fsSL https://raw.githubusercontent.com/svarm-dev/falk/main/install.sh | bash -s -- --install-dir /usr/local/bin
```

Use the raw GitHub URL, not `/blob/…` — blob pages are HTML and will not run.

Claude Code does not print usage JSON on the TTY. `falk --hard-limit 0.50 -- claude` tails `~/.claude/projects/<cwd>/*.jsonl` for `message.usage` instead. Set `FALK_CLAUDE_JSONL=0` to disable.

## Observe one attempt

Use [`falk-observe`](docs/observe.md) to check a JSON usage report without
launching a command. It reads one line from stdin and returns a JSON summary
after EOF. A token limit only changes the reported signal.

Build and run the observer from a checkout.

```bash
cargo build --release --locked -p falk-cli --bin falk-observe
./target/release/falk-observe --max-tokens 12 <<'JSON'
{"version":1,"id":"example","attempt":"12345678-9abc-4def-8123-456789abcdef","work_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","phase":"proposal","elapsed_ms":42,"usage":{"input_tokens":10,"cached_input_tokens":7,"output_tokens":2}}
JSON
```

The example reports `"total_tokens":12` and `"signal":"token_limit"`.

## Dual identity

**Standalone (default).** Anyone can run falk with zero knowledge of Svärm:

```bash
falk --hard-limit 2.50 -- claude
falk -c falk.toml -- aider --yes-always
falk -- /bin/echo hello
```

The wrapped command becomes the session + process-group leader. Standalone
mode is fully useful on its own: raw-mode when stdin is a TTY, SIGINT /
SIGTERM / SIGWINCH forwarding, ANSI passthrough, and the child's exit status
is preserved. The terminal is restored on every path.

**Svärm mode (opt-in).** falk is also the missing mid-run enforcement layer
for [Svärm](https://github.com/svarm-dev/svarm). Enable it with `--svarm`,
`[svarm] enabled = true`, or `FALK_SVARM=true`.

- Outer interface is **plain stdio**, compatible with Svärm `Runner.Cli`
  `Port.open`.
- The inner agent still gets a **real PTY**.
- Side-channel is **NDJSON only**.
- falk **never** writes Task fields `status`, `wait_reason`,
  `pending_question`, or `attempts` — those belong to the Orchestrator.
- Svärm Budget is preflight-only. falk owns the mid-run hard kill:
  `killpg(SIGTERM)` → grace → `killpg(SIGKILL)`.

There is **no** compile-time or runtime dependency on Svärm or Elixir.

### Port-vs-PTY resize limitation

Svärm `Port.open` is a non-PTY pipe and cannot carry `SIGWINCH`. In Svärm
mode falk will not see parent-terminal resizes. The inner PTY is opened at
the configured `[pty]` size (or 24×80). This is a documented limitation, not
a failure.

## Configuration

Precedence: **CLI flags > `FALK_*` env > `falk.toml` > defaults**.

`[security] enforcement = "block"` (the default) and `enforcement = "kill"` both stop the child process group: `killpg(SIGTERM)`, then `[pty] kill_grace_ms`, then `killpg(SIGKILL)`. The NDJSON security verdict is `block` or `kill`, matching the mode. `enforcement = "warn"` records the finding and leaves the child running.

See [`falk.toml`](falk.toml) for every section: `[general]`, `[pty]`,
`[security]`, `[security.allowlist]`, `[security.blocklist]`,
`[security.network]`, `[security.redaction]`, `[finops]`, `[finops.loop]`,
`[finops.providers.*]`, `[svarm]`, `[tracing]`.

## Docs

- [Svärm mode & NDJSON contract](docs/svarm.md)
- [Example Svärm `agents.toml` wrappers](examples/agents.toml)

## Build

```bash
cargo install --git https://github.com/svarm-dev/falk falk-cli --locked
```

Or from a checkout:

```bash
cargo build --release
./target/release/falk --help
```
