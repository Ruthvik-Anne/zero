# Zero

Zero is a Rust workspace implementing a coding and research agent: a
policy-gated agent loop, daemon-backed sessions, a terminal UI, tools,
MCP support, scheduling/tasks, a Python kernel integration, web and
multimodal support, mesh/teleport, and diagnostics (`zero doctor`).

The normative documents live at the repository root:

| Document | Owns |
|---|---|
| [`features.md`](features.md) | Requirements (Part 10 is normative) |
| [`architecture.md`](architecture.md) | Design: crates, protocols, state machines |
| [`plan.md`](plan.md) | Order, milestones, gates, risk |
| [`tasks.md`](tasks.md) | Verifiable units with requirement references |

See [`docs/README.md`](docs/README.md) for the full documentation index,
including install, configuration, troubleshooting, and testing guides.

## Prerequisites

- **Rust 1.88 or newer** and Cargo (the workspace sets `rust-version = "1.88"`)
- **Git** (used for cloning and project-root detection)
- **Python 3 with `ipykernel`** — optional, only for kernel execution;
  `zero`, `zero doctor`, and file work run without it

There is no Node runtime requirement. See [`docs/install.md`](docs/install.md)
for per-OS notes (Windows/macOS/Linux toolchains and credential stores).

## Install a release

```sh
curl -fsSL https://raw.githubusercontent.com/Ruthvik-Anne/zero/main/install.sh | sh
```

The installer downloads the matching GitHub release archive, verifies its
SHA-256, and installs `zero` to `$HOME/.local/bin` without administrator
rights. Pin a version or a prefix with `ZERO_VERSION=1.0.0` and
`ZERO_PREFIX=/path`. See [`docs/install.md`](docs/install.md) for flags and
mirrors.

## Build and run from source

```bash
git clone https://github.com/Ruthvik-Anne/zero.git
cd zero
cargo build --workspace
cargo build -p zero-cli --release
```

Binaries land in `target/release/` (`zero`, `zero-doctor`). Run from the
source tree without installing:

```bash
cargo run -p zero-cli --bin zero -- --help
cargo run -p zero-cli --bin zero -- doctor
```

The `zero` CLI verbs are: `resume`, `login`, `logout`, `doctor`, `factory`,
`install`, `update`, `uninstall`, `service`, and `completion`.

## Run the SWE factory

`zero factory` runs one full-scale agent loop against a repository using a
local Ollama model. It probes `/api/show` for tool support, registers
workspace-confined file and shell tools, and writes a durable session,
journal, and run summary:

```sh
zero factory \
  --workspace /path/to/repo \
  --goal "Fix the failing pagination test and keep the suite green" \
  --task "Fix list_entries to return all matching rows" \
  --model kat-coder:35b \
  --mode auto
```

Artifacts default to `<data-dir>/sessions/<name>.jsonl`,
`<name>.journal.jsonl`, and `<data-dir>/runs/<name>.json`. Session records carry
`ts` epoch milliseconds and `ts_iso` UTC timestamps; model reasoning is stored
as durable `thinking` entries with `thinking_bytes` on each turn and the run
summary. Pass
`--data-dir DIR` to choose the root, `--no-delegate` to disable subagents,
`--max-turns`, `--max-wall-secs`, `--timeout-secs`, `--session`, and
`--resume` to tune or continue a run. Run `zero factory --help` for the full
flag list.

> The supported packaged install is the release `install.sh` above. The
> in-process `zero install` verb remains a placeholder; see
> [`docs/install.md`](docs/install.md) and [`docs/packaging.md`](docs/packaging.md).

## Tests and checks

```bash
cargo test --workspace
cargo run -p xtask -- check-docs
```

`check-docs` runs the documentation traceability and crate-direction
gates. See [`docs/testing.md`](docs/testing.md) for all test layers.

## Repository layout

The workspace has 24 crates under `crates/`:

- Core: `zero-types`, `zero-store`, `zero-policy`, `zero-actions`,
  `zero-fs`, `zero-tasks`, `zero-sched`, `zero-agent`, `zero-kernel`,
  `zero-model`, `zero-secrets`
- Interfaces: `zero-web`, `zero-mcp`, `zero-review`, `zero-halcyon`,
  `zero-mesh`, `zero-mm`, `zero-tui`, `zero-daemon-app`, `zero-daemon`,
  `zero-doctor`, `zero-cli`, `zero-arch`
- Tooling: `xtask`

## License

Licensed under the GNU General Public License, version 2 only
(`GPL-2.0-only`). See [`LICENSE`](LICENSE) for the full text.
