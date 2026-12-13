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

The `zero` CLI verbs are: `resume`, `login`, `logout`, `doctor`,
`install`, `update`, `uninstall`, `service`, and `completion`.

> Note: the packaged installer is not wired yet — `zero install` is a
> placeholder that says so. Build from source for now; see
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
