# Mutation testing

Mutation testing measures whether the test suite *depends on* the code's
behaviour. `cargo-mutants` changes one expression at a time (negate a condition,
drop a `!`, replace `&&` with `||`, return `Ok(())` early, swap `+`/`-`, replace
a method call with its default) and runs the tests. A mutant that the tests
still accept is a **surviving mutant**: either a test is missing, a test asserts
too little, or the mutation is semantically equivalent to the original.

The rule for this repository is simple:

> A surviving mutant is a bug in the test suite. Fix the test. Do not widen an
> exclusion to make a run green.

An exclusion is acceptable only when the mutated code is genuinely equivalent
(for example, a formatting-only change) and the mutant is listed, with a reason,
in [Equivalent mutants](#equivalent-mutants).

## How to run

```bash
# once per machine
cargo install cargo-mutants --locked

# security-critical crates (the default)
scripts/mutation.sh                  # bash
scripts/mutation.ps1                 # PowerShell

# one crate
cargo mutants -p zero-secrets --no-shuffle

# list what would be mutated without running anything
cargo mutants -p zero-policy --list
```

Results land in `mutants.out/` (git-ignored):

| File | Meaning |
|---|---|
| `caught.txt` | Mutants the tests rejected. Good. |
| `missed.txt` | **Surviving mutants.** Each one needs a new or stronger test. |
| `timeout.txt` | Mutants that hung; usually a missing bound or a loop condition. Treat as a test gap. |
| `unviable.txt` | Mutants that did not compile; not interesting. |
| `log/` | Per-mutant diff and test output. Start here for a missed mutant. |

Watch the footer line `N mutants tested: X caught, Y missed, ...`. The gate fails
when `missed` or `timeout` is non-zero, and `cargo-mutants` exits non-zero for
exactly that reason, so CI needs no extra parsing.

## Scope

Mutation runs are expensive (one rebuild and one test run per mutant), so the
checked scope is the code where a silent change would be a security or business
regression:

| Crate | What is mutated | Why |
|---|---|---|
| `zero-secrets` | machine key protection, encrypted store, vault binding, sign-in, leak checks | a surviving mutant can leak or accept a credential |
| `zero-policy` | mobile approvals, digest binding, spend-once, policy classes | a surviving mutant can approve the wrong action |
| `zero-model` | pool validation, routing floors, free-model selection, cost accounting | a surviving mutant can route a turn to the wrong model or price |
| `zero-mesh` | framing, reassembly, replay windows, congestion, endpoint handshake | a surviving mutant can corrupt or replay a session stream |

Formatting (`Display`/`Debug` bodies), test helpers, binaries, and build scripts
are not mutated: `exclude_globs` in `.cargo/mutants.toml` covers the structural
cases, and nothing else is excluded by default. Redaction `Debug`/`Display`
implementations are deliberately **not** excluded, because the secret-leak tests
are supposed to catch a mutation that prints a secret.

## CI

`.github/workflows/mutation.yml` runs the three crates weekly, on demand, and on
pushes that touch the audited crates or the configuration. Each job uploads its
`mutants.out` directory as an artifact. The workflow fails if any mutant
survives, so a regression in test strength is visible without a human reading
the report.

## Equivalent mutants

Record each accepted equivalent here. Format: crate, location, mutation, why it
cannot be observed.

| Crate | Location | Mutation | Reason it cannot be observed |
|---|---|---|---|
| `zero-secrets` | `machine_key.rs` `PROTECT_FLAGS` (Windows DPAPI flags) | `\|` → `^` | The operands are the compile-time constants `0x1` (`CRYPTPROTECT_UI_FORBIDDEN`) and `0x4` (`CRYPTPROTECT_LOCAL_MACHINE`) with disjoint bits, so `0x1\|0x4 == 0x1^0x4 == 0x5` for every input. No test can distinguish the two expressions; the existing `PROTECT_FLAGS == 0x5` assertion passes under both. Accepted 2026-11-30. |

**Platform-blind survivors are not accepted here.** The 2026-11-30 Windows run
also missed `credentials.rs:275` (`restrict`), `machine_key.rs:165`
(`write_owner_only`), and `machine_key.rs:191` (`restrict`): all three mutate
`#[cfg(unix)]` code that is not compiled on a Windows host, so no Windows test
can observe them. They are **not** equivalent — the Linux suite asserts
owner-only permissions directly (`credentials.rs` save tests assert mode
`0o600` after every save; `machine_key.rs` mint tests assert the key file is
`0o600`), and the ubuntu-latest `mutation.yml` job must kill them. The
zero-secrets CI mutation run on Linux is the recorded adjudicator for these
three; if it misses one, the policy applies: strengthen the test, do not widen
an exclusion.

**The policy was vindicated (2026-11-30, B-23):** the Linux CI test run —
before mutation even ran — proved the `machine_key.rs:191 restrict` survivor
was a **real bug**: loading a legacy raw key on unix left it at its existing
(world-readable) mode because the migration path never called `restrict()`.
Fixed in the same commit as the finding; the unix migration now restricts to
0600, mirroring the Windows DPAPI rewrite, and WSL Ubuntu runs the
`machine_key` suite green. A surviving mutant on one platform is a defect or
a weak test somewhere — never noise.

## Current results

| Date | Crate | Mutants | Caught | Missed | Notes |
|---|---|---|---|---|---|
| 2026-11-26 | `zero-secrets` (machine_key, credentials, vault) | 222 | 180 | 26 (+3 timeouts, 13 unviable) | run 3, Windows host; gate failed — survivors drove the test hardening |
| 2026-11-30 | `zero-secrets` (machine_key, credentials, vault) | 218 | 202 | 4 (12 unviable, 0 timeouts) | run 4, Windows host, 72 min; 3 misses are uncompiled-on-Windows `cfg(unix)` code pending the Linux CI run, 1 is the accepted `PROTECT_FLAGS` equivalent above; all run-3 timeout survivors are gone |
