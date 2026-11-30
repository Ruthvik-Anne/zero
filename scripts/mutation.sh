#!/usr/bin/env bash
# Mutation-testing gate (see docs/mutation-testing.md).
#
# Every mutant must be caught by the tests. A surviving mutant means a test is
# missing or too weak; fix the test, do not widen an exclusion.
#
# Usage:
#   scripts/mutation.sh                 # security-critical crates, full run
#   scripts/mutation.sh zero-secrets    # one package
#   scripts/mutation.sh zero-mesh       # transport/replay/multiplexing logic
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

packages=("$@")
if [ ${#packages[@]} -eq 0 ]; then
  packages=(zero-secrets zero-policy zero-model)
fi

command -v cargo-mutants >/dev/null 2>&1 || {
  echo "cargo-mutants is not installed." >&2
  echo "Install it with: cargo install cargo-mutants --locked" >&2
  exit 1
}

status=0
for package in "${packages[@]}"; do
  echo "== mutation testing ${package} =="
  # cargo-mutants exits non-zero when any mutant survives, times out, or the
  # baseline fails; all three must fail this gate.
  if ! cargo mutants -p "${package}" --no-shuffle --output "mutants.out/${package}"; then
    status=1
  fi
done

if [ "$status" -ne 0 ]; then
  echo "mutation gate FAILED: inspect mutants.out/<package>/missed.txt" >&2
  exit 1
fi
echo "mutation gate OK: every mutant was caught"
