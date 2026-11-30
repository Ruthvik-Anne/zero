# Mutation-testing gate (see docs/mutation-testing.md).
#
# Every mutant must be caught. A surviving mutant means a test is missing or
# too weak; fix the test rather than widening an exclusion.
param(
    [string[]]$Packages = @("zero-secrets", "zero-policy", "zero-model"),
    [switch]$List
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    if (-not (Get-Command cargo-mutants -ErrorAction SilentlyContinue)) {
        Write-Error "cargo-mutants is not installed. Install it with: cargo install cargo-mutants --locked"
    }

    $status = 0
    foreach ($package in $Packages) {
        Write-Host "== mutation testing $package =="
        $arguments = @("mutants", "-p", $package, "--no-shuffle", "--output", "mutants.out/$package")
        if ($List) { $arguments += "--list" }
        & cargo @arguments
        if ($LASTEXITCODE -ne 0) { $status = 1 }
    }

    if ($status -ne 0) {
        Write-Error "mutation gate FAILED: inspect mutants.out/<package>/missed.txt"
    }
    Write-Host "mutation gate OK: every mutant was caught"
}
finally {
    Pop-Location
}
