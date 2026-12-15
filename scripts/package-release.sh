#!/bin/sh
# Build the local 1.0.0 release payload from a checkout.
#
# Mirrors the CLI half of .github/workflows/release.yml so a release can be
# prepared and verified offline. The Android AAB and the Ed25519 signature
# still require the release owner's secrets and offline signer.
#
# usage: sh scripts/package-release.sh [VERSION] [TARGET]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

VERSION=${1:-}
if [ -z "$VERSION" ]; then
    VERSION=$(awk '
        /^\[workspace\.package\]/ { in_pkg = 1; next }
        in_pkg && /^version[[:space:]]*=/ {
            gsub(/"/, "", $3); print $3; exit
        }
    ' Cargo.toml)
fi
[ -n "$VERSION" ] || { echo "package-release: could not read the workspace version" >&2; exit 1; }

TARGET=${2:-}
if [ -z "$TARGET" ]; then
    TARGET=$(rustc -vV | awk '/^host:/ { print $2 }')
fi
[ -n "$TARGET" ] || { echo "package-release: could not detect the host target" >&2; exit 1; }

echo "package-release: building zero $VERSION for $TARGET"
cargo build --release -p zero-cli

mkdir -p dist
EXE=target/release/zero
[ -x "$EXE" ] || { echo "package-release: $EXE is missing" >&2; exit 1; }

ARCHIVE="zero-$VERSION-$TARGET.tar.gz"
SHA256=$(sha256sum "$EXE" | awk '{print $1}')
BYTES=$(wc -c <"$EXE" | tr -d ' ')
GIT_SHA=$(git rev-parse HEAD 2>/dev/null || echo unknown)

tar -czf "dist/$ARCHIVE" -C target/release zero
ARCHIVE_SHA256=$(sha256sum "dist/$ARCHIVE" | awk '{print $1}')
printf '%s  %s\n' "$ARCHIVE_SHA256" "$ARCHIVE" >"dist/$ARCHIVE.sha256"
printf '%s\n' "$SHA256" >dist/zero-cli.sha256
cp install.sh dist/install.sh
chmod 755 dist/install.sh

cat >dist/zero-cli-manifest-inputs.json <<EOF
{
  "schema_version": 1,
  "version": "$VERSION",
  "git_sha": "$GIT_SHA",
  "target": "$TARGET",
  "channel": "stable",
  "artifact": "$ARCHIVE",
  "sha256": "$SHA256",
  "archive_sha256": "$ARCHIVE_SHA256",
  "bytes": $BYTES,
  "note": "inputs for assemble_release_set; the offline signer produces the signed manifest"
}
EOF

cat >dist/zero-cli-sbom.json <<EOF
{
  "schema_version": 1,
  "product": "zero",
  "version": "$VERSION",
  "profile": "release",
  "target": "$TARGET",
  "artifact": "$ARCHIVE",
  "sha256": "$SHA256",
  "bytes": $BYTES,
  "components": [
    {
      "name": "zero",
      "version": "$VERSION",
      "licence": "see package metadata",
      "source": "workspace"
    }
  ]
}
EOF

echo "package-release: wrote"
echo "  dist/$ARCHIVE"
echo "  dist/$ARCHIVE.sha256  ($ARCHIVE_SHA256)"
echo "  dist/zero-cli.sha256  ($SHA256)"
echo "  dist/zero-cli-manifest-inputs.json"
echo "  dist/zero-cli-sbom.json"
echo "  dist/install.sh"
echo
echo "Next: verify dist/install.sh against a local mirror, then create the release tag:"
echo "  git tag -a v$VERSION -m 'Zero $VERSION'"
