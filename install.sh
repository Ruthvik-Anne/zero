#!/bin/sh
# Zero installer.
#
# Downloads a published Zero GitHub release, verifies its SHA-256, and installs
# the `zero` executable without administrator rights. POSIX sh only: no Node,
# no Python, and no package manager.
#
#   curl -fsSL https://raw.githubusercontent.com/Ruthvik-Anne/zero/main/install.sh | sh
#
# Environment:
#   ZERO_GITHUB_REPO   owner/repo to download from (default Ruthvik-Anne/zero)
#   ZERO_VERSION       version to install (default: the latest release)
#   ZERO_PREFIX        install root (default: $HOME/.local; binary in bin/)
#   ZERO_TARGET        override the platform triple (for testing or packaging)
#   ZERO_BASE_URL      override the release download base URL (for mirrors)
#   ZERO_ALLOW_INSECURE=1  allow a plain-http mirror (never for github.com)
#   ZERO_PLAIN=1       disable colour
#   ZERO_FORCE=1       replace an existing binary with different content
#   ZERO_UPDATE_PATH=1 append the bin directory to a shell profile
#   ZERO_NO_PATH=1     never print PATH guidance or edit a profile
#
# Flags: --version V --prefix DIR --repo OWNER/REPO --base-url URL --force
#        --plain --update-path --no-path --uninstall --help
#
# Exit codes: 0 installed/already installed; 2 usage; 3 refused (checksum,
# lock, conflict, permissions); 4 missing tool or download/I/O failure.

set -eu
umask 022

PROG=zero-install
REPO="${ZERO_GITHUB_REPO:-Ruthvik-Anne/zero}"
VERSION="${ZERO_VERSION:-latest}"
PREFIX="${ZERO_PREFIX:-}"
BASE_URL="${ZERO_BASE_URL:-}"
TARGET="${ZERO_TARGET:-}"
PLAIN="${ZERO_PLAIN:-0}"
FORCE="${ZERO_FORCE:-0}"
UPDATE_PATH="${ZERO_UPDATE_PATH:-0}"
NO_PATH="${ZERO_NO_PATH:-0}"
ALLOW_INSECURE="${ZERO_ALLOW_INSECURE:-0}"
UNINSTALL=0

WORKDIR=
LOCK=
LOCK_HELD=0
TMP_FILE=
BINARY=
BINARY_SHA=

say() { printf '%s%s%s\n' "$BOLD" "$*" "$RESET"; }
note() { printf '%s%s%s\n' "$DIM" "$*" "$RESET"; }
warn() { printf '%s\n' "$*" >&2; }
die() { warn "$PROG: $*"; exit 4; }
refuse() { warn "$PROG: $*"; exit 3; }
usage_error() { warn "$PROG: $*"; warn "run '$PROG --help' for the flags"; exit 2; }

usage() {
    cat <<'USAGE'
usage: sh install.sh [options]

Download and install the Zero CLI from a GitHub release.

options:
  --version VERSION   install a specific release (default: latest)
  --prefix DIR        install root; the binary goes to DIR/bin (default: $HOME/.local)
  --repo OWNER/REPO   GitHub repository (default: Ruthvik-Anne/zero)
  --base-url URL      release download base URL (mirrors, offline tests)
  --force             replace an existing binary with different content
  --plain             disable colour
  --update-path       append the bin directory to ~/.profile or ~/.zshrc
  --no-path           never print PATH guidance or edit a profile
  --uninstall         remove the installed binary; user data is kept
  --help              print this help

safety:
  the release checksum is verified before anything is written, the install is
  staged and renamed atomically, a lock refuses concurrent installs, and
  INT/TERM/EXIT traps clean up. No prompts are shown; it works without a TTY.
USAGE
}

cleanup() {
    if [ -n "${TMP_FILE:-}" ] && [ -e "$TMP_FILE" ]; then
        rm -f "$TMP_FILE" 2>/dev/null || true
    fi
    if [ "${LOCK_HELD:-0}" = 1 ] && [ -n "${LOCK:-}" ]; then
        rm -f "$LOCK/pid" 2>/dev/null || true
        rmdir "$LOCK" 2>/dev/null || true
    fi
    if [ -n "${WORKDIR:-}" ] && [ -d "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) [ "$#" -ge 2 ] || usage_error "--version needs a value"; VERSION=$2; shift 2 ;;
        --prefix) [ "$#" -ge 2 ] || usage_error "--prefix needs a value"; PREFIX=$2; shift 2 ;;
        --repo) [ "$#" -ge 2 ] || usage_error "--repo needs a value"; REPO=$2; shift 2 ;;
        --base-url) [ "$#" -ge 2 ] || usage_error "--base-url needs a value"; BASE_URL=$2; shift 2 ;;
        --force) FORCE=1; shift ;;
        --plain) PLAIN=1; shift ;;
        --update-path) UPDATE_PATH=1; shift ;;
        --no-path) NO_PATH=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) usage_error "unknown option '$1'" ;;
    esac
done

if [ -t 1 ] && [ "$PLAIN" != 1 ] && [ "${TERM:-}" != dumb ]; then
    BOLD=$(printf '\033[1m')
    DIM=$(printf '\033[2m')
    RESET=$(printf '\033[0m')
else
    BOLD= DIM= RESET=
fi

case "$REPO" in
    */*) ;;
    *) usage_error "--repo must be owner/repo" ;;
esac

if [ -z "$PREFIX" ]; then
    [ -n "${HOME:-}" ] || die "HOME is not set; pass --prefix explicitly"
    PREFIX=$HOME/.local
fi
while [ "$PREFIX" != "/" ] && [ "${PREFIX%/}" != "$PREFIX" ]; do
    PREFIX=${PREFIX%/}
done
case "$PREFIX" in
    /*) ;;
    *) usage_error "--prefix must be an absolute path" ;;
esac
if [ "$PREFIX" = "/" ]; then
    refuse "refusing to install into the filesystem root; choose '$HOME/.local'"
fi

INSTALL_DIR=$PREFIX/bin
TARGET_BIN=$INSTALL_DIR/zero

if [ "$UNINSTALL" = 1 ]; then
    if [ -e "$TARGET_BIN" ]; then
        rm -f "$TARGET_BIN" || die "could not remove $TARGET_BIN"
        say "removed $TARGET_BIN"
    else
        say "not installed: $TARGET_BIN"
    fi
    say "Kept: user data and configuration."
    exit 0
fi

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        die "no sha256sum, shasum, or openssl is available to verify the download"
    fi
}

fetch() {
    url=$1
    dest=$2
    case "$url" in
        http://*)
            [ "$ALLOW_INSECURE" = 1 ] || refuse "refusing an insecure download URL: $url (set ZERO_ALLOW_INSECURE=1 for a trusted mirror)"
            ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl --retry 5 --retry-delay 1 --retry-connrefused -fL -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --tries=5 --timeout=30 -O "$dest" "$url"
    else
        die "curl or wget is required to download $url"
    fi
}

try_fetch() {
    fetch "$1" "$2" 2>/dev/null
}

latest_version() {
    command -v curl >/dev/null 2>&1 || die "set ZERO_VERSION (curl is required to resolve the latest release)"
    url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") \
        || die "could not resolve the latest release for $REPO"
    tag=${url##*/}
    [ "$tag" != "latest" ] || die "could not resolve the latest release tag for $REPO"
    printf '%s' "${tag#v}"
}

detect_target() {
    if [ -n "$TARGET" ]; then
        printf '%s' "$TARGET"
        return 0
    fi
    os=$(uname -s)
    arch=$(uname -m)
    case "$os:$arch" in
        Linux:x86_64|Linux:amd64) printf '%s' "x86_64-unknown-linux-gnu" ;;
        Linux:aarch64|Linux:arm64) printf '%s' "aarch64-unknown-linux-gnu" ;;
        Darwin:x86_64) printf '%s' "x86_64-apple-darwin" ;;
        Darwin:arm64) printf '%s' "aarch64-apple-darwin" ;;
        *) die "unsupported platform $os/$arch; build from source (see docs/install.md)" ;;
    esac
}

if [ "$VERSION" = "latest" ] || [ -z "$VERSION" ]; then
    VERSION=$(latest_version)
fi
VERSION=${VERSION#v}
case "$VERSION" in
    ''|*[!0-9A-Za-z.+-]*) usage_error "invalid version '$VERSION'" ;;
esac
TARGET=$(detect_target)

if [ -z "$BASE_URL" ]; then
    BASE_URL="https://github.com/$REPO/releases/download/v$VERSION"
fi
ARCHIVE="zero-$VERSION-$TARGET.tar.gz"

say "Installing Zero $VERSION"
note "  platform $TARGET"
note "  from     $BASE_URL/$ARCHIVE"

WORKDIR=$(mktemp -d 2>/dev/null || mktemp -d -t zero-install) || die "could not create a temporary directory"
mkdir -p "$WORKDIR/out"

fetch "$BASE_URL/$ARCHIVE" "$WORKDIR/$ARCHIVE" || die "could not download $BASE_URL/$ARCHIVE"

archive_verified=0
if try_fetch "$BASE_URL/$ARCHIVE.sha256" "$WORKDIR/$ARCHIVE.sha256"; then
    expected=$(awk 'NR==1 {print $1}' "$WORKDIR/$ARCHIVE.sha256")
    case "$expected" in
        ''|*[!0-9a-f]*) die "the release checksum file is malformed" ;;
    esac
    actual=$(sha256 "$WORKDIR/$ARCHIVE") || die "could not hash the downloaded archive"
    [ "$actual" = "$expected" ] || refuse "archive checksum mismatch: expected $expected, got $actual"
    archive_verified=1
fi

tar -xzf "$WORKDIR/$ARCHIVE" -C "$WORKDIR/out" || die "could not extract $ARCHIVE"
BINARY="$WORKDIR/out/zero"
[ -f "$BINARY" ] || die "the archive does not contain a 'zero' executable"
chmod 755 "$BINARY" 2>/dev/null || true
BINARY_SHA=$(sha256 "$BINARY") || die "could not hash the extracted binary"

binary_manifest=0
if try_fetch "$BASE_URL/zero-cli.sha256" "$WORKDIR/zero-cli.sha256"; then
    expected=$(awk 'NR==1 {print $1}' "$WORKDIR/zero-cli.sha256")
    case "$expected" in
        ''|*[!0-9a-f]*) die "the binary checksum file is malformed" ;;
    esac
    [ "$BINARY_SHA" = "$expected" ] || refuse "binary checksum mismatch: expected $expected, got $BINARY_SHA"
    binary_manifest=1
fi

if [ "$archive_verified" != 1 ] && [ "$binary_manifest" != 1 ]; then
    refuse "the release publishes no checksum for $ARCHIVE; refusing an unverified install"
fi

ensure_writable() {
    probe=$INSTALL_DIR
    while [ ! -e "$probe" ]; do
        parent=$(dirname "$probe")
        [ "$parent" = "$probe" ] && break
        probe=$parent
    done
    [ -d "$probe" ] && [ -w "$probe" ] || refuse "cannot write $INSTALL_DIR without administrator rights; choose a user prefix with --prefix"
}

acquire_lock() {
    LOCK=$PREFIX/.zero-install.lock
    if mkdir "$LOCK" 2>/dev/null; then
        printf '%s\n' "$$" >"$LOCK/pid" || die "could not write the install lock"
        LOCK_HELD=1
        return 0
    fi
    owner=
    if [ -f "$LOCK/pid" ]; then
        owner=$(cat "$LOCK/pid" 2>/dev/null || true)
    fi
    case "$owner" in ''|*[!0-9]*) owner= ;; esac
    if [ -n "$owner" ] && kill -0 "$owner" 2>/dev/null; then
        refuse "another install is running for $PREFIX (pid $owner)"
    fi
    rm -f "$LOCK/pid" 2>/dev/null || true
    rmdir "$LOCK" 2>/dev/null || refuse "could not clear the stale install lock at $LOCK"
    mkdir "$LOCK" 2>/dev/null || refuse "another install took the lock for $PREFIX"
    printf '%s\n' "$$" >"$LOCK/pid" || die "could not write the install lock"
    LOCK_HELD=1
}

path_guidance() {
    if [ "$NO_PATH" = 1 ]; then
        return 0
    fi
    case ":${PATH:-}:" in
        *":$INSTALL_DIR:"*) return 0 ;;
    esac
    if [ "$UPDATE_PATH" = 1 ]; then
        profile="$HOME/.profile"
        case "${SHELL:-}" in *zsh) profile="$HOME/.zshrc" ;; esac
        line="export PATH=\"$INSTALL_DIR:\$PATH\""
        if [ -f "$profile" ] && grep -Fqx "$line" "$profile" 2>/dev/null; then
            note "  PATH already configured in $profile"
        else
            printf '\n# Added by the Zero installer\n%s\n' "$line" >>"$profile" || warn "could not update $profile"
            note "  added $INSTALL_DIR to PATH in $profile (open a new shell)"
        fi
        return 0
    fi
    cat <<EOF

$INSTALL_DIR is not on your PATH. Add it with:

  export PATH="$INSTALL_DIR:\$PATH"

or re-run with --update-path.
EOF
}

ensure_writable
mkdir -p "$INSTALL_DIR" 2>/dev/null || refuse "cannot create $INSTALL_DIR without administrator rights"
[ -w "$INSTALL_DIR" ] || refuse "cannot write $INSTALL_DIR; choose a user prefix with --prefix"
acquire_lock

if [ -e "$TARGET_BIN" ]; then
    existing=$(sha256 "$TARGET_BIN" || true)
    if [ "$existing" = "$BINARY_SHA" ]; then
        chmod 755 "$TARGET_BIN" 2>/dev/null || true
        say "already installed: $TARGET_BIN (identical sha256)"
        path_guidance
        exit 0
    fi
    [ "$FORCE" = 1 ] || refuse "$TARGET_BIN already exists with different content; pass --force to replace it"
    say "replacing $TARGET_BIN (--force)"
fi

TMP_FILE=$INSTALL_DIR/.zero.tmp.$$
cp "$BINARY" "$TMP_FILE" || die "could not stage the binary in $INSTALL_DIR"
chmod 755 "$TMP_FILE" || die "could not make the staged binary executable"
staged=$(sha256 "$TMP_FILE") || die "could not verify the staged binary"
[ "$staged" = "$BINARY_SHA" ] || die "the staged copy does not match the verified download"
mv -f "$TMP_FILE" "$TARGET_BIN" || die "could not move the binary into place"
TMP_FILE=

say "installed $TARGET_BIN"
note "  sha256 $BINARY_SHA"
path_guidance
say ""
say "Verify with: $TARGET_BIN --version"
exit 0
