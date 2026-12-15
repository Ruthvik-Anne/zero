#!/bin/sh
# Exercise install.sh against a local release mirror. No network required.
#
# usage: sh scripts/test-install.sh [DIST_DIR]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DIST=${1:-$ROOT/dist}
INSTALLER=$ROOT/install.sh
VERSION=$(awk '
    /^\[workspace\.package\]/ { in_pkg = 1; next }
    in_pkg && /^version[[:space:]]*=/ { gsub(/"/, "", $3); print $3; exit }
' "$ROOT/Cargo.toml")
TARGET=x86_64-unknown-linux-gnu
ARCHIVE="zero-$VERSION-$TARGET.tar.gz"

[ -f "$DIST/$ARCHIVE" ] || { echo "test-install: run scripts/package-release.sh first ($DIST/$ARCHIVE missing)" >&2; exit 1; }

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

PORT=$((20000 + ($$ % 20000)))
start_mirror() {
    dir=$1
    python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$dir" >"$WORK/server.log" 2>&1 &
    SERVER_PID=$!
    i=0
    while [ "$i" -lt 50 ]; do
        if curl -fsS "http://127.0.0.1:$PORT/$ARCHIVE.sha256" >/dev/null 2>&1; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    echo "test-install: mirror did not start" >&2
    cat "$WORK/server.log" >&2 || true
    exit 1
}
stop_mirror() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=
}

fail() { echo "test-install: FAIL: $*" >&2; exit 1; }

run_installer() {
    prefix=$1
    shift
    ZERO_VERSION=$VERSION \
    ZERO_TARGET=$TARGET \
    ZERO_BASE_URL="http://127.0.0.1:$PORT" \
    ZERO_ALLOW_INSECURE=1 \
    ZERO_PREFIX="$prefix" \
    sh "$INSTALLER" --plain --no-path "$@"
}

start_mirror "$DIST"

echo "test-install: fresh install"
PREFIX1=$WORK/prefix1
run_installer "$PREFIX1" >"$WORK/fresh.log" 2>&1 || { cat "$WORK/fresh.log"; fail "fresh install failed"; }
[ -x "$PREFIX1/bin/zero" ] || fail "binary was not installed"
out=$("$PREFIX1/bin/zero" --version) || fail "installed binary does not run"
case "$out" in
    "zero $VERSION "*) ;;
    *) fail "unexpected --version output: $out" ;;
esac

echo "test-install: idempotent reinstall"
run_installer "$PREFIX1" >"$WORK/again.log" 2>&1 || { cat "$WORK/again.log"; fail "reinstall failed"; }
grep -q "already installed" "$WORK/again.log" || fail "reinstall did not report the identical binary"

echo "test-install: checksum refusal"
BAD=$WORK/bad
mkdir -p "$BAD"
cp "$DIST"/* "$BAD"/
printf '%064d  %s\n' 0 "$ARCHIVE" >"$BAD/$ARCHIVE.sha256"
stop_mirror
start_mirror "$BAD"
PREFIX2=$WORK/prefix2
if run_installer "$PREFIX2" >"$WORK/bad.log" 2>&1; then
    cat "$WORK/bad.log"
    fail "installer accepted a bad archive checksum"
fi
grep -q "checksum mismatch" "$WORK/bad.log" || { cat "$WORK/bad.log"; fail "no checksum-mismatch message"; }
[ ! -e "$PREFIX2/bin/zero" ] || fail "a refused install wrote a binary"

echo "test-install: binary manifest refusal"
BAD2=$WORK/bad2
mkdir -p "$BAD2"
cp "$DIST"/* "$BAD2"/
printf '%064d\n' 0 >"$BAD2/zero-cli.sha256"
stop_mirror
start_mirror "$BAD2"
PREFIX3=$WORK/prefix3
if run_installer "$PREFIX3" >"$WORK/bad2.log" 2>&1; then
    cat "$WORK/bad2.log"
    fail "installer accepted a bad binary checksum"
fi
grep -q "binary checksum mismatch" "$WORK/bad2.log" || { cat "$WORK/bad2.log"; fail "no binary-mismatch message"; }
[ ! -e "$PREFIX3/bin/zero" ] || fail "a refused install wrote a binary"

echo "test-install: uninstall keeps data"
mkdir -p "$PREFIX1/data-marker"
: >"$PREFIX1/data-marker/keep"
run_installer "$PREFIX1" --uninstall >"$WORK/uninstall.log" 2>&1 || { cat "$WORK/uninstall.log"; fail "uninstall failed"; }
[ ! -e "$PREFIX1/bin/zero" ] || fail "uninstall left the binary"
[ -f "$PREFIX1/data-marker/keep" ] || fail "uninstall removed user data"

echo "test-install: ok"
