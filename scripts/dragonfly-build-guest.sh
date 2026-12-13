#!/bin/sh
# Build and package exact sources inside the owned offline DragonFly guest.
set -eu
stage=inputs
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "EMULEBB_DFLY_RUST_FAILED $stage"; fi' EXIT

media=/mnt/input
work=/mnt/native
sha() { sha256 -q "$1"; }
test "$(sha "$media/checksums.txt")" = "$1"
mkdir "$work" "$work/builder" "$work/scratch"
tar -xf "$media/builder.tar" -C "$work/builder"
chown nobody "$work" "$work/scratch"
tools='--tool rustc=/usr/local/bin/rustc --tool cargo=/usr/local/bin/cargo --tool cc=/usr/bin/cc --tool ar=/usr/bin/ar'
python=/usr/local/bin/python3.14
builder="cd '$work/builder' && exec '$python' -B -m emule_workspace.bsd_native_source"

stage=toolchain
if ! su -m nobody -c "$builder admit-toolchain $tools --slug dragonfly-x64 --rust-version 1.98.1 \
    --material '$media/checksums.txt' sha256 '$1' \
    --material '$media/toolchain.json' sha256 '$(sha "$media/toolchain.json")' \
    --output-root '$work' --destination '$work/toolchain.json'" > "$work/toolchain.log" 2>&1; then
    if grep -Eq 'matching guest|pinned DragonFly release|selected BSD CPU' "$work/toolchain.log"; then
        stage=hostidentity
    elif grep -q 'Rust compiler differs from the exact native platform toolchain' "$work/toolchain.log"; then
        stage=rustidentity
    elif grep -q 'Cargo differs from the exact native compiler release' "$work/toolchain.log"; then
        stage=cargoidentity
    elif grep -q 'ModuleNotFoundError' "$work/toolchain.log"; then
        stage=pythonmodule
    elif grep -Eq '[Pp]ermission denied|restricted shell|authentication failure' "$work/toolchain.log"; then
        stage=toolpermissions
    elif grep -Eq 'No such file|regular executables' "$work/toolchain.log"; then
        stage=toolpath
    fi
    exit 1
fi

stage=build
if ! su -m nobody -c "$builder build $tools --slug dragonfly-x64 --archive '$media/source-bundle.tar.gz' \
    --expected-archive-sha256 '$(sha "$media/source-bundle.tar.gz")' --manifest '$media/source-bundle.json' \
    --expected-manifest-sha256 '$(sha "$media/source-bundle.json")' --toolchain-receipt '$work/toolchain.json' \
    --expected-toolchain-sha256 '$(sha "$work/toolchain.json")' --minimum-free-bytes 8589934592 --jobs 1 \
    --output-root '$work' --scratch-root '$work/scratch' --destination '$work/result' --diagnostics" > "$work/build.log" 2>&1; then
    if dmesg | grep -q 'was killed: out of swap space$'; then
        echo EMULEBB_DFLY_OUT_OF_SWAP
    fi
    grep -E '^EMULEBB_BSD_NATIVE_STAGE (authority|extract|pins|cargo|identity|abi|payload)$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_NATIVE_DIAGNOSTIC abi (architecture|reader|loader|search-path|libc|soname|library lib[a-zA-Z0-9_+.-]{1,93})$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_NATIVE_DIAGNOSTIC (cargo( (diskfull|permissions|manifest|source|dependency|offline|execute|rustprobe|killed|execformat|linker( (missing-library|undefined-symbol|unsupported-option|relocation|wrong-format|memory|signal|unknown) [a-zA-Z0-9_-]{1,72}( [a-zA-Z0-9_.$+-]{1,72})?)?|timeout|signal( (sigsegv|sigbus|sigabrt)( [a-zA-Z0-9_-]{1,72})?)?|crate [a-zA-Z0-9_-]{1,72}))?|buildscript [a-zA-Z0-9_-]{1,72}( exit [1-9][0-9]{0,2}| signal sig(segv|bus|abrt|kill))?|native [a-zA-Z0-9_-]{1,72} [a-zA-Z0-9_-]{1,72}\.[chSs] [0-9]{1,6}( (missing-include|directive|instruction|option|permissions|diskfull|memory|syntax|operand|register))?|rust (E[0-9]{4}|none) [a-zA-Z0-9_-]{1,72} [a-zA-Z0-9_-]{1,72}\.rs [0-9]{1,6})$' "$work/build.log" || :
    exit 1
fi

stage=package
echo 'EMULEBB_DFLY_RUST_STAGE package'
(
    cd "$work/builder"
    "$python" -B - "$work" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

from emule_workspace.dragonfly_native import build_dragonfly_native

work = Path(sys.argv[1])
receipt = work / "result/native-build.json"
record = json.loads(receipt.read_bytes())
pkg = Path("/mnt/pkg-static")

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

asset = build_dragonfly_native(
    payload=work / "result/payload", build_receipt=receipt, expected_receipt_sha256=sha(receipt),
    expected_source_sha=record["source"]["emulebbRust"]["commit"], version=record["version"],
    channel=record["channel"], pkg=pkg, pkg_sha256=sha(pkg),
    output_root=work, destination=work / "package",
)
(work / "asset-path").write_text(str(asset), encoding="ascii")
PY
) > "$work/package.log" 2>&1
asset=$(cat "$work/asset-path")
pkg() {
    env ASSUME_ALWAYS_YES=yes /mnt/pkg-static -C /mnt/offline-pkg.conf "$@"
}

stage=lifecycle
echo 'EMULEBB_DFLY_RUST_STAGE lifecycle'
mkdir "$work/profile"
printf 'owned profile data\n' > "$work/profile/sentinel"
profile_digest=$(sha "$work/profile/sentinel")
pkg add -q "$asset"
pkg check -s emulebb-rust
daemon=/usr/local/libexec/emulebb-rust/emulebb-rust
built="$work/result/payload/emulebb-rust"
built_digest=$(sha "$built")
test "$(sha "$daemon")" = "$built_digest"
test "$(su -m nobody -c '/usr/local/bin/emulebb-rust --version')" = "$("$built" --version)"
stage=runtime
mkdir "$work/harness" "$work/runtime"
tar -xf "$media/runtime-harness.tar" -C "$work/harness"
chown nobody "$work/runtime"
su -m nobody -c "'$python' -B '$work/harness/scripts/bsd-native-package-guest.py' \
    '/usr/local/libexec/emulebb-rust' '$work/runtime' '$work/result/native-build.json'" > "$work/runtime.log" 2>&1
cp "$work/runtime/report.json" "$work/package/native-runtime.json"
runtime_profile="$work/runtime/profile/emulebb-rust-metadata.db"
runtime_digest=$(sha "$runtime_profile")

if [ -f "$media/upgrade-baseline.json" ]; then
    stage=upgrade
    if ! /usr/local/bin/python3.12 -B "$work/harness/scripts/bsd-native-upgrade-guest.py" \
        "$media" "$work" "$asset" "dragonfly" > "$work/upgrade.log" 2>&1; then
        grep -E '^EMULEBB_BSD_RUNTIME_UPGRADE_STEP [a-z-]{1,32}$' "$work/upgrade.log" | tail -n 1
        grep -E '^EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE [a-z0-9-]{1,48}$' "$work/upgrade.log" | tail -n 1
        exit 1
    fi
fi

stage=remove
pkg delete -q emulebb-rust
test "$(sha "$runtime_profile")" = "$runtime_digest"
test ! -e "$daemon"
test "$(sha "$work/profile/sentinel")" = "$profile_digest"

stage=return
echo 'EMULEBB_DFLY_RUST_STAGE return'
# The only disk after the build scratch is the QEMU-owned 128 MiB return.
diskinfo /dev/da1 | grep -Eq '^/dev/da1 +blksize=512 +offset=0x0{12} size=0x000008000000 '
cp "$work/result/native-build.json" "$work/package/native-build.json"
name=${asset##*/}
set -- "$name" "$name.manifest.json" native-build.json native-runtime.json
if [ -f "$media/upgrade-baseline.json" ]; then
    set -- "$@" native-upgrade.json
fi
tar -cf "$work/package-return.tar" -C "$work/package" "$@"
bytes=$(stat -f %z "$work/package-return.tar")
test "$bytes" -gt 0 && test "$bytes" -le 134217728 && test "$((bytes % 512))" -eq 0
dd if="$work/package-return.tar" of=/dev/da1 bs=1m
sync
printf 'EMULEBB_DFLY_BUILD_OK %s %s %s %s\n' "$(sha "$work/result/native-build.json")" "$built_digest" \
    "$bytes" "$(sha "$work/package-return.tar")"
