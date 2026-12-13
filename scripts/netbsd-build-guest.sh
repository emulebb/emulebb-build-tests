#!/bin/sh
# Build the exact application and exercise its native package on the sealed guest.
set -eu
stage=inputs
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "EMULEBB_NETBSD_RUST_FAILED $stage"; fi' EXIT

case "$(uname -p)" in
    x86_64) architecture=x64 ;;
    aarch64) architecture=arm64 ;;
    *) exit 1 ;;
esac
test "$(uname -sr)" = 'NetBSD 11.1'
media=/mnt/input
work=/mnt/native
sha() { sha256 -q "$1"; }
test "$(sha "$media/checksums.txt")" = "$1"
export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:+$LD_LIBRARY_PATH:}/usr/pkg/lib"
mkdir "$work" "$work/builder" "$work/scratch"
tar -xf "$media/builder.tar" -C "$work/builder"
chown nobody "$work" "$work/scratch"
tools='--tool rustc=/mnt/rust/bin/rustc --tool cargo=/mnt/rust/bin/cargo --tool cc=/usr/bin/cc --tool ar=/usr/bin/ar'
python=/usr/pkg/bin/python3.14
builder="cd '$work/builder' && exec '$python' -B -m emule_workspace.bsd_native_source"

stage=toolchain
su -m nobody -c "$builder admit-toolchain $tools --slug netbsd-$architecture --rust-version 1.98.1 \
    --material '$media/checksums.txt' sha256 '$1' \
    --material '$media/pkgsrc-inputs.json' sha256 '$(sha "$media/pkgsrc-inputs.json")' \
    --output-root '$work' --destination '$work/toolchain.json'" > "$work/toolchain.log" 2>&1

stage=build
jobs=2
if [ "$architecture" = arm64 ]; then jobs=3; fi
echo 'EMULEBB_NETBSD_RUST_STAGE compile'
# The stock root has limited space for unprivileged compiler temporaries.
if ! TMPDIR="$work/scratch" su -m nobody -c "$builder build $tools --slug netbsd-$architecture --archive '$media/source-bundle.tar.gz' \
    --expected-archive-sha256 '$(sha "$media/source-bundle.tar.gz")' --manifest '$media/source-bundle.json' \
    --expected-manifest-sha256 '$(sha "$media/source-bundle.json")' --toolchain-receipt '$work/toolchain.json' \
    --expected-toolchain-sha256 '$(sha "$work/toolchain.json")' --minimum-free-bytes 8589934592 --jobs $jobs \
    --output-root '$work' --scratch-root '$work/scratch' --destination '$work/result' --diagnostics" > "$work/build.log" 2>&1; then
    grep -E '^EMULEBB_BSD_NATIVE_STAGE (authority|extract|pins|cargo|identity|abi|payload)$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_NATIVE_DIAGNOSTIC abi (architecture|reader|loader|search-path|libc|soname|library lib[a-zA-Z0-9_+.-]{1,93})$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_CARGO_PROGRESS [0-9]{1,5} [0-9]{1,5} [A-Za-z0-9_-]{1,72}$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_NATIVE_DIAGNOSTIC (cargo( (diskfull|permissions|manifest|source|dependency|offline|execute|rustprobe|killed|execformat|linker( (missing-library|undefined-symbol|unsupported-option|relocation|wrong-format|memory|signal|unknown) [a-zA-Z0-9_-]{1,72}( [a-zA-Z0-9_.$+-]{1,72})?)?|timeout|signal( (sigsegv|sigbus|sigabrt)( [a-zA-Z0-9_-]{1,72})?)?|crate [a-zA-Z0-9_-]{1,72}))?|buildscript [a-zA-Z0-9_-]{1,72}( exit [1-9][0-9]{0,2}| signal sig(segv|bus|abrt|kill))?|native [a-zA-Z0-9_-]{1,72} [a-zA-Z0-9_-]{1,72}\.[chSs] [0-9]{1,6}( (missing-include|directive|instruction|option|permissions|diskfull|memory|syntax|operand|register))?|rust (E[0-9]{4}|none) [a-zA-Z0-9_-]{1,72} [a-zA-Z0-9_-]{1,72}\.rs [0-9]{1,6})$' "$work/build.log" || :
    exit 1
fi

stage=package
echo 'EMULEBB_NETBSD_RUST_STAGE package'
(
    cd "$work/builder"
    "$python" -B - "$work" "$architecture" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

from emule_workspace.netbsd_native import build_netbsd_native

work = Path(sys.argv[1])
receipt = work / "result/native-build.json"
record = json.loads(receipt.read_bytes())
pkg_create = Path("/usr/sbin/pkg_create")

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

asset = build_netbsd_native(
    payload=work / "result/payload", build_receipt=receipt, expected_receipt_sha256=sha(receipt),
    expected_source_sha=record["source"]["emulebbRust"]["commit"], version=record["version"],
    channel=record["channel"], architecture=sys.argv[2],
    pkg_create=pkg_create, pkg_create_sha256=sha(pkg_create), output_root=work, destination=work / "package",
)
(work / "asset-path").write_text(str(asset), encoding="ascii")
PY
) > "$work/package.log" 2>&1
asset=$(cat "$work/asset-path")
pkgname=$("$python" -B -c 'import json,sys; print("emulebb-rust-" + json.load(open(sys.argv[1]))["pkgVersion"])' "$asset.manifest.json")
ln "$asset" "$work/$pkgname.tgz"

stage=lifecycle
mkdir "$work/profile"
printf 'owned profile data\n' > "$work/profile/sentinel"
profile_digest=$(sha "$work/profile/sentinel")
pkg_add -K /mnt/pkgdb "$work/$pkgname.tgz"
pkg_info -K /mnt/pkgdb -e "$pkgname" >/dev/null
daemon=/usr/pkg/libexec/emulebb-rust/emulebb-rust
built="$work/result/payload/emulebb-rust"
built_digest=$(sha "$built")
test "$(sha "$daemon")" = "$built_digest"
test "$(su -m nobody -c '/usr/pkg/bin/emulebb-rust --version')" = "$("$built" --version)"
stage=runtime
mkdir "$work/harness" "$work/runtime"
tar -xf "$media/runtime-harness.tar" -C "$work/harness"
chown nobody "$work/runtime"
su -m nobody -c "'$python' -B '$work/harness/scripts/bsd-native-package-guest.py' \
    '/usr/pkg/libexec/emulebb-rust' '$work/runtime' '$work/result/native-build.json'" > "$work/runtime.log" 2>&1
cp "$work/runtime/report.json" "$work/package/native-runtime.json"
runtime_profile="$work/runtime/profile/emulebb-rust-metadata.db"
runtime_digest=$(sha "$runtime_profile")

if [ -f "$media/upgrade-baseline.json" ]; then
    stage=upgrade
    if ! "$python" -B "$work/harness/scripts/bsd-native-upgrade-guest.py" \
        "$media" "$work" "$asset" "netbsd" > "$work/upgrade.log" 2>&1; then
        grep -E '^EMULEBB_BSD_RUNTIME_UPGRADE_STEP [a-z-]{1,32}$' "$work/upgrade.log" | tail -n 1
        grep -E '^EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE [a-z0-9-]{1,48}$' "$work/upgrade.log" | tail -n 1
        exit 1
    fi
fi

stage=remove
pkg_delete -K /mnt/pkgdb "$pkgname"
test "$(sha "$runtime_profile")" = "$runtime_digest"
test ! -e "$daemon"
test "$(sha "$work/profile/sentinel")" = "$profile_digest"

stage=return
case "$2" in
    sd[0-9]|sd[0-9][0-9]|ld[0-9]|ld[0-9][0-9]) ;;
    *) exit 1 ;;
esac
case "$(sysctl -n kern.rawpartition)" in
    2) partition=c ;;
    3) partition=d ;;
    *) exit 1 ;;
esac
return_device="/dev/r$2$partition"
test -c "$return_device"
cp "$work/result/native-build.json" "$work/package/native-build.json"
name=${asset##*/}
set -- "$name" "$name.manifest.json" native-build.json native-runtime.json
if [ -f "$media/upgrade-baseline.json" ]; then
    set -- "$@" native-upgrade.json
fi
tar -cf "$work/package-return.tar" -C "$work/package" "$@"
bytes=$(stat -f %z "$work/package-return.tar")
test "$bytes" -gt 0 && test "$bytes" -le 134217728 && test "$((bytes % 512))" -eq 0
dd if="$work/package-return.tar" of="$return_device" bs=1m
sync
printf 'EMULEBB_NETBSD_BUILD_OK %s %s %s %s\n' "$(sha "$work/result/native-build.json")" "$built_digest" \
    "$bytes" "$(sha "$work/package-return.tar")"
