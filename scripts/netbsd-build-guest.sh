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
case "$architecture:$3" in
    x64:1.100.1|x64:1.98.1|arm64:1.98.1) ;;
    *) exit 1 ;;
esac
su -m nobody -c "$builder admit-toolchain $tools --slug netbsd-$architecture --rust-version $3 \
    --material '$media/checksums.txt' sha256 '$1' \
    --material '$media/pkgsrc-inputs.json' sha256 '$(sha "$media/pkgsrc-inputs.json")' \
    --output-root '$work' --destination '$work/toolchain.json'" > "$work/toolchain.log" 2>&1

stage=build
jobs=2
if [ "$architecture" = arm64 ]; then jobs=3; fi
echo 'EMULEBB_NETBSD_RUST_STAGE compile'
native_build() {
    if [ "$architecture" != arm64 ]; then
        "$@" > "$work/build.log" 2>&1
        return
    fi
    # Cargo's JSON stays on the owned scratch disk. Sampling is advisory and
    # cannot signal Cargo, wait for it separately, or outlive this wrapper.
    observer_code=$(cat <<'PY'
from itertools import islice
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from threading import Event, Thread
import time

scratch = Path(sys.argv[1])
stop = Event()
artifact = re.compile(rb'^\{"reason":"compiler-artifact",', re.M)
limit = 16 * 1024**2


def snapshot():
    # Builder creates one private temporary stage for this fresh native build.
    # Layout drift, ambiguity, symlinks, and nonregular files yield no sample.
    try:
        stages = list(islice(scratch.glob(".bsd-native-source-*"), 2))
        if len(stages) != 1 or stages[0].is_symlink() or not stages[0].is_dir():
            return None
        descriptor = os.open(stages[0] / "cargo-build.log", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= limit:
                return None
            data = stream.read(metadata.st_size)
    except OSError:
        return None
    if len(data) != metadata.st_size:
        return None
    complete = data.rfind(b"\n") + 1
    total = sum(1 for _ in artifact.finditer(data, 0, complete))
    idle = int(max(0, time.time() - metadata.st_mtime))
    return min(total, 99999), min(idle, 99999)


def follow():
    while not stop.wait(300):
        sample = snapshot()
        if sample is not None and not stop.is_set():
            count, idle = sample
            try:
                os.write(1, f"EMULEBB_NETBSD_CARGO_SAMPLE {count} {idle}\n".encode("ascii"))
            except OSError:
                return


try:
    output = open(sys.argv[2], "wb")
except OSError:
    raise SystemExit(1)
with output:
    try:
        Thread(target=follow, daemon=True).start()
    except RuntimeError:
        pass
    try:
        status = subprocess.run(sys.argv[3:], stdout=output, stderr=subprocess.STDOUT, check=False).returncode
    except FileNotFoundError:
        status = 127
    except OSError:
        status = 126
    finally:
        stop.set()
raise SystemExit(status if status >= 0 else 128 - status)
PY
)
    "$python" -B -c "$observer_code" "$work/scratch" "$work/build.log" "$@"
}
# The stock root has limited space for unprivileged compiler temporaries.
if ! TMPDIR="$work/scratch" native_build su -m nobody -c "$builder build $tools --slug netbsd-$architecture --archive '$media/source-bundle.tar.gz' \
    --expected-archive-sha256 '$(sha "$media/source-bundle.tar.gz")' --manifest '$media/source-bundle.json' \
    --expected-manifest-sha256 '$(sha "$media/source-bundle.json")' --toolchain-receipt '$work/toolchain.json' \
    --expected-toolchain-sha256 '$(sha "$work/toolchain.json")' --minimum-free-bytes 8589934592 --jobs $jobs \
    --output-root '$work' --scratch-root '$work/scratch' --destination '$work/result' --diagnostics"; then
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
