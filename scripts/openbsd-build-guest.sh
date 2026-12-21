#!/bin/sh
# Build the selected eMuleBB sources as an unprivileged user in the offline guest.
set -eu
stage=inputs
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "EMULEBB_OPENBSD_BUILD_FAILED $stage"; fi' EXIT

media=/mnt/emulebb-input
case "$(uname -srm)" in
    'OpenBSD 8.0 amd64') slug=openbsd-x64 ;;
    'OpenBSD 8.0 arm64') slug=openbsd-arm64 ;;
    *) exit 1 ;;
esac
sha() { sha256 -q "$1"; }
test "$(sha "$media/build-inputs.sha256")" = "$1"
compile_probe=${2:-}
case "$compile_probe" in ''|--compile-probe) ;; *) exit 1 ;; esac
while read -r digest name; do
    test "$(sha "$media/$name")" = "$digest"
done < "$media/build-inputs.sha256"

stage=workspace
cd /home
work="$(pwd -P)/$(mktemp -d emulebb-native.XXXXXXXXXX)"
mkdir "$work/builder" "$work/scratch"
tar -xf "$media/builder.tar" -C "$work/builder"
chmod 755 "$work"
chown nobody "$work" "$work/scratch"

stage=toolchain
tools='--tool rustc=/usr/local/bin/rustc --tool cargo=/usr/local/bin/cargo --tool cc=/usr/bin/cc --tool ar=/usr/bin/ar'
builder="cd '$work/builder' && exec /usr/local/bin/python3.14 -B -m emule_workspace.bsd_native_source"
if ! su -m nobody -c "$builder admit-toolchain $tools --slug $slug --rust-version 1.98.1 \
    --material '$media/toolchain-inputs.json' sha256 '$(sha "$media/toolchain-inputs.json")' \
    --output-root '$work' --destination '$work/toolchain.json'" > "$work/toolchain.log" 2>&1; then
    if grep -q 'Cargo differs from the exact native compiler release' "$work/toolchain.log"; then
        stage=cargoidentity
    elif grep -q 'Rust compiler differs from the exact native platform toolchain' "$work/toolchain.log"; then
        stage=rustidentity
    elif grep -q 'ModuleNotFoundError' "$work/toolchain.log"; then
        stage=pythonmodule
    elif grep -q 'Permission denied' "$work/toolchain.log"; then
        stage=toolpermissions
    fi
    exit 1
fi

stage=compile
echo EMULEBB_OPENBSD_BUILD_STARTED
jobs=1
if [ "$slug" = openbsd-arm64 ]; then
    jobs=$(sysctl -n hw.ncpuonline)
    case "$jobs" in [3-8]) ;; *) exit 1 ;; esac
fi
if [ -n "$compile_probe" ]; then
    test "$slug" = openbsd-arm64
    test "$jobs" = "${3:-}"
fi
printf 'EMULEBB_OPENBSD_BUILD_CPUS %s %s\n' "$(sysctl -n hw.ncpu)" "$jobs"
native_build() {
    if [ "$slug" != openbsd-arm64 ] || [ -n "$compile_probe" ]; then
        "$@" > "$work/build.log" 2>&1
        return
    fi
    # Keep su in the foreground. The optional observer dies with this wrapper
    # even if serial output stops draining. It cannot signal or wait on Cargo.
    observer_code=$(cat <<'PY'
import os
import re
import subprocess
import sys
from threading import Event, Thread

log = sys.argv[1]
stop = Event()
sample = re.compile(
    rb"EMULEBB_BSD_CARGO_SAMPLE (0|[1-9][0-9]{0,4}) (0|[1-9][0-9]{0,4}) (0|[1-9]|1[0-6]) (0|[1-9]|1[0-6])"
)
active = re.compile(
    rb"EMULEBB_BSD_CARGO_ACTIVE (as|build-script-build|cc|c[+][+]|clang|clang[+][+]|ld|ld[.]lld|rust-lld|rustc) "
    rb"([A-Za-z0-9_]{1,72}) ([A-Z]) ([0-9:.]{1,20})"
)


def follow():
    partial = b""
    discard = False
    records_left = 0
    try:
        with open(log, "rb", buffering=0) as stream:
            while not stop.is_set():
                chunk = stream.read(4096)
                if not chunk:
                    stop.wait(1)
                    continue
                parts = chunk.split(b"\n")
                for fragment in parts[:-1]:
                    if not discard and len(partial) + len(fragment) <= 160:
                        line = (partial + fragment).removesuffix(b"\r")
                        match = sample.fullmatch(line)
                        if match and int(match[4]) <= int(match[3]):
                            records_left = 16 if int(match[1]) >= 300 else 0
                            os.write(1, line + b"\n")
                        elif records_left and active.fullmatch(line):
                            records_left -= 1
                            os.write(1, line + b"\n")
                        else:
                            records_left = 0
                    else:
                        records_left = 0
                    partial = b""
                    discard = False
                if not discard:
                    tail = parts[-1]
                    if len(partial) + len(tail) <= 160:
                        partial += tail
                    else:
                        partial = b""
                        discard = True
    except OSError:
        pass


try:
    output = open(log, "wb")
except OSError:
    raise SystemExit(1)
with output:
    try:
        Thread(target=follow, daemon=True).start()
    except RuntimeError:
        pass
    try:
        status = subprocess.run(sys.argv[2:], stdout=output, stderr=subprocess.STDOUT, check=False).returncode
    except FileNotFoundError:
        status = 127
    except OSError:
        status = 126
    finally:
        stop.set()
raise SystemExit(status if status >= 0 else 128 - status)
PY
    ) || return 1
    /usr/local/bin/python3.14 -B -c "$observer_code" "$work/build.log" "$@"
}
# Use OpenBSD's build login class for rustc under the same unprivileged uid.
build_command='printf "EMULEBB_OPENBSD_DATA_LIMIT_KIB %s\n" "$(ulimit -d)" && '"$builder"
if ! native_build su -m -c pbuild nobody -c "$build_command build $tools --slug $slug --archive '$media/source-bundle.tar.gz' \
    --expected-archive-sha256 '$(sha "$media/source-bundle.tar.gz")' --manifest '$media/source-bundle.json' \
    --expected-manifest-sha256 '$(sha "$media/source-bundle.json")' --toolchain-receipt '$work/toolchain.json' \
    --expected-toolchain-sha256 '$(sha "$work/toolchain.json")' --minimum-free-bytes 8589934592 --jobs $jobs \
    --output-root '$work' --scratch-root '$work/scratch' --destination '$work/result' --diagnostics $compile_probe"; then
    grep -E '^EMULEBB_OPENBSD_DATA_LIMIT_KIB ([1-9][0-9]{0,10}|unlimited)$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_NATIVE_STAGE (authority|extract|pins|cargo|identity|abi|payload)$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_CARGO_PROGRESS [0-9]{1,5} [0-9]{1,5} [A-Za-z0-9_-]{1,72}$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_CARGO_WORKER (as|build-script-build|cc|c[+][+]|clang|clang[+][+]|ld|ld[.]lld|rust-lld|rustc) [A-Za-z0-9_]{1,72} [A-Z] [0-9:.]{1,20}$' "$work/build.log" || :
    grep -E '^EMULEBB_BSD_NATIVE_DIAGNOSTIC (cargo( (diskfull|permissions|manifest|source|dependency|offline|execute|rustprobe|killed|execformat|linker( (missing-library|undefined-symbol|unsupported-option|relocation|wrong-format|memory|signal|unknown) [a-zA-Z0-9_-]{1,72}( [a-zA-Z0-9_.$+-]{1,72})?)?|timeout|signal( (sigsegv|sigbus|sigabrt)( [a-zA-Z0-9_-]{1,72})?)?|crate [a-zA-Z0-9_-]{1,72}))?|buildscript [a-zA-Z0-9_-]{1,72}( exit [1-9][0-9]{0,2}| signal sig(segv|bus|abrt|kill))?|native [a-zA-Z0-9_-]{1,72} [a-zA-Z0-9_-]{1,72}\.[chSs] [0-9]{1,6}( (missing-include|directive|instruction|option|permissions|diskfull|memory|syntax|operand|register))?|rust (E[0-9]{4}|none) [a-zA-Z0-9_-]{1,72} [a-zA-Z0-9_-]{1,72}\.rs [0-9]{1,6})$' "$work/build.log" || :
    if grep -q 'BSD native build requires its provisioned scratch capacity' "$work/build.log"; then
        stage=buildspace
    elif grep -Eq 'BSD (Git source bundle|source bundle|material differs|Builder producer)|Vendored Cargo crate' "$work/build.log"; then
        stage=buildinputs
    elif grep -Eq 'Native BSD daemon does not identify|OpenBSD daemon must use|OpenBSD executable has' "$work/build.log"; then
        stage=buildidentity
    fi
    exit 1
fi

build_digest=$(sha "$work/result/native-build.json")
pkg_digest=$(sha "$work/result/payload/emulebb-rust")
printf 'EMULEBB_OPENBSD_COMPILE_OK %s %s\n' "$build_digest" "$pkg_digest"
stage=package
(
    cd "$work/builder"
    /usr/local/bin/python3.14 -B - "$work" "$slug" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

from emule_workspace.openbsd_native import build_openbsd_native

work = Path(sys.argv[1])
receipt = work / "result/native-build.json"
record = json.loads(receipt.read_bytes())
pkg_create = Path("/usr/sbin/pkg_create")

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

asset = build_openbsd_native(
    payload=work / "result/payload", build_receipt=receipt, expected_receipt_sha256=sha(receipt),
    expected_source_sha=record["source"]["emulebbRust"]["commit"], version=record["version"],
    channel=record["channel"], architecture=sys.argv[2].removeprefix("openbsd-"),
    pkg_create=pkg_create, pkg_create_sha256=sha(pkg_create), output_root=work, destination=work / "package",
)
(work / "asset-path").write_text(str(asset) + "\n", encoding="ascii")
PY
)
asset=$(cat "$work/asset-path")
pkgname=$(/usr/local/bin/python3.14 -B -c 'import json,sys; print("emulebb-rust-" + json.load(open(sys.argv[1]))["pkgVersion"])' "$asset.manifest.json")

stage=lifecycle
mkdir "$work/profile"
printf 'owned profile data\n' > "$work/profile/sentinel"
profile_digest=$(sha "$work/profile/sentinel")
ln "$asset" "$work/$pkgname.tgz"
PKG_PATH="$media/packages" /usr/sbin/pkg_add -D unsigned "$work/$pkgname.tgz"
/usr/sbin/pkg_info -e "$pkgname" >/dev/null
test "$(sha /usr/local/libexec/emulebb-rust/emulebb-rust)" = "$pkg_digest"
test "$(su -m nobody -c '/usr/local/bin/emulebb-rust --version')" = "$("$work/result/payload/emulebb-rust" --version)"
stage=loopback
# The isolated single-user boot skips the loopback setup in /etc/netstart.
/sbin/ifconfig lo0 inet 127.0.0.1/8
stage=runtimesetup
mkdir "$work/harness" "$work/runtime"
tar -xf "$media/runtime-harness.tar" -C "$work/harness"
chown nobody "$work/runtime"
stage=runtime
if ! su -m nobody -c "'/usr/local/bin/python3.14' -B '$work/harness/scripts/bsd-native-package-guest.py' \
    '/usr/local/libexec/emulebb-rust' '$work/runtime' '$work/result/native-build.json'" > "$work/runtime.log" 2>&1; then
    if grep -Eq '^OSError: \[Errno 49\]' "$work/runtime.log"; then
        stage=loopbackbind
    elif grep -Eq '^(ModuleNotFoundError|ImportError):' "$work/runtime.log"; then
        stage=runtimeimports
    elif grep -Eq '^PermissionError:' "$work/runtime.log"; then
        stage=runtimepermissions
    elif grep -Eq '^subprocess\.CalledProcessError:' "$work/runtime.log"; then
        stage=runtimecli
    elif grep -Eq '^RuntimeError: packaged daemon exited ' "$work/runtime.log"; then
        stage=runtimedaemonexit
    elif grep -Eq '^TimeoutError:' "$work/runtime.log"; then
        stage=runtimetimeout
    fi
    exit 1
fi
cp "$work/runtime/report.json" "$work/package/native-runtime.json"
runtime_profile="$work/runtime/profile/emulebb-rust-metadata.db"
runtime_digest=$(sha "$runtime_profile")

if [ -f "$media/upgrade-baseline.json" ]; then
    stage=upgrade
    if ! "/usr/local/bin/python3.14" -B "$work/harness/scripts/bsd-native-upgrade-guest.py" \
        "$media" "$work" "$asset" "openbsd" > "$work/upgrade.log" 2>&1; then
        grep -E '^EMULEBB_BSD_RUNTIME_UPGRADE_STEP [a-z-]{1,32}$' "$work/upgrade.log" | tail -n 1
        grep -E '^EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE [a-z0-9-]{1,48}$' "$work/upgrade.log" | tail -n 1
        exit 1
    fi
fi

stage=remove
/usr/sbin/pkg_delete "$pkgname"
test "$(sha "$runtime_profile")" = "$runtime_digest"
test ! -e /usr/local/libexec/emulebb-rust/emulebb-rust
test "$(sha "$work/profile/sentinel")" = "$profile_digest"

stage=return
# QEMU attaches exactly one fresh 128 MiB raw disk after the OS disk.
disklabel -d sd1 | grep -Eq '^total sectors:[[:space:]]*262144[[:space:]]*$'
cp "$work/result/native-build.json" "$work/package/native-build.json"
name=${asset##*/}
set -- "$name" "$name.manifest.json" native-build.json native-runtime.json
if [ -f "$media/upgrade-baseline.json" ]; then
    set -- "$@" native-upgrade.json
fi
tar -cf "$work/package-return.tar" -C "$work/package" "$@"
bytes=$(stat -f %z "$work/package-return.tar")
test "$bytes" -gt 0 && test "$bytes" -le 134217728 && test "$((bytes % 512))" -eq 0
archive_digest=$(sha "$work/package-return.tar")
dd if="$work/package-return.tar" of=/dev/rsd1c bs=1m
sync
printf 'EMULEBB_OPENBSD_BUILD_OK %s %s %s %s\n' "$build_digest" "$pkg_digest" "$bytes" "$archive_digest"
