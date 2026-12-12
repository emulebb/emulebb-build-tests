#!/bin/sh
# Run only in the owned offline NetBSD guest with the scratch filesystem mounted.
set -eu

stage=identity
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "EMULEBB_NETBSD_RUST_FAILED $stage"; fi' EXIT
test "$(uname -sr)" = 'NetBSD 11.1'
target="$(uname -p)-unknown-netbsd"
media=/mnt/input
test "$(sha256 -q "$media/checksums.txt")" = "$1"
mkdir /mnt/dist /mnt/rust /mnt/proof
echo 'EMULEBB_NETBSD_RUST_STAGE install'

stage=install
while read -r digest name; do
    test "$(sha256 -q "$media/$name")" = "$digest"
    case "$name" in
        packages/*.tgz|pkgsrc-inputs.json|builder.tar|source-bundle.tar.gz|source-bundle.json|build.sh) continue ;;
        *.tar.xz) (cd /mnt/dist && tar -xJf "$media/$name") ;;
        *.tar) (cd /mnt/dist && tar -xf "$media/$name") ;;
        *) exit 1 ;;
    esac
    (
        archive=${name%.xz}
        cd "/mnt/dist/${archive%.tar}"
        case "$name" in
            rust-std-*) components="rust-std-$target" ;;
            rust-1.98.1-aarch64-*) components=rustc,cargo ;;
            *) components="rustc,cargo,rust-std-$target" ;;
        esac
        /bin/sh ./install.sh --prefix=/mnt/rust --disable-ldconfig --components="$components"
    )
done < "$media/checksums.txt"

stage=tools
echo 'EMULEBB_NETBSD_RUST_STAGE tools'
PATH="/mnt/rust/bin:$PATH"
export PATH
if [ "$target" = aarch64-unknown-netbsd ]; then
    # The pkgsrc bootstrap compiler needs the libraries at its staged prefix.
    LD_LIBRARY_PATH="/mnt/rust/lib:/mnt/rust/lib/rustlib/$target/lib"
    export LD_LIBRARY_PATH
fi
rust_version=$(rustc --version --verbose)
test "$(printf '%s\n' "$rust_version" | sed -n 's/^release: //p')" = 1.98.1
test "$(printf '%s\n' "$rust_version" | sed -n 's/^host: //p')" = "$target"
cargo --version | grep -Eq '^cargo 1\.98\.1( |$)'

stage=link
echo 'EMULEBB_NETBSD_RUST_STAGE link'
mkdir /mnt/proof/src
printf '[package]\nname = "native-probe"\nversion = "0.1.0"\nedition = "2024"\n' > /mnt/proof/Cargo.toml
printf 'fn main() { println!("netbsd-native-probe"); }\n' > /mnt/proof/src/main.rs
(cd /mnt/proof && CARGO_HOME=/mnt/cargo cargo build --offline)
stage=execute
test "$(/mnt/proof/target/debug/native-probe)" = netbsd-native-probe

if test -f "$media/pkgsrc-inputs.json"; then
    stage=pkgsrc
    echo 'EMULEBB_NETBSD_RUST_STAGE pkgsrc'
    mkdir -p /usr/pkg /mnt/pkg /mnt/pkgdb
    mount -t null /mnt/pkg /usr/pkg
    while read -r digest name; do
        case "$name" in
            packages/*.tgz)
                echo "EMULEBB_NETBSD_PKG ${name##*/}"
                PKG_PATH="$media/packages" pkg_add -K /mnt/pkgdb "$media/$name"
                ;;
        esac
    done < "$media/checksums.txt"
    LD_LIBRARY_PATH=/usr/pkg/lib /usr/pkg/bin/python3.14 -B - <<'PY'
import jsonschema
import psutil
from pydantic import create_model
import sqlite3
import sys
import yaml

assert sys.version_info[:3] == (3, 14, 7)
fixture = yaml.safe_load("ok: true")
assert create_model("Probe", ok=(bool, ...)).model_validate(fixture).ok
jsonschema.validate(fixture, {"type": "object"})
assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)
assert psutil.Process().is_running()
PY
    if test -f "$media/build.sh"; then
        stage=source
        echo 'EMULEBB_NETBSD_RUST_STAGE source'
        /bin/sh "$media/build.sh" "$1" "$2"
    fi
    umount /usr/pkg
fi
printf 'EMULEBB_NETBSD_RUST_OK %s\n' "$target"
