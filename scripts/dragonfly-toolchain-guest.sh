#!/bin/sh
# Install the admitted DPorts closure on the owned offline DragonFly scratch disk.
set -eu
stage=identity
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "EMULEBB_DFLY_RUST_FAILED $stage"; fi' EXIT

media=/mnt/input
test "$(uname -s)" = DragonFly
test "$(uname -m)" = x86_64
uname -v | grep -Eq '(^|[^a-zA-Z0-9])v?6\.4\.2-RELEASE($|[^a-zA-Z0-9])'
test "$(sha256 -q "$media/checksums.txt")" = "$1"

stage=mount
echo "EMULEBB_DFLY_RUST_STAGE $stage"
mkdir /mnt/local /mnt/database /mnt/cache /mnt/empty /mnt/probe-project
mount -t null /mnt/local /usr/local
install -m 0755 "$media/pkg-static" /mnt/pkg-static
printf '%s\n' 'REPOS_DIR: [ "/mnt/empty" ]' 'PKG_DBDIR: "/mnt/database"' 'PKG_CACHEDIR: "/mnt/cache"' \
    'REPO_AUTOUPDATE: false' 'PKG_ENABLE_PLUGINS: false' > /mnt/offline-pkg.conf
pkg() {
    env ASSUME_ALWAYS_YES=yes /mnt/pkg-static -C /mnt/offline-pkg.conf "$@"
}

stage=integrity
echo "EMULEBB_DFLY_RUST_STAGE $stage"
while read -r digest path; do
    test "$(sha256 -q "$media/$path")" = "$digest"
done < "$media/checksums.txt"
stage=packages
echo "EMULEBB_DFLY_RUST_STAGE $stage"
while read -r digest path; do
    case "$path" in
        packages/*.pkg)
            echo "EMULEBB_DFLY_RUST_PKG ${path##*/}"
            pkg add -fq "$media/$path"
            ;;
    esac
done < "$media/checksums.txt"

stage=rustversion
echo "EMULEBB_DFLY_RUST_STAGE $stage"
PATH="/usr/local/bin:$PATH"
LD_LIBRARY_PATH=/usr/local/lib
export PATH LD_LIBRARY_PATH
rust=$(rustc --version --verbose)
test "$(printf '%s\n' "$rust" | sed -n 's/^release: //p')" = 1.98.1
test "$(printf '%s\n' "$rust" | sed -n 's/^host: //p')" = x86_64-unknown-dragonfly
stage=cargoversion
echo "EMULEBB_DFLY_RUST_STAGE $stage"
cargo --version | grep -Eq '^cargo 1\.98\.1( |$)'
stage=python
echo "EMULEBB_DFLY_RUST_STAGE $stage"
python3.14 -B -c 'import sqlite3, sys; assert sys.version_info[:3] == (3, 14, 8); assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)'
if test -x /usr/local/bin/python3.12; then
    python3.12 -B -c 'import jsonschema, sqlite3, yaml; jsonschema.Draft202012Validator({"type": "object"}).validate(yaml.safe_load("ok: true")); assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)'
fi

stage=link
echo "EMULEBB_DFLY_RUST_STAGE $stage"
mkdir /mnt/probe-project/src
printf '[package]\nname = "native-probe"\nversion = "0.1.0"\nedition = "2024"\n' > /mnt/probe-project/Cargo.toml
printf 'fn main() { println!("dragonfly-native-probe"); }\n' > /mnt/probe-project/src/main.rs
(cd /mnt/probe-project && CARGO_HOME=/mnt/cargo cargo build --offline)
test "$(/mnt/probe-project/target/debug/native-probe)" = dragonfly-native-probe

if test -f "$media/build.sh"; then
    stage=source
    echo "EMULEBB_DFLY_RUST_STAGE $stage"
    /bin/sh "$media/build.sh" "$1"
fi
stage=cleanup
umount /usr/local
umount "$media"
umount /mnt
echo 'EMULEBB_DFLY_RUST_OK x86_64-unknown-dragonfly'
