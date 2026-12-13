#!/bin/sh
# Executed in the isolated installed OpenBSD guest.
set -eu

media=/mnt/emulebb-input
stage=identity
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "EMULEBB_OPENBSD_TOOLCHAIN_FAILED $stage"; fi' EXIT
case "$(uname -srm)" in
    'OpenBSD 8.0 amd64') rust_host=x86_64-unknown-openbsd ;;
    'OpenBSD 8.0 arm64') rust_host=aarch64-unknown-openbsd ;;
    *) exit 1 ;;
esac
test "$rust_host" = "$2"
test "$(/bin/sha256 -q "$media/toolchain-inputs.json")" = "$1"
stage=packages
while read -r digest name; do
    test "$(/bin/sha256 -q "$media/packages/$name")" = "$digest"
    (
        cd "$media/packages"
        /usr/bin/signify -C -p /etc/signify/openbsd-80-pkg.pub -x "$media/SHA256.sig" "$name"
    )
    PKG_PATH="$media/packages" /usr/sbin/pkg_add -I "$media/packages/$name"
done < "$media/install-order.txt"

# The offline single-user boot has not populated the normal local-library cache.
stage=linkercache
/sbin/ldconfig /usr/local/lib
stage=rustversion
compiler=/usr/local/bin/rustc
rust_release=$("$compiler" --version --verbose)
test "$(printf '%s\n' "$rust_release" | sed -n 's/^release: //p')" = '1.98.1'
stage=rusthost
test "$(printf '%s\n' "$rust_release" | sed -n 's/^host: //p')" = "$rust_host"
stage=cargoversion
/usr/local/bin/cargo --version | grep -Eq '^cargo 1\.98\.1( |$)'
stage=python
/usr/local/bin/python3.14 -B -c 'import sqlite3, sys; assert sys.version_info[:3] == (3, 14, 7); assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)'
if grep -q '^  "buildPackages": \[' "$media/toolchain-inputs.json"; then
    stage=builddependencies
    /usr/local/bin/python3.14 -B -c 'import jsonschema, psutil, yaml; from pydantic import create_model; fixture = yaml.safe_load("ok: true"); assert create_model("Probe", ok=(bool, ...)).model_validate(fixture).ok; jsonschema.validate(fixture, {"type": "object"}); assert psutil.Process().is_running()'
fi
stage=workdir
work=$(mktemp -d /var/tmp/emulebb-openbsd-toolchain.XXXXXXXXXX)
echo 'fn main() { println!("emulebb-native-toolchain"); }' > "$work/probe.rs"
chmod 755 "$work"
chown nobody "$work"
stage=link
su -m nobody -c "cd '$work' && exec '$compiler' --edition 2024 -o probe probe.rs"
stage=execute
test "$(su -m nobody -c "cd '$work' && exec ./probe")" = emulebb-native-toolchain
echo "EMULEBB_OPENBSD_TOOLCHAIN_OK 1.98.1 $rust_host 3.14.7"
