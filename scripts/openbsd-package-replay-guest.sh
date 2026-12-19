#!/bin/sh
# Replay an exact development package on a disposable OpenBSD ARM64 overlay.
set -eu

media=/mnt/emulebb-input
stage=authority
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "EMULEBB_OPENBSD_REPLAY_FAILED $stage"; fi' EXIT
sha() { /bin/sha256 -q "$1"; }
test "$(uname -srm)" = 'OpenBSD 8.0 arm64'
test "$(sha "$media/replay-inputs.sha256")" = "$1"
while read -r digest name; do
    test "$(sha "$media/$name")" = "$digest"
done < "$media/replay-inputs.sha256"
test "$(sha "$media/candidate.tgz")" = "$2"
test "$(sha "$media/native-build.json")" = "$3"

stage=install
cd /home
work="$(pwd -P)/$(mktemp -d emulebb-openbsd-replay.XXXXXXXXXX)"
chmod 755 "$work"
pkgname="emulebb-rust-$5"
name="emulebb-rust-v$5-openbsd-arm64.tgz"
cp "$media/candidate.tgz" "$work/$pkgname.tgz"
PKG_PATH="$media/packages" /usr/sbin/pkg_add -D unsigned "$work/$pkgname.tgz"
/usr/sbin/pkg_info -e "$pkgname" >/dev/null
test "$(sha /usr/local/libexec/emulebb-rust/emulebb-rust)" = "$4"

stage=route
# The only NIC is attached to QEMU's isolated hub with no uplink.
/sbin/ifconfig lo0 inet 127.0.0.1/8
/sbin/ifconfig em0 inet 192.0.2.2 netmask 255.255.255.0 up
/sbin/route -n add -inet default 192.0.2.1

stage=runtime
mkdir "$work/harness" "$work/runtime"
tar -xf "$media/runtime-harness.tar" -C "$work/harness"
chown nobody "$work/runtime"
su -m nobody -c "'/usr/local/bin/python3.14' -B '$work/harness/scripts/bsd-native-package-guest.py' \
    '/usr/local/libexec/emulebb-rust' '$work/runtime' '$media/native-build.json' '$media/source-bundle.tar.gz'"

stage=remove
profile="$work/runtime/leecher-profile/emulebb-rust-metadata.db"
profile_digest=$(sha "$profile")
/usr/sbin/pkg_delete "$pkgname"
test ! -e /usr/local/libexec/emulebb-rust/emulebb-rust
test "$(sha "$profile")" = "$profile_digest"

stage=receipt
disklabel -d sd1 | grep -Eq '^total sectors:[[:space:]]*262144[[:space:]]*$'
ln "$work/$pkgname.tgz" "$work/$name"
cp "$media/candidate.manifest.json" "$work/$name.manifest.json"
cp "$media/native-build.json" "$work/native-build.json"
cp "$work/runtime/report.json" "$work/native-runtime.json"
tar -cf "$work/package-return.tar" -C "$work" "$name" "$name.manifest.json" native-build.json native-runtime.json
bytes=$(stat -f %z "$work/package-return.tar")
test "$bytes" -gt 0 && test "$bytes" -le 134217728 && test "$((bytes % 512))" -eq 0
digest=$(sha "$work/package-return.tar")
dd if="$work/package-return.tar" of=/dev/rsd1c bs=1m
sync
printf 'EMULEBB_OPENBSD_REPLAY_OK %s %s\n' "$bytes" "$digest"
