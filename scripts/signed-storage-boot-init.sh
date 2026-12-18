#!/usr/bin/busybox sh
set -eu
bb=/usr/bin/busybox
if ! test -x "$bb"; then
    bb=/bin/busybox
fi
machine=$("$bb" uname -m)
case "$machine" in
    riscv64) port=RISCV64; exit_marker=EMULEBB_GUEST_TEST_EXIT ;;
    ppc64le) port=PPC64LE; exit_marker=EMULEBB_PPC64LE_TEST_EXIT ;;
    i686) port=I686; exit_marker=EMULEBB_I686_ARTIFACT_PROBE_EXIT ;;
    *) "$bb" poweroff -f; exit 1 ;;
esac

finish() {
    status=$?
    printf '%s=%s\n' "$exit_marker" "$status"
    "$bb" sync
    "$bb" poweroff -f
}
trap finish EXIT

"$bb" mount -t proc proc /proc
"$bb" mount -t sysfs sysfs /sys
"$bb" mount -t devtmpfs devtmpfs /dev
for module in /emulebb-storage/*.ko; do
    "$bb" insmod "$module"
done

release=$("$bb" uname -r)
set -- /sys/class/net/*
test "$#" -eq 1
test "$1" = /sys/class/net/lo
"$bb" mkdir /run/profile
"$bb" mount -t ext4 -o nodev,nosuid,noexec /dev/vda /run/profile
test ! -e /run/profile/storage-witness
printf 'verified-%s-storage\n' "$machine" > /run/profile/storage-witness
"$bb" sync
"$bb" umount /run/profile
"$bb" mount -t ext4 -o ro,nodev,nosuid,noexec /dev/vda /run/profile
test "$("$bb" cat /run/profile/storage-witness)" = "verified-$machine-storage"
"$bb" umount /run/profile
printf 'EMULEBB_%s_STORAGE %s %s ext4 lo\n' "$port" "$machine" "$release"
