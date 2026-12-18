#!/usr/bin/busybox sh
set -eu
bb=/usr/bin/busybox

finish() {
    status=$?
    printf 'EMULEBB_GUEST_TEST_EXIT=%s\n' "$status"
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

test "$("$bb" uname -m)" = riscv64
release=$("$bb" uname -r)
test "$release" = 6.12.117+deb13-riscv64
set -- /sys/class/net/*
test "$#" -eq 1
test "$1" = /sys/class/net/lo
"$bb" mkdir /run/profile
"$bb" mount -t ext4 -o nodev,nosuid,noexec /dev/vda /run/profile
test ! -e /run/profile/riscv64-storage-witness
printf 'verified-riscv64-storage\n' > /run/profile/riscv64-storage-witness
"$bb" sync
"$bb" umount /run/profile
"$bb" mount -t ext4 -o ro,nodev,nosuid,noexec /dev/vda /run/profile
test "$("$bb" cat /run/profile/riscv64-storage-witness)" = verified-riscv64-storage
"$bb" umount /run/profile
printf 'EMULEBB_RISCV64_STORAGE riscv64 %s ext4 lo\n' "$release"
