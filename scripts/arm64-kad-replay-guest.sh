#!/bin/sh
# Run one private loopback fixture in the sealed Debian ARM64 guest.
set -eu
export LC_ALL=C
exec >/dev/console 2>&1

workspace=/var/tmp/emulebb-kad
seed=/mnt/emulebb-kad-seed
results="$workspace/results"
return_device=/dev/disk/by-id/virtio-emulebb-kad-return
fixture=diagnose_overlapping_kad_downloads_from_one_seeder

finish() {
    status=$?
    trap - EXIT
    printf '\nEMULEBB_ARM64_KAD_SHUTDOWN=%s\n' "$status"
    sync
    systemctl poweroff --no-block
}
trap finish EXIT

test "$#" -eq 2
test "$(uname -m)" = aarch64
test "$(find /sys/class/net -mindepth 1 -maxdepth 1 -printf '%f\n')" = lo
printf 'EMULEBB_ARM64_KAD_PHASE=checking-media\n'
udevadm settle
test -b "$return_device"
test "$(blockdev --getsize64 "$return_device")" -eq 134217728
install -d -m 0755 "$seed" "$workspace"
mount -o ro,nosuid,nodev,noexec LABEL=CIDATA "$seed"
printf '%s  %s\n' "$2" "$seed/kad_swarm" | sha256sum -c -
install -m 0755 "$seed/kad_swarm" "$workspace/kad_swarm"
install -d -m 0700 -o nobody -g nogroup "$results" "$results/logs" "$workspace/scratch"
loader=/lib/ld-linux-aarch64.so.1
"$loader" --verify "$workspace/kad_swarm"
"$loader" --list "$workspace/kad_swarm" > "$results/loader.log"

run_fixture() {
    runuser -u nobody -- env -i PATH=/usr/bin:/bin LC_ALL=C HOME="$workspace/scratch" \
        EMULEBB_WORKSPACE_OUTPUT_ROOT="$workspace" EMULEBB_RUST_LOG_DIR="$results/logs" \
        EMULEBB_RUST_TEST_SCRATCH="$workspace/scratch" RUST_BACKTRACE=1 \
        "$workspace/kad_swarm" "$fixture" --exact --ignored "$@"
}

listed="$(run_fixture --list)"
test "$(printf '%s\n' "$listed" | grep -Fc "$fixture: test")" -eq 1
printf 'EMULEBB_ARM64_KAD_PHASE=fixture-running\n'
status=0
run_fixture --nocapture > "$results/stdout.log" 2>&1 || status=$?
printf '{"architecture":"aarch64","kernel":"%s","source":"%s","sha256":"%s","fixture":"%s","fixtureExit":%s}\n' \
    "$(uname -r)" "$1" "$2" "$fixture" "$status" > "$results/result.json"
printf 'EMULEBB_ARM64_KAD_PHASE=returning-evidence\n'
tar --format=ustar -cf "$workspace/return.tar" -C "$results" loader.log stdout.log result.json logs
test "$(stat -c %s "$workspace/return.tar")" -le 134217728
dd if="$workspace/return.tar" of="$return_device" bs=1048576 conv=fsync status=none
printf 'EMULEBB_ARM64_KAD_EVIDENCE=written\n'
