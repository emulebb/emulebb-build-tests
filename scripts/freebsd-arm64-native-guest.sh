#!/bin/sh
# Run inside the sealed FreeBSD CIDATA guest as root. The application runs unprivileged.
set -eu

media=/mnt/emulebb-fixture
work=/tmp/emulebb-freebsd-native
profile_disk=/dev/vtbd1
return_disk=/dev/vtbd2
cpu=$(uname -p)
case "$cpu" in
    aarch64) architecture=arm64; marker=EMULEBB_FREEBSD_ARM64_RUNTIME ;;
    amd64) architecture=x64; marker=EMULEBB_FREEBSD_X64_RUNTIME ;;
    *) exit 1 ;;
esac
stage=integrity

enter_stage() {
    stage=$1
    printf '%s_PROGRESS %s\n' "$marker" "$stage"
}

drain_receipt() {
    # Only x64 writes directly to ttyu0. Disk sync does not flush its serial queue.
    if [ "$architecture" = x64 ]; then
        enter_stage drain
        /usr/local/bin/python3.12 -I -B -c 'import termios; termios.tcdrain(1)'
    fi
}

finish() {
    result=$?
    trap - EXIT
    cd /
    if mount | grep -Fq " on $work "; then
        sync
        umount "$work" || result=1
    fi
    umount "$media" || result=1
    printf '%s_STAGE %s\n' "$marker" "$stage"
    echo "${marker}_EXIT_$result"
    /sbin/shutdown -p now
}

check_disk() {
    disk=$1
    expected_serial=$2
    expected_capacity=$3
    test -c "$disk"
    test "$(/usr/sbin/diskinfo -s "$disk")" = "$expected_serial"
    geometry=$(/usr/sbin/diskinfo "$disk")
    set -- $geometry
    test "$2" = 512
    test "$3" = "$expected_capacity"
}

trap finish EXIT
enter_stage integrity
test "$(uname -s)" = FreeBSD
os_version=$(uname -r)
printf '%s\n' "$os_version" | grep -Eq '^15\.1-RELEASE(-p[0-9]+)?$'
while read -r digest path; do
    test "$(/sbin/sha256 -q "$media/$path")" = "$digest"
done < "$media/sha256.txt"

{
    IFS= read -r package_name
    IFS= read -r stage_digest
    IFS= read -r manifest_digest
    IFS= read -r tool_digest
    IFS= read -r source_sha
    IFS= read -r harness_sha
    IFS= read -r daemon_digest
    IFS= read -r selected_architecture
} < "$media/native-args.txt"
test "$selected_architecture" = "$architecture"
printf '%s\n' "$package_name" | grep -Eq '^emulebb-rust-[0-9][A-Za-z0-9.]*\.pkg$'
for digest in "$stage_digest" "$manifest_digest" "$tool_digest" "$daemon_digest"; do
    printf '%s\n' "$digest" | grep -Eq '^[a-f0-9]{64}$'
done
for revision in "$source_sha" "$harness_sha"; do
    printf '%s\n' "$revision" | grep -Eq '^[a-f0-9]{40}$'
done
test "$(/sbin/sha256 -q "$media/stage.json")" = "$stage_digest"

# WHY: the raw return disk is writable and has no filesystem. Confirm its
# serial, sector size and capacity independently of device enumeration.
enter_stage disks
check_disk "$profile_disk" emulebb-profile 12884901888
check_disk "$return_disk" emulebb-pkg-return 134217728
mkdir "$work"
/sbin/newfs "$profile_disk" >/dev/null
/sbin/mount -t ufs "$profile_disk" "$work"
mkdir "$work/harness" "$work/rust" "$work/profiles" "$work/empty-repos" "$work/stage" "$work/output"
chmod 0755 "$work"
chown 1234:1235 "$work/profiles"
enter_stage materialize
tar -xf "$media/harness.tar" -C "$work/harness"
tar -xf "$media/rust.tar" -C "$work/rust"
tar -xf "$media/native-stage.tar" -C "$work/stage"
test "$(/sbin/sha256 -q "$work/stage/+MANIFEST")" = "$manifest_digest"
install -m 0755 "$media/pkg-static" "$work/pkg-static"
test "$(/sbin/sha256 -q "$work/pkg-static")" = "$tool_digest"

pkg_config="$work/offline-pkg.conf"
printf 'REPOS_DIR: [ "%s" ]\nREPO_AUTOUPDATE: false\nPKG_ENABLE_PLUGINS: false\n' "$work/empty-repos" > "$pkg_config"
pkg() {
    env ASSUME_ALWAYS_YES=yes "$work/pkg-static" -C "$pkg_config" "$@"
}
enter_stage toolchain
while IFS= read -r package; do
    pkg add -fq "$media/packages/$package"
done < "$media/install-order.txt"
/usr/local/bin/python3.12 -B -c 'import jsonschema, psutil, sqlite3, yaml; assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)'

enter_stage package
pkg create -n -f tzst -M "$work/stage/+MANIFEST" -r "$work/stage/stage" -o "$work/output"
asset="$work/output/$package_name"
test -f "$asset"
pkg add -q "$asset"
pkg info -e emulebb-rust
pkg check -s emulebb-rust
test "$(/sbin/sha256 -q /usr/local/libexec/emulebb-rust/emulebb-rust)" = "$daemon_digest"
/usr/local/bin/emulebb-rust --version >/dev/null

enter_stage network
/sbin/ifconfig vtnet0 inet 10.0.2.15/24 up
if ! /sbin/route -n get -inet default >/dev/null 2>&1; then
    /sbin/route -n add -inet default 10.0.2.2 >/dev/null
fi
ulimit -c 0
enter_stage transfer
/usr/local/bin/python3.12 -B "$media/runner.py" "$media" "$work" > "$work/smoke.json"
test -d "$work/profiles/leecher-profile"
test -d "$work/profiles/seeder-profile"
if test -f "$media/upgrade-baseline.json"; then
    enter_stage upgrade
    mkdir "$work/upgrade-source"
    tar -xf "$media/upgrade-source.tar" -C "$work/upgrade-source"
    /usr/local/bin/python3.12 -B "$media/upgrade-runner.py" "$media" "$work" "$asset" > "$work/upgrade.json"
fi
profile_digest() {
    find "$work/profiles" -type f -exec /sbin/sha256 {} + | LC_ALL=C sort | /sbin/sha256 -q
}
enter_stage remove
before=$(profile_digest)
pkg delete -qy emulebb-rust
if pkg info -e emulebb-rust; then
    exit 1
fi
test ! -e /usr/local/bin/emulebb-rust
test ! -e /usr/local/libexec/emulebb-rust/emulebb-rust
test "$before" = "$(profile_digest)"

enter_stage return
size=$(stat -f %z "$asset")
test "$size" -gt 0
test "$size" -le 134217728
digest=$(/sbin/sha256 -q "$asset")
check_disk "$return_disk" emulebb-pkg-return 134217728
dd if="$asset" of="$return_disk" bs=64k conv=sync 2>/dev/null
sync
enter_stage receipt
printf '%s_RECEIPT ' "$marker"
printf '{"schema":"emulebb.rust.freebsd-%s-native-lifecycle/1","status":"passed","sourceSha":"%s","harnessSha":"%s","daemonSha256":"%s",' \
    "$architecture" "$source_sha" "$harness_sha" "$daemon_digest"
printf '"packageInstalled":true,"packageVerified":true,"packageRemoved":true,"profileRetained":true,'
if test -f "$work/upgrade.json"; then
    printf '"nativeUpgrade":%s,' "$(cat "$work/upgrade.json")"
fi
printf '"packageReceipt":'
printf '{"schema":"emulebb.rust.freebsd-native-guest-package/1","stageSha256":"%s","pkgManifestSha256":"%s","pkgToolSha256":"%s",' \
    "$stage_digest" "$manifest_digest" "$tool_digest"
printf '"file":"%s","sha256":"%s","byteCount":%s,"os":"FreeBSD","osVersion":"%s","cpu":"%s"},"lifecycle":' \
    "$package_name" "$digest" "$size" "$os_version" "$cpu"
printf '%s}\n' "$(cat "$work/smoke.json")"
drain_receipt
enter_stage complete
