#!/bin/sh
# Boot entry point for independently pinned Debian ARM64 Compose replay discs.
set -eu
export LC_ALL=C
exec >/dev/console 2>&1

workspace=/opt/emulebb-arm64-compose
results="$workspace/results"
seed=/mnt/emulebb-seed
runtime=/mnt/emulebb-runtime

finish() {
    status=$?
    trap - EXIT
    for name in local-compose-index.json plain-smoke.json gluetun-smoke.json replay.log plain-smoke.log gluetun-smoke.log; do
        source="$results/$name"
        if test "$name" = replay.log; then source="$workspace/replay.log"; fi
        test -s "$source" || continue
        if test "$(wc -c < "$source")" -gt 4194304; then
            echo "Serial evidence exceeds 4 MiB: $name"
            continue
        fi
        sum="$(sha256sum "$source" | cut -d " " -f 1)"
        printf '\nEMULEBB_ARM64_COMPOSE_FILE_BEGIN %s %s\n' "$name" "$sum"
        gzip -n -c "$source" | base64 -w 76
        printf '\nEMULEBB_ARM64_COMPOSE_FILE_END %s\n' "$name"
    done
    printf '\nEMULEBB_ARM64_COMPOSE_EXIT=%s\n' "$status"
    sync
    systemctl poweroff --no-block
}
trap finish EXIT

test "$#" -eq 4 || test "$#" -eq 5
test "$(uname -m)" = aarch64
test -c /dev/net/tun
python3 -B -c 'import sys; assert sys.version_info[:2] == (3, 13)'
docker info --format '{{.OSType}}/{{.Architecture}}'
docker compose version --short
udevadm settle --timeout=45
mkdir "$seed" "$runtime" "$workspace"
mount -o ro,nosuid,nodev,noexec /dev/disk/by-label/cidata "$seed" ||
    mount -o ro,nosuid,nodev,noexec /dev/disk/by-label/CIDATA "$seed"
mount -o ro,nosuid,nodev,noexec /dev/disk/by-label/EMULEBB_ARM64_RUNTIME "$runtime"
(cd "$seed" && sha256sum -c WHEELS.SHA256)
(
    cd "$runtime"
    {
        printf '%s  runtime.tar\n%s  builder.tar\n%s  runtime-inputs.json\n%s  arm64-compose-authority.json\n' "$1" "$2" "$3" "$4"
        if test "$#" -eq 5; then printf '%s  preloaded-helpers.json\n' "$5"; fi
    } | sha256sum -c -
)
mkdir "$workspace/python-runtime"
for wheel in "$seed"/*.whl; do
    python3 -B -m zipfile -e "$wheel" "$workspace/python-runtime"
done
tar --extract --file "$runtime/runtime.tar" --directory "$workspace" --no-same-owner
tar --extract --file "$runtime/builder.tar" --directory "$workspace" --no-same-owner
export PYTHONPATH="$workspace/builder:$workspace/python-runtime"
cd "$workspace"
inputs_sha="$3"
if test "$#" -eq 5; then
    set -- --preloaded-helpers "$runtime/preloaded-helpers.json" "$5"
else
    set --
fi
python3 -B -m emule_workspace.arm64_compose_replay \
    --input-root "$workspace" --inputs "$runtime/runtime-inputs.json" --inputs-sha256 "$inputs_sha" \
    --output "$results" --run "$@" > "$workspace/replay.log" 2>&1
cmp "$results/arm64-compose-authority.json" "$runtime/arm64-compose-authority.json"
