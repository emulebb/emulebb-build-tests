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
su -m nobody -c "$builder build $tools --slug $slug --archive '$media/source-bundle.tar.gz' \
    --expected-archive-sha256 '$(sha "$media/source-bundle.tar.gz")' --manifest '$media/source-bundle.json' \
    --expected-manifest-sha256 '$(sha "$media/source-bundle.json")' --toolchain-receipt '$work/toolchain.json' \
    --expected-toolchain-sha256 '$(sha "$work/toolchain.json")' --minimum-free-bytes 8589934592 --jobs 2 \
    --output-root '$work' --scratch-root '$work/scratch' --destination '$work/result'"

stage=receipt
printf 'EMULEBB_OPENBSD_BUILD_OK %s %s\n' "$(sha "$work/result/native-build.json")" "$(sha "$work/result/payload/emulebb-rust")"
