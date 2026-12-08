#!/bin/sh
set -eu
udevadm settle --timeout=45
test -b /dev/disk/by-label/EMULELOONGTOOLS
mkdir -p /mnt/emulebb-tools
mount -o ro,nosuid,nodev,noexec /dev/disk/by-label/EMULELOONGTOOLS /mnt/emulebb-tools
/bin/sh /mnt/emulebb-tools/install-tools.sh
umount /mnt/emulebb-tools
exec /usr/bin/python3 -B /mnt/emulebb-fixture/run-package.py
