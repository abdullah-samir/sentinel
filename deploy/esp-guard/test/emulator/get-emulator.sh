#!/bin/bash
# Fetches Espressif's emulator for the ESP32-S3 (public, GPL-2.0) into the bench folder, checks
# its sum, and makes the two small libraries it asks for: SDL2 and slirp (window and network),
# which the bench never uses. No root, no packages. Nothing is ever deleted.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TO=${ESP_GUARD_BENCH:-$HOME/.cache/esp-guard-bench}/emulator
FILE=qemu-xtensa-softmmu-esp_develop_9.2.2_20261109-aarch64-linux-gnu.tar.xz
SUM=dad4a8f44b5649b1f110963d479a77edb0ad2484cde79403e3a19c50efdd5281
FROM=https://github.com/espressif/qemu/releases/download/esp-develop-9.2.2-20261109/$FILE
mkdir -p "$TO/lib"
if [ ! -s "$TO/$FILE" ]; then
  curl --http1.1 -fL --retry 3 -o "$TO/$FILE.part" "$FROM"
  echo "$SUM  $TO/$FILE.part" | sha256sum -c - >/dev/null \
    || { echo "this is not the published file: $TO/$FILE.part"; exit 1; }
  mv "$TO/$FILE.part" "$TO/$FILE"
fi
echo "$SUM  $TO/$FILE" | sha256sum -c - >/dev/null || { echo "damaged: $TO/$FILE"; exit 1; }
[ -x "$TO/qemu/bin/qemu-system-xtensa" ] || tar -xJf "$TO/$FILE" -C "$TO"
gcc -shared -fPIC -o "$TO/lib/libSDL2-2.0.so.0" "$HERE/stub/sdl.c"
gcc -shared -fPIC -Wl,--version-script="$HERE/stub/slirp.map" -Wl,-soname,libslirp.so.0 \
  -o "$TO/lib/libslirp.so.0" "$HERE/stub/slirp.c"
LD_LIBRARY_PATH="$TO/lib" "$TO/qemu/bin/qemu-system-xtensa" --version | head -1
