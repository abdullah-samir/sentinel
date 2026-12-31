#!/bin/bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
# Builds the program of an extra ear with the compiler and the libraries that PlatformIO has left
# on this Pi (~/.platformio/packages). They are only read. The same source gives the same bytes.
#
#   build.sh                 the finished files for the repository, into image/
#   build.sh FOLDER [WHAT]   anything else, into FOLDER: -Dname=value, -Wl,... or more sources.
#                            WITHOUT="a b": leaves out these libraries (the emulator has no radio)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "${1:-$here/image}" && cd "${1:-$here/image}" && pwd)
[ $# -gt 0 ] && shift

packages=${PLATFORMIO_CORE_DIR:-$HOME/.platformio}/packages
libs=$packages/framework-arduinoespressif32-esp32s3-libs
cc=$packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf
esptool=$packages/tool-esptool/esptool
table=$packages/framework-arduinoespressif32/tools/gen_esp32part.py
work=$(mktemp -d "${TMPDIR:-/tmp}/ear-build.XXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"

sources=("$here/src/ear.cpp") flags=() links=()
for more in "$@"; do
  case $more in *.cpp) sources+=("$more");; -Wl,*) links+=("$more");; *) flags+=("$more");; esac
done
objects=()
for source in "${sources[@]}"; do
  object=$(basename "$source" .cpp).o
  "$cc-g++" "@$libs/flags/cpp_flags" "@$libs/flags/defines" "-I$libs/dio_qspi/include" \
    -iprefix "$libs/include/" "@$libs/flags/includes" -std=gnu++2b -Os -Wall -Wextra \
    -Wno-missing-field-initializers -Wno-unused-function -fno-exceptions -fno-rtti \
    "-ffile-prefix-map=$here=ear" "-ffile-prefix-map=$(dirname "$here")=." \
    "-ffile-prefix-map=$libs=libs" "-ffile-prefix-map=$work=." \
    -fstack-usage ${flags[@]+"${flags[@]}"} -c "$source" -o "$object"
  objects+=("$object")
done

# The libraries were made for Arduino: what only that needs stays away. The memory picture of a
# fall as well: it would write the password of the Wi-Fi into another place of the flash.
sed -e 's/-u _Z5setupv//; s/-u _Z4loopv//; s/-u esp_system_include_coredump_init//' \
    -e 's/-Wl,--wrap=_Z[^ ]*//g; s/-u __wrap__Z[^ ]*//g' "$libs/flags/ld_flags" > ld_flags
sed "$(for lib in ${WITHOUT:-}; do printf 's/ -l%s / /g;' "$lib"; done)" \
    "$libs/flags/ld_libs" > ld_libs
"$cc-g++" @ld_flags "-L$libs/lib" "-L$libs/ld" "-L$libs/dio_qspi" "@$libs/flags/ld_scripts" \
  -Wl,--wrap=lmacProcessRxSucData -Wl,--wrap=temp_sensor_get_raw_value \
  -Wl,--wrap=panicHandler -Wl,--wrap=xt_unhandled_exception \
  ${links[@]+"${links[@]}"} \
  "${objects[@]}" -Wl,--start-group @ld_libs -Wl,--end-group \
  -Wl,-Map=ear.map -o ear.elf

image() { "$esptool" --chip esp32s3 elf2image --flash-mode dio --flash-freq 80m --flash-size 4MB \
          "$@" > esptool.log 2>&1 || { cat esptool.log; exit 1; }; }
image --elf-sha256-offset 0xb0 -o ear.bin ear.elf
image -o boot.bin "$libs/bin/bootloader_dio_80m.elf"
python3 -I "$table" -q "$here/partitions.csv" table.bin
python3 -I - "$packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin" <<'PY'
# 0x9000 to 0xFFFF: nothing is remembered, and the first program begins. So nothing of what was on
# a board before can disturb.
import sys
start = open(sys.argv[1], "rb").read()
open("start.bin", "wb").write((b"\xff" * 0x5000 + start).ljust(0x7000, b"\xff"))
PY
cp boot.bin table.bin start.bin ear.bin "$out/"
python3 -I -B "$here/note.py" . json      # proves that no frame waits for the flash
if [ "$out" = "$here/image" ]; then cp ear.json "$out/"
else cp ear.json ear.elf ear.map ./*.su "$out/"; fi
"$cc-size" -A ear.elf | awk '$1 ~ /iram0|dram0|flash|rtc/ {s = s $1 " " $2 "  "} END {print s}'
ls -l ear.bin | awk '{print "ear.bin " $5 " bytes"}'
