#!/bin/bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
#
# Makes the measuring firmware for the Pi's built-in Wi-Fi chip (BCM43455), for the radar on 5 GHz.
#
#   deploy/measure/build-firmware.sh [FOLDER [RESULT]]
#
# FOLDER is where it works (1 GB; default ~/sentinel-measure-build), RESULT where the finished
# file goes (default FOLDER/result). No root is needed, and nothing outside of FOLDER and RESULT
# is changed. What it does:
#   1. fetches the sources of nexmon and nexmon_csi (TU Darmstadt), each at one fixed commit, and
#      a few Debian packages, each checked against its checksum;
#   2. unpacks the packages into FOLDER. nexmon brings a compiler for 32 bit, so it needs the
#      32 bit libraries; one of its tools needs Python 2.7. Neither gets into this system;
#   3. builds in a closed room (a user namespace): there /lib holds these libraries, and there is
#      no network. nexmon would tell its makers about every build; that is switched off, too;
#   4. compares the result with the checksum of the first build (30 December 2026, twice, in two
#      folders), and deletes the rest.
#
# The finished file holds the firmware of the maker of the chip. It may not be passed on: it goes
# neither into git nor into a backup. This script makes the same one again, byte by byte.
#
# KEEP=1 keeps the folder. FETCH=1 only fetches (for a build without a network later).
set -euo pipefail

FOLDER=$(realpath -m "${1:-$HOME/sentinel-measure-build}")
RESULT=$(realpath -m "${2:-$FOLDER/result}")
NAME=cyfmac43455-7.45.189-csi.bin
EXPECTED=ceaf734b85e499a975fefc481be028741a045c2e430937b265183b8e5db652d4     # of 30 December 2026

NEXMON=fe7c7481dc15dac1e4fee69576e961982cb0064b
CSI=1232edf2cf1e7ae0561676c49e4dd4eb22c8a27e
NOW=https://snapshot.debian.org/archive/debian/20261215T000000Z/pool/main
OLD=https://snapshot.debian.org/archive/debian/20230901T000000Z/pool/main
PACKAGES="
9ee31e08c0f49c731883c22ea9ae94019bae6a751114afd66a2facbf50e6f6b6 now g/glibc/libc6_2.41-12+deb13u6_armhf.deb
9c82eecc30961a3da3e062c0dba8ce076736059f4b8e7794c803985e75aea48b now g/gcc-14/libstdc++6_14.2.0-19_armhf.deb
25910c3a0bce3985e388de445244578b7922dc670c9bba1c8673779b89447873 now g/gcc-14/libgcc-s1_14.2.0-19_armhf.deb
b74d0fa0aa9d1e2f7addae5d3c235fc881e1507d98559ab158362bef56877a56 now g/gmp/libgmp10_6.3.0+dfsg-3_armhf.deb
d2efdeb151ae18e07d41b08815a9f003c2d93beec13dbcc2b23794a7e6d69665 now m/mpclib3/libmpc3_1.3.1-1+b3_armhf.deb
75b15b85c73d2703b208ac47e5d4f27b81cfbc137e1e39359bb911f8d7c0c482 now m/mpfr4/libmpfr6_4.2.2-1_armhf.deb
6dbb4b7620d7f220717ed710ebc8a62af5a691131edb9d6d63dbf10fec3b3b86 now i/isl/libisl23_0.27-1_armhf.deb
2b5f5aa509bc12ef82cc42b854704ff538efabea9824b49ed53418f1eba43d51 now f/flex/flex_2.6.4-8.2+b4_arm64.deb
ff84d05910b1efe16acc4dfe3d2acc8ae83fb2ce4a4283944f53faa53304d330 now f/flex/libfl2_2.6.4-8.2+b4_arm64.deb
382939a96f335b0ae0336292556b95189a04eb7b989690ba6015f9ee56736fab now f/flex/libfl-dev_2.6.4-8.2+b4_arm64.deb
569526fe4c0ad601e8985e112c06272f8c223ee04f652621e941985a65860003 now v/vim/xxd_9.1.1230-2+deb13u2_arm64.deb
02c150099c267c2c8e50fb524c2e34d14a3633a92fabcf0faa68f0d432db54df old p/python2.7/python2.7-minimal_2.7.18-8_arm64.deb
50f524b93c1b7a960988c2ceb9780c98f055f89190204a1a14ed3fa92638cb11 old p/python2.7/libpython2.7-minimal_2.7.18-8_arm64.deb
8359256ce1bf3c88637d4d68a48fe6b2e205cae6b1946e15df6f58d1b19cbe66 old p/python2.7/libpython2.7-stdlib_2.7.18-8_arm64.deb
"

say()  { printf '\n== %s\n' "$*"; }
stop() { printf '\nStopped: %s\n' "$*" >&2; exit 1; }

# --- may it work here at all? ---------------------------------------------------------------
[ "$(id -u)" -ne 0 ] || stop "run this as an ordinary user, not as root."
[ "$(uname -m)" = aarch64 ] || stop "this has to run on a 64 bit Raspberry Pi (here: $(uname -m))."
[ "$(getconf PAGESIZE)" = 4096 ] || stop "the compiler needs a kernel with pages of 4 KB. On a Pi 5: kernel=kernel8.img in /boot/firmware/config.txt, then start again."
missing=
for tool in git curl make gcc gawk bison m4 patch dpkg-deb python3 unshare chroot sha256sum; do
  command -v "$tool" >/dev/null || PATH="$PATH:/usr/sbin" command -v "$tool" >/dev/null || missing="$missing $tool"
done
[ -z "$missing" ] || stop "these programs are missing:$missing"
unshare -Urmn true 2>/dev/null || stop "this system allows no user namespaces."
mkdir -p "$FOLDER" "$RESULT"
free=$(df -Pm "$FOLDER" | awk 'NR==2 {print $4}')
[ "$free" -ge 1500 ] || stop "1500 MB have to be free at $FOLDER, there are $free."
cd "$FOLDER"

# --- 1. fetch -------------------------------------------------------------------------------
source_at() {                              # folder, address, commit, the directories that are needed
  local to=$1 from=$2 commit=$3; shift 3
  if [ "$(git -C "$to" rev-parse HEAD 2>/dev/null || true)" != "$commit" ]; then
    rm -rf "$to"; git init -q "$to"
    git -C "$to" remote add origin "$from"
    git -C "$to" config remote.origin.promisor true
    git -C "$to" config remote.origin.partialclonefilter blob:none
    [ $# -eq 0 ] || git -C "$to" sparse-checkout set --cone "$@"
    git -C "$to" fetch -q --depth 1 --filter=blob:none origin "$commit"
    git -C "$to" -c advice.detachedHead=false checkout -q "$commit"
  fi
  [ "$(git -C "$to" rev-parse HEAD)" = "$commit" ] || stop "$to is not at $commit."
}
say "Sources of nexmon (some 150 MB) and nexmon_csi"
GCC=gcc-arm-none-eabi-5_4-2016q2-linux-armv7l
source_at nexmon https://github.com/seemoo-lab/nexmon.git $NEXMON \
  buildtools/$GCC buildtools/b43-v3 buildtools/scripts buildtools/gcc-nexmon-plugin-arm \
  buildtools/flash_patch_extractor firmwares/bcm43455c0/7_45_189 \
  patches/common patches/include patches/bcm43455c0/7_45_189
source_at nexmon_csi https://github.com/seemoo-lab/nexmon_csi.git $CSI

say "Debian packages"
mkdir -p packages
while read -r sum from path; do
  [ -n "$sum" ] || continue
  file=packages/$(basename "$path"); base=$NOW; [ "$from" = now ] || base=$OLD
  if ! echo "$sum  $file" | sha256sum -c --quiet 2>/dev/null; then
    curl -fsSL --retry 3 -m 200 -o "$file.part" "$base/${path//+/%2B}" || stop "$path cannot be fetched."
    echo "$sum  $file.part" | sha256sum -c --quiet || stop "$path is not the file it was."
    mv "$file.part" "$file"
  fi
done <<<"$PACKAGES"
[ -z "${FETCH:-}" ] || { echo "Fetched. Run it again without FETCH=1 to build."; exit 0; }

# --- 2. the closed room ---------------------------------------------------------------------
say "The closed room"
rm -rf room tools extra; mkdir -p room/{usr,proc,dev,etc,tmp,build} room/lib tools extra
for package in packages/*.deb; do dpkg-deb -x "$package" extra; done
# The names that the old compiler asks for; nexmon's guide links them in the same way.
arm=extra/usr/lib/arm-linux-gnueabihf
[ -d "$arm" ] || stop "the packages lie otherwise than expected."
ln -sf libisl.so.23 $arm/libisl.so.10
ln -sf libmpfr.so.6 $arm/libmpfr.so.4
# Its /lib: that of this system, and beside it the 32 bit libraries.
for x in /usr/lib/*; do ln -s "$x" "room/lib/$(basename "$x")"; done
rm -f room/lib/arm-linux-gnueabihf room/lib/ld-linux-armhf.so.3
ln -s /build/$arm room/lib/arm-linux-gnueabihf
ln -s /build/$arm/ld-linux-armhf.so.3 room/lib/ld-linux-armhf.so.3
ln -s usr/bin room/bin; ln -s usr/sbin room/sbin

# Small helpers. zlib-flate comes with qpdf otherwise, which brings twenty libraries.
cat > tools/zlib-flate <<'T'
#!/usr/bin/python3 -I
import sys, zlib
sys.stdout.buffer.write(zlib.compress(sys.stdin.buffer.read()))
T
cat > tools/python2.7 <<'T'
#!/bin/sh
PYTHONHOME=/build/extra/usr exec /build/extra/usr/bin/python2.7 "$@"
T
cat > tools/flex <<'T'
#!/bin/sh
exec /build/extra/usr/bin/flex "$@"
T
cat > tools/xxd <<'T'
#!/bin/sh
exec /build/extra/usr/bin/xxd "$@"
T
chmod +x tools/*
ln -s /usr/bin/gawk tools/awk                  # otherwise a link by way of /etc, which is empty here

cat > inside.sh <<'T'
# Runs inside the room, as nobody but itself, without a network.
set -euo pipefail
export PATH=/build/tools:/usr/bin:/usr/sbin HOME=/tmp LC_ALL=C TZ=UTC
export LIBRARY_PATH=/build/extra/usr/lib/aarch64-linux-gnu C_INCLUDE_PATH=/build/extra/usr/include-flex
export LD_LIBRARY_PATH=/build/extra/usr/lib/aarch64-linux-gnu
cd /build/nexmon
touch DISABLE_STATISTICS
set +u; source setup_env.sh; set -u
"${CC}gcc" --version | head -1
python2.7 -V
make -s -C buildtools/flash_patch_extractor
make -s -C buildtools/b43-v3/assembler
make -s -C buildtools/b43-v3/disassembler
make -s -C firmwares/bcm43455c0/7_45_189
# Do the tools work as they are built today? The maker's program for the radio's own processor,
# taken apart and put together again, has to be the same bytes.
b43=$PWD/buildtools/b43-v3 ucode=$PWD/firmwares/bcm43455c0/7_45_189/ucode.bin
"$b43/disassembler/b43-dasm" "$ucode" /tmp/apart.asm --arch 15 --format raw-le32 2>/dev/null
PATH="$PATH:$b43/assembler" "$b43/assembler/b43-asm" /tmp/apart.asm /tmp/again.bin \
  --cpp-args -- --format raw-le32 2>/dev/null
cmp /tmp/again.bin "$ucode"
echo "The tools were checked: the maker's program comes out of them unchanged."
cd patches/bcm43455c0/7_45_189/nexmon_csi
rm -f BUILD_NUMBER
make -f Makefile.rpi clean-firmware >/dev/null
make -f Makefile.rpi brcmfmac43455-sdio.bin GIT_VERSION="$VERSION"
if grep -q -i -e fuzz -e reject -e fail log/patch.log; then cat log/patch.log; exit 1; fi
T

# The date of the build would make every result another one. "python2.7" stands in the first line
# of the one tool that needs it, as nexmon's guide says.
at=nexmon/patches/bcm43455c0/7_45_189/nexmon_csi
rm -rf "$at"; cp -r nexmon_csi "$at"; rm -rf "$at/.git"
sed -i 's/__DATE__/"Sep 30 2026"/; s/__TIME__/"16:27:58"/' "$at/src/version.c"
sed -i '1 s/python.*$/python2.7/' nexmon/buildtools/b43-v3/debug/b43-beautifier
# flex's header, where only the assembler looks for it.
mkdir -p extra/usr/include-flex; cp extra/usr/include/FlexLexer.h extra/usr/include-flex/ 2>/dev/null || true

# --- 3. build -------------------------------------------------------------------------------
say "Build"
begin=$SECONDS
unshare -Urmn --propagation private bash -euo pipefail -c '
  cd "$1"
  mount --rbind /usr room/usr; mount --rbind /dev room/dev; mount --rbind /proc room/proc
  mount --bind "$1" room/build
  mount -t tmpfs none room/tmp
  PATH="$PATH:/usr/sbin" exec chroot room /usr/bin/env -i VERSION="$2" /usr/bin/bash /build/inside.sh
' _ "$FOLDER" "${CSI:0:7}" 2>&1 | tee build.log | grep -v -e '^ *#' -e '^ *$' || stop "the build failed: $FOLDER/build.log, and the folder log in $FOLDER/$at"
made=$at/brcmfmac43455-sdio.bin
[ -s "$made" ] || stop "no firmware came out: $FOLDER/build.log, and the folder log in $FOLDER/$at"
grep -aq "nexmon.org/csi: ${CSI:0:7}" "$made" || stop "what came out does not carry the mark of nexmon_csi."

# --- 4. the result --------------------------------------------------------------------------
install -m 0644 "$made" "$RESULT/$NAME"
sum=$(sha256sum "$RESULT/$NAME" | cut -d' ' -f1)
echo "$sum  $NAME" > "$RESULT/$NAME.sha256"
say "Made in $((SECONDS - begin)) seconds: $RESULT/$NAME"
echo "size      $(stat -c %s "$RESULT/$NAME") bytes"
echo "sha256    $sum"
if [ "$sum" = "$EXPECTED" ]; then echo "It is, byte by byte, the file of the first build."
else echo "It is NOT the file of the first build ($EXPECTED)."; fi
if [ -z "${KEEP:-}" ]; then
  rm -rf nexmon nexmon_csi packages room tools extra inside.sh
  echo "The folder was emptied; build.log is still there."
fi
echo
echo "To install it (only root can change it there):"
echo "  sudo install -D -o root -g root -m 0644 $RESULT/$NAME /usr/local/lib/sentinel/measure/$NAME"
