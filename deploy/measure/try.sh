#!/bin/bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
#
# One minute of measuring with the Pi's own Wi-Fi chip on 5 GHz, before anything is installed.
#
#   sudo deploy/measure/try.sh FIRMWARE [CHANNEL] [KEEP]
#
# FIRMWARE is the file that build-firmware.sh has made. CHANNEL: the network's own one on 5 GHz;
# without it the chip looks for it (it only listens for that, too). KEEP: a file for what was
# measured, with letters instead of addresses, to look at later; "" or nothing: none is written.
#
# It uses the chip only when nobody else does, and stops without any change otherwise. Afterwards
# the usual firmware is loaded and NetworkManager may use the chip again, also after Ctrl-C or
# when it was killed. The box's own connection runs over another adapter and is not touched.
# Nothing is installed. If the chip does not come back, a restart of the Pi brings it back.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo: only root can load a driver." >&2; exit 1; }
[ $# -ge 1 ] && [ $# -le 3 ] || { sed -n '4,16p' "$0" | cut -c3- >&2; exit 2; }
# -B: root leaves no compiled files in a folder of yours.
exec /usr/bin/python3 -I -B "$(dirname "$(realpath "$0")")/trial.py" "$@"
