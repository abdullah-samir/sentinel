#!/bin/bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
# Everything that this Pi can prove about the addition without the board: one table, exit code.
# See prove.py and README.md. The first call fetches the emulator.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BENCH=${ESP_GUARD_BENCH:-$HOME/.cache/esp-guard-bench}
[ -x "$BENCH/emulator/qemu/bin/qemu-system-xtensa" ] || "$HERE/emulator/get-emulator.sh"
exec nice -n 15 python3 -B "$HERE/prove.py" "$@"
