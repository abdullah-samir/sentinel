#!/bin/bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
# run.sh [NAME ...]: compile the host tests (the logic of the addition, without a chip) and run
# them. Exit 0: all right. The programs go into the bench folder, never into the repository.
# lines.cpp is no test: tests/radio/test_firmware_lines.py of the project uses it.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); OUT=${ESP_GUARD_BENCH:-$HOME/.cache/esp-guard-bench}/host
mkdir -p "$OUT"; bad=0; names=("$@")
[ $# -gt 0 ] || for f in "$HERE"/test_*.cpp; do n=$(basename "$f" .cpp); names+=("${n#test_}"); done
FLAGS="-std=c++17 -O1 -g -Wall -Wextra -Werror -pthread -fno-sanitize-recover=all"
CHECKS="-fsanitize=undefined,bounds-strict,object-size"
for name in "${names[@]}"; do
  nice -n 15 g++ $FLAGS $CHECKS -o "$OUT/$name" "$HERE/test_$name.cpp" \
    && nice -n 15 "$OUT/$name" || { echo "WRONG: $name"; bad=1; }
done
exit $bad
