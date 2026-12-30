# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented esptool for simusb.py: takes the words of the real one (4.7), says its lines, and
writes into a file instead of a board. The first word is the folder of the invented box. What the
real one says was seen on an emulated ESP32-S3."""
import json
import os
import sys
import time
from pathlib import Path


def main(root: Path, words: list) -> int:
    def after(name, usual=""):
        return words[words.index(name) + 1] if name in words else usual
    port = after("--port")
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
    board = json.loads((root / "boards.json").read_text())[os.path.realpath(port)]
    with open(root / "touched", "a") as f:
        f.write(json.dumps({"board": board["name"], "words": words}) + "\n")
    print("esptool.py v4.7.0\nSerial port " + port + "\nConnecting....")
    chip, mood = board["chip"], board["mood"]
    if mood == "dumb":
        print("\nA fatal error occurred: Failed to connect to Espressif device: No serial data "
              "received.")
        return 2
    if after("--chip", "auto") != "auto" and chip != "ESP32-S3":
        print(f"\nA fatal error occurred: This chip is {chip} not ESP32-S3. Wrong --chip argument?")
        return 2
    if mood == "locked":
        print(f"Chip is {chip} in Secure Download Mode")
    else:
        print(f"Chip is {chip} (QFN56) (revision v0.2)\nFeatures: WiFi, BLE\nCrystal is 40MHz\n"
              f"MAC: {board['mac']}")
    if "--no-stub" not in words:                          # Debian ships none for this chip
        raise FileNotFoundError("stub_flasher_32s3.json")
    if "flash_id" in words:
        print("Manufacturer: c8\nDevice: 4018\nDetected flash size: " + board["flash"])
        print("Flash type set in eFuse: " + ("octal (8 data lines)" if board["mood"] == "octal"
                                             else "quad (4 data lines)"))
        return 0
    memory = root / f"flash-{board['name']}"
    flash = bytearray(memory.read_bytes()) if memory.exists() else bytearray(b"\0" * (4 << 20))
    pairs = words[words.index("write_flash") + 1:]
    pairs = pairs[next(i for i, w in enumerate(pairs) if w.startswith("0x")):]
    for at, name in zip(pairs[::2], pairs[1::2]):
        data, at = open(name, "rb").read(), int(at, 16)
        for k in range(0, len(data), 4096):
            print("Writing at 0x%08x... (%d %%)" % (at + k, 100 * (k + 4096) // len(data)))
            flash[at + k:at + k + 4096] = data[k:k + 4096]
            memory.write_bytes(flash) if mood in ("weak", "slow") else None
            if mood == "weak" and at + k > 0x18000 or mood == "slow" and after(
                    "--baud") != "115200":
                print("\nA fatal error occurred: The chip stopped responding.")
                return 2
            time.sleep(.001)
        print("Wrote %d bytes (%d compressed) at 0x%08x in 0.1 seconds...\nHash of data verified."
              % (len(data), len(data) // 2, at))
    memory.write_bytes(flash)
    print("\nLeaving...\nHard resetting via RTS pin...")
    os.close(fd)
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2:]))
