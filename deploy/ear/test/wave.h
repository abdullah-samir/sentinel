// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The invented waves, for the test on the Pi and for the emulated board alike. As the invented
// driver of deploy/esp-guard/test makes them, but each wave says which frame of the recording it
// belongs to, and each beacon carries the time at which it really went on the air, as an access
// point does it.
// So whatever comes out at the other end can be compared with the truth, one by one (air.py).
#pragma once
#include <stdint.h>
#include <string.h>

inline void make_wave(int8_t iq[128], int shape, uint32_t number) {
  for (int i = 0; i < 64; i++) {              // 64 pairs, 0 to 31 and -32 to -1
    const int carrier = i < 32 ? i : i - 64, bend = (carrier + 32 + shape * 3) % 64;
    const int size = 40 + (bend < 32 ? bend : 64 - bend), turn = (i + shape) & 3;
    iq[2 * i] = static_cast<int8_t>(turn == 0 ? size : turn == 1 ? -size : 0);
    iq[2 * i + 1] = static_cast<int8_t>(turn == 2 ? size : turn == 3 ? -size : 0);
  }
  iq[0] = iq[1] = iq[2] = iq[3] = 77;         // the first word is spoilt, and says so
  memcpy(iq + 76, &number, 4);                // the carriers -26 and -25
}
// A beacon gets the access point's clock: the recording's time, and its last byte 2^40 us.
inline void set_clock(uint8_t* frame, uint64_t at_us) {
  if (frame[0] != 0x80) return;
  const uint64_t clock = at_us + (static_cast<uint64_t>(frame[15]) << 40);
  memcpy(frame + 24, &clock, 8);
}
