// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Whatever comes from the air: no byte behind a frame is read, no table is damaged, nothing is
// counted twice, and the clock may run over. `test_frames N` plays N random frames.
#include "../../src/guard_radio.h"
#include "check.h"
using namespace guard;

static Radio radio;

static void hear(int kind, const Bytes& f, uint32_t ms, int rssi = -50, int channel = 6) {
  const Rx r{at_edge(f), ms, ms * 1000, static_cast<uint16_t>(f.size()), static_cast<int8_t>(rssi),
      static_cast<uint8_t>(channel)};
  radio.frame(kind, r);
}
// Everything that follows a frame or a wave sample, too.
static void all_on() {
  radio.clear(dice());
  radio.follow.on = 1;
  put_mac(radio.follow.mac, 5);
  radio.wave_on = 1;
  put_mac(radio.wave_from, 1);
}

static void every_kind_at_every_length() {
  all_on();
  uint32_t ms = 1000;
  for (int first = 0; first < 256; first += 4)                    // every kind and subtype
    for (int size = 10; size <= 1600; size += size < 200 ? 1 : 47)
      for (int fill = 0; fill < 3; fill++) {
        Bytes f(static_cast<size_t>(size), fill == 0 ? 0 : 0xFF);
        if (fill == 2) for (auto& b : f) b = static_cast<uint8_t>(dice());
        f[0] = static_cast<uint8_t>(first);
        hear(first >> 2 & 3, f, ms += 1);
      }
  // still running: nothing was read behind the end
  checks++;
}

// a good beacon, cut at every place; then with lies about its lengths
static void cut_beacons() {
  all_on();
  const Bytes good = beacon(1, 123456789, 7, 100, std::string(32, 'n'));
  for (size_t n = 10; n <= good.size(); n++)
    hear(0, Bytes(&good[0], &good[0] + n), static_cast<uint32_t>(2000 + n));
  for (size_t at = 36; at < good.size(); at++)
    for (int lie : {0, 1, 2, 31, 32, 33, 127, 200, 255}) {
      Bytes f = good; f[at] = static_cast<uint8_t>(lie);
      hear(0, f, static_cast<uint32_t>(5000 + at));
    }
  checks++;
}

static void random_frames(long count) {
  all_on();
  const uint32_t seen = radio.c.seen;
  for (long i = 0; i < count; i++) {
    Bytes f(10 + (roll(4) ? roll(60) : roll(400)));
    for (auto& b : f) b = static_cast<uint8_t>(dice());
    if (roll(8)) f[0] = static_cast<uint8_t>(roll(16) << 4 | roll(3) << 2);
    if (f.size() >= 22 && roll(3)) {
      put_mac(&f[10], roll(200));
      put_mac(&f[4], roll(200));
      put_mac(&f[16], roll(20));
    }
    const uint32_t ms = static_cast<uint32_t>(i / 4) + 4294000000u;     // the clock ends on the way
    const Rx r{at_edge(f), ms, static_cast<uint32_t>(dice()), static_cast<uint16_t>(f.size()),
        static_cast<int8_t>(dice()), static_cast<uint8_t>(roll(16))};
    radio.frame(roll(5) ? f[0] >> 2 & 3 : static_cast<int>(roll(3)), r);
    if (f.size() >= 24 && !roll(4)) {
      int8_t iq[128]; for (auto& x : iq) x = static_cast<int8_t>(dice());
      radio.waves_in(at_edge(f), static_cast<int>(f.size()) + 4, static_cast<uint8_t>(roll(4)), -50,
          static_cast<uint32_t>(i * 7), iq, 128, roll(2));
    }
  }
  CHECK(radio.c.seen - seen == static_cast<uint32_t>(count));
}

static void counted_right() {
  radio.clear(1);
  uint32_t ms = 1000;
  for (int i = 0; i < 10; i++) hear(0, beacon(1, 102400ull * static_cast<uint64_t>(i), i),
      ms += 100);
  for (int i = 0; i < 7; i++) hear(2, data_frame(100, 1, true, i % 2), ms += 5, -40 - i);
  for (int i = 0; i < 5; i++) hear(2, data_frame(100, 1, false), ms += 5);
  hear(0, mgmt(12, UINT32_MAX, 1, 1, 50), ms += 5);
  hear(0, mgmt(10, 100, 1, 1, 51), ms += 5);
  hear(0, mgmt(11, 1, 100, 1, 52), ms += 5); hear(0, mgmt(0, 1, 100, 1, 53), ms += 5);
  hear(1, control(11, 1, 100, 1000, 16), ms += 5);                // RTS, reserves 1,000 us
  hear(1, control(12, 100, 0, 600, 10), ms += 20);                // CTS
  hear(1, control(12, 100, 0, 600, 10), ms);                      // ... the same time once more
  hear(1, control(10, 1, 100, 0xC001, 16), ms += 5);              // PS-Poll: this number is no time
  hear(1, control(13, 100, 0, 0, 10), ms += 5);                   // an acknowledgement
  const Counts& c = radio.c;
  CHECK(c.beacon == 10 && c.data == 12 && c.mgmt == 14, "%u %u %u", c.beacon, c.data, c.mgmt);
  CHECK(c.deauth == 1 && c.disassoc == 1 && c.auth == 1 && c.assoc == 1);
  CHECK(c.rts == 1 && c.cts == 2 && c.ctrl == 4, "%u %u %u", c.rts, c.cts, c.ctrl);
  CHECK(c.nav_us == 1600, "%u us reserved", c.nav_us);
  CHECK(c.bad == 0, "%u", c.bad);
}

static void kinds_that_do_not_fit() {  // the driver and the frame must say the same
  radio.clear(1);
  hear(0, data_frame(100, 1, true), 1000);
  hear(2, beacon(1, 5, 1), 1001);
  hear(1, data_frame(100, 1, true), 1002);
  // another version
  Bytes wrong = data_frame(100, 1, true); wrong[0] |= 1; hear(2, wrong, 1003);
  hear(3, data_frame(100, 1, true), 1004);
  CHECK(radio.c.data == 0 && radio.c.mgmt == 0 && radio.c.bad == 5, "%u bad", radio.c.bad);
}

// at most 8 frames in one millisecond, the others are only counted
static void brake() {
  radio.clear(1);
  for (int i = 0; i < 100; i++) hear(2, data_frame(100, 1, true), 5000);
  CHECK(radio.c.seen == 100 && radio.c.data == 8 && radio.c.shed == 92, "%u %u", radio.c.data,
      radio.c.shed);
  hear(2, data_frame(100, 1, true), 5001);
  CHECK(radio.c.data == 9);
}

int main(int n, char** v) {
  every_kind_at_every_length(); cut_beacons(); counted_right(); kinds_that_do_not_fit(); brake();
  random_frames(n > 1 ? atol(v[1]) : 2000000);
  return verdict("frames");
}
