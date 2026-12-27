// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The addition without a chip: it plays a recording of the air (made by ../emulator/tape.py)
// through
// the tables and says every line that the board would say, on standard output. So the Pi's side can
// be tested with the board's own code (tests/radio/test_firmware_lines.py).
//
//   lines RECORDING [MS:COMMAND ...]      e.g.  lines home.air "0:guard own 00:00:5E:00:53:01"
//   lines read                            typed text on standard input: what the board makes of it,
// one line for each command: number of the verb, address or numbers of lines or dBm or "-"
//
// Time is the recording's. The sleeping, the lock and the driver are not in it: those are the
// emulator's part.
#include "../../src/guard_talk.h"
#include <map>
#include "check.h"
#include "../standin/src/air.h"
using namespace guard;

static Radio radio; static Talk talk; static Pace pace;
static bool waves_wanted; static uint32_t status_ms; static bool status_wanted = true;
static uint32_t skew;                 // the ticks begin here, the uptime at 0
static Crowd crowd; static Everybody all; static Shape shapes[320]; static Sample raws[96];
static bool everybody; static uint32_t everybody_ms;

static uint64_t up(uint32_t now) { return now - skew; }

static void obey(const std::string& text, uint32_t now) {
  const Command c = read_command(text.data(), static_cast<int>(text.size()));
  status_wanted = c.verb != Verb::PROOF;
  if (c.verb == Verb::PROOF) talk.prove(radio, now, up(now));
  if (c.verb == Verb::OWN && c.named) radio.name_own(c.mac);
  if (c.verb == Verb::TRACK && c.named) {
    memcpy(radio.follow.mac, c.mac, 6);
    radio.follow.n = 0;
    radio.follow.on = 1;
    talk.follow(radio, now);
  }
  if (c.verb == Verb::TRACK_OFF) radio.follow.on = 0;
  if (c.verb == Verb::QUICK) talk.quick(radio, now);
  if (c.verb == Verb::MOTION && c.named) {
    memcpy(radio.wave_from, c.mac, 6);
    radio.wave_on = 1;
    waves_wanted = true;
    talk.waves(radio, now);
  }
  if (c.verb == Verb::MOTION_OFF) { radio.wave_on = 0; waves_wanted = everybody; }
  if (c.verb == Verb::WAVES) {
    everybody_ms = now;
    all.loudest = c.loudest;
    if (everybody) return;
    everybody = waves_wanted = true;
    crowd.begin(now);
    all.begin(&crowd, shapes, 320, raws, 96, now);
    all.loudest = c.loudest;
    radio.crowd = &crowd;
    talk.all = &all;
  }
  if (c.verb == Verb::BEAM && everybody) all.aim(c.line, c.many, now);
  if (c.verb == Verb::WAVES_OFF) {
    everybody = false;
    radio.crowd = nullptr;
    talk.all = nullptr;
    waves_wanted = radio.wave_on;
  }
  if (c.verb == Verb::FAST || c.verb == Verb::SLOW) {
    pace.fast = talk.quick_line = c.verb == Verb::FAST;
    status_wanted = false;
  }
}

// as air.cpp makes them
static void waves(const AirFrame& f, const uint8_t* bytes, uint32_t now, uint32_t stamp) {
  static int noise = 0; int8_t iq[128];
  for (int i = 0; i < 64; i++) {
    const int bend = ((i < 32 ? i : i - 64) + 32 + f.shape * 3) % 64;
    const int size = 40 + (bend < 32 ? bend : 64 - bend) + noise % 2, turn = (i + f.shape) & 3;
    iq[2 * i] = static_cast<int8_t>(turn == 0 ? size : turn == 1 ? -size : 0);
    iq[2 * i + 1] = static_cast<int8_t>(turn == 2 ? size : turn == 3 ? -size : 0);
  }
  noise++; iq[0] = iq[1] = iq[2] = iq[3] = 77;
  if (f.flags & 4) { if (radio.crowd) crowd.tally.broken++; return; }
  if (radio.crowd) crowd.wave(stamp, f.rssi, iq, 128, true, static_cast<uint8_t>(20 + f.shape),
                              static_cast<int8_t>(5 - f.shape));
  radio.waves_in(bytes, f.sig_len, f.flags & 1, f.rssi, now, iq, 128, true);
}

// The frames of one moment, as the driver hands them over: the waves of all that wait first.
struct Heard1 { const AirFrame* f; const uint8_t* stored; uint32_t stamp; };
static void hear(const std::vector<Heard1>& some, uint32_t now) {
  const uint32_t ctrl = widened_ctrl(5, 0, waves_wanted);
  for (bool wave : {true, false}) for (const Heard1& h : some) {
    const AirFrame& f = *h.f;
    // guard.cpp sorts these out
    if (f.rx_state || f.kind > 2 || f.sig_len < 14) continue;
    // ... and the driver these
    if (f.kind == 1 && !(ctrl >> (16 + (h.stored[0] >> 4)) & 1)) continue;
    Bytes b(f.sig_len - 4u);
    for (size_t i = 0; i < b.size(); i++) b[i] = i < f.kept ? h.stored[i]
        : static_cast<uint8_t>(i * 37 + 11);
    const uint8_t* at = at_edge(b);
    if (wave) { if (f.flags & 2) waves(f, at, now, h.stamp); continue; }
    radio.frame(f.kind,
        {at, now, h.stamp, static_cast<uint16_t>(b.size()), f.rssi, f.channel
        ? f.channel : static_cast<uint8_t>(6), f.speed,
        static_cast<uint8_t>(f.flags & 1 ? GROUPED : 0)});
  }
}

static void speak(uint32_t now) {
  static char line[LINE_LONGEST + 1];
  if (!pace.may(now)) {
    const Say extra = pace.may(now, true) ? talk.extra(radio, now) : Say::NOTHING;
    if (extra == Say::NOTHING) return;
    const int n = talk.next(radio, now, up(now), false, line, extra);
    fwrite(line, 1, static_cast<size_t>(n), stdout); pace.sent(now, n, true);
    talk.went(radio, now, 7);
    return;
  }
  int n = 0;
  if (!talk.answering() && (status_wanted || now - status_ms >= 30000)) {
    Status s{};
    s.on = true;
    s.motion = radio.wave_on;
    s.waves = everybody;
    s.csi = s.wide = true;
    s.ch = radio.ch;
    s.up = up(now);
    s.seen = radio.c.seen - radio.c.shed;
    s.lost = radio.c.shed;
    s.free = 150000;
    s.temp = 53;
    s.cycles = 240;
    s.took = {0, 9 * 240, 100 * 3 * 240, 100, 0};
    s.stack = 1500;
    s.idle = 91;
    s.track = radio.follow.on ? radio.follow.mac : nullptr;
    s.boot = "power";
    n = write_status(line, s); status_wanted = false; status_ms = now;
    fwrite(line, 1, static_cast<size_t>(n), stdout); pace.sent(now, n);
    return;
  }
  n = talk.next(radio, now, up(now), false, line);
  if (talk.what == Say::NOTHING) return;
  if (n <= 0 || n > LINE_LONGEST) { fprintf(stderr, "a line of %d bytes\n", n); exit(1); }
  fwrite(line, 1, static_cast<size_t>(n), stdout); pace.sent(now, n, talk.is_extra());
  talk.went(radio, now, 7);
}

static int read_typed() {
  Ear ear; char text[COMMAND_LONGEST + 1];
  for (int c; (c = getchar()) != EOF;) {
    const uint8_t b = static_cast<uint8_t>(c);
    if (!ear.feed(&b, 1)) continue;
    const Command got = read_command(text, ear.next(text));
    printf("%d ", static_cast<int>(got.verb));
    if (got.many) {
      for (int i = 0; i < got.many; i++) printf("%s%d", i ? "," : "", got.line[i]);
      puts("");
      continue;
    }
    if (got.verb == Verb::WAVES && got.loudest != 127) { printf("%d\n", got.loudest); continue; }
    if (!got.named) { puts("-"); continue; }
    for (int i = 0; i < 6; i++) printf("%s%02X", i ? ":" : "", got.mac[i]);
    puts("");
  }
  return 0;
}

int main(int count, char** word) {
  if (count == 2 && !strcmp(word[1], "read")) return read_typed();
  if (count < 2) { fputs("lines RECORDING [MS:COMMAND ...]\n", stderr); return 2; }
  FILE* file = fopen(word[1], "rb"); Bytes tape; uint8_t block[4096];
  if (!file) { perror(word[1]); return 2; }
  for (size_t n; (n = fread(block, 1, sizeof block, file)) > 0;) tape.insert(tape.end(), block,
      block + n);
  fclose(file);
  if (tape.size() < 12 || memcmp(tape.data(), "AIR1", 4)) {
    fputs("this is no recording\n", stderr);
    return 2;
  }
  std::multimap<uint32_t, std::string> typed; uint32_t rest = 32000;
  for (int i = 2; i < count; i++) {
    const std::string w = word[i]; const size_t cut = w.find(':');
    if (w.compare(0, 6, "clock=") == 0) skew = static_cast<uint32_t>(strtoul(w.c_str() + 6, nullptr,
        0));
    else if (w.compare(0, 5, "rest=") == 0) rest
        = static_cast<uint32_t>(strtoul(w.c_str() + 5, nullptr, 0));
    else typed.emplace(static_cast<uint32_t>(strtoul(w.c_str(), nullptr, 10)), w.substr(cut + 1));
  }
  radio.clear(20261225); talk.begin(radio, skew); talk.calm = true;
  size_t at = 12; uint64_t due = 0; uint32_t end = 0;
  auto frame = [&] { return reinterpret_cast<const AirFrame*>(&tape[at]); };
  if (at < tape.size()) due = frame()->gap_us;
  for (uint32_t ms = 0; at < tape.size() || ms < end; ms++) {
    const uint32_t now = skew + ms;
    while (!typed.empty() && typed.begin()->first <= ms) {
      obey(typed.begin()->second, now);
      typed.erase(typed.begin());
    }
    std::vector<Heard1> some;
    while (at < tape.size() && due <= ms * 1000ull) {
      some.push_back({frame(), &tape[at + sizeof(AirFrame)],
                      static_cast<uint32_t>(due) + frame()->late_us});
      at += sizeof(AirFrame) + ((frame()->kept + 3u) & ~3u);
      if (at < tape.size()) due += frame()->gap_us;
      end = ms + rest;
      if (some.size() == 8) { hear(some, now); some.clear(); }
    }
    hear(some, now);
    if (everybody && now - everybody_ms >= 20000) obey("guard waves off", now);
    if (everybody) all.gather(now, up(now), talk.quick_line);
    if (ms % 10 == 0 && radio.wave_on) talk.moving.gather(radio);
    if (ms % 10 == 0) { talk.temp = 53; talk.listen(radio, now, true, 6, 7); }
    speak(now);
  }
  return 0;
}
