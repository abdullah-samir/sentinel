// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// What is told after a restart: whatever stands in that memory, the line is a whole one and fits;
// the last steps in their order; and the warmth, reckoned from the sensor's own number.
#include <cstring>
#include <map>
#include <utility>
#include "../../src/guard_trace.h"
#include "check.h"
using namespace guard;

struct Fake {                                 // the chip's memory, for struct Handed
  static inline std::map<uint32_t, uint32_t> m;
  static inline int64_t once = -1;            // what the next look at the word sees, -1: as it is
  static uint32_t at(uint32_t a) {
    if (a == 0x3fcef944 && once >= 0) return static_cast<uint32_t>(std::exchange(once, -1));
    const auto i = m.find(a);
    return i == m.end() ? 0 : i->second;
  }
  static void put(uint32_t a, uint32_t v) { m[a] = v; }
};

static char out[LINE_LONGEST + 1];

static std::string told(const Life& l, uint32_t reset = 16, uint32_t khz = 151, uint64_t up = 627) {
  memset(out, 'x', sizeof out);
  const int n = write_trace(out, l, "watchdog", reset, khz, up);
  CHECK(n > 0 && n <= LINE_LONGEST && out[n - 1] == '\n' && out[n] == 'x', "%d", n);
  return std::string(out, static_cast<size_t>(n > 0 ? n - 1 : 0));
}
static bool whole(const std::string& s) {     // brackets, quotes and characters as in JSON
  std::string open;
  bool text = false;
  char before = 0;
  for (const char c : s) {
    if (c < ' ' || c > '~' || c == '\\') return false;
    if (c == '"') text = !text;
    if (text) continue;
    if ((before == ',' && c == ']') || (before == '[' && c == ',')) return false;
    before = c;
    if (c == '{' || c == '[') open += c;
    if ((c == '}' || c == ']') && (open.empty() || open.back() != (c == '}' ? '{' : '[')))
      return false;
    if (c == '}' || c == ']') open.pop_back();
  }
  return !text && open.empty();
}

int main() {
  Life l = {};
  CHECK(told(l) == "{\"t\":\"guard_trace\",\"up\":627,\"boot\":\"watchdog\",\"reset\":16,"
                   "\"khz\":151,\"ms\":0,\"steps\":[]}", "%s", out);

  // the same step again only moves the time on; the newest is told first
  uint32_t ms = 65000;                        // and the lower half of the time runs over
  step(l, Step::COMMAND, 7, ms);
  for (int i = 0; i < 9; i++) step(l, Step::SLEEPS, 0, ms += 100);
  step(l, Step::WARMTH, 0, ms += 5);
  std::string s = told(l);
  CHECK(l.n == 3);
  CHECK(s.find("\"ms\":65905,\"steps\":[[\"warmth\",0,0],[\"sleeps\",0,5],[\"command\",7,905]]}")
        != std::string::npos, "%s", s.c_str());
  for (int i = 0; i < 20; i++) step(l, i & 1 ? Step::WAITS : Step::WRITES, 0, ms += 1);
  s = told(l);
  CHECK(l.n == 23 && s.find("[[\"waits\",0,0],[\"writes\",0,1],[\"waits\",0,2],[\"writes\",0,3],"
                            "[\"waits\",0,4],[\"writes\",0,5]]") != std::string::npos, "%s", s.c_str());

  // two cores gave up, one 300 ms after the last step
  l.frame_ms = l.ms - 4;
  l.place = IN_WAVE;
  l.owner[0] = l.owner[1] = NOBODYS;
  l.owner[2] = FIRST_CORES;
  Fallen& f = l.fallen[0];
  f = {ALARM, 5, l.ms + 300, 0x4037dba4, 0, {0x80383a2d, 0x82173b45, 0}, {0x72617567, 0x64}};
  s = told(l);
  CHECK(s.find("\"frame\":4,\"in\":2,\"locks\":[-1,-1,0],\"fell\":[[0,2,5,300,\"4037dba4\",\"00000000\","
               "\"guard\",[\"40383a2a\",\"42173b42\",\"00000000\"]]]}") != std::string::npos,
        "%s", s.c_str());
  l.fallen[1] = f;
  l.frame_ms = l.ms + 280;                    // frames came after our last step
  s = told(l);
  CHECK(whole(s) && s.find("\"frame\":-280") != std::string::npos
        && s.find("]],[1,2,5,300,") != std::string::npos, "%s", s.c_str());

  // anything may stand there
  for (int i = 0; i < 200000; i++) {
    uint8_t* const b = reinterpret_cast<uint8_t*>(&l);
    for (size_t k = 0; k < sizeof l; k++) b[k] = static_cast<uint8_t>(roll(4) ? roll(256) : 255);
    if (roll(2)) l.fallen[roll(2)].how = 0;
    s = told(l, ~0u, ~0u, ~0ull);
    CHECK(whole(s), "%s", s.c_str());
    if (faults) break;
  }
  memset(&l, 0xff, sizeof l);
  for (int i = 0; i < STEPS; i++) l.step[i] = static_cast<uint32_t>(Step::WAVES_OFF) | 0xffffff00;
  CHECK(whole(told(l, ~0u, ~0u, ~0ull)));
  printf("  the longest line that is not chance: %zu bytes\n", told(l, 21, 200, 9999999999u).size());

  // the warmth: what the system says itself for each number, 0.4386 a step and 20.52 less
  for (uint32_t v = 24; v < 230; v++) {
    const int here = static_cast<int>((v * 4386.0 - 205200.0) / 10000.0);
    // ... whatever it was before, as long as no range ends near there: also after a cold start
    for (const int last : {NO_TEMP, here - 12, here, here + 12, 5, 20, 34, 45, 60, 69}) {
      int range = USUAL;
      CHECK(sensor_degrees(v, last, range) == here && range == USUAL, "%u %d", v, last);
    }
  }
  // a chip that gets warmer than 80 degrees and cools down again: Wi-Fi changes the range under us
  int last = NO_TEMP, range = 0;
  for (int tenths = 200, way = 5; tenths >= 200; tenths += way) {
    if (tenths == 950) way = -5;
    static bool upper;                        // it goes back at another place than it came
    if (tenths >= 800) upper = true;
    if (tenths < 210) upper = false;
    const double degrees = tenths / 10.0;
    const uint32_t v = static_cast<uint32_t>((degrees + 20.52 - (upper ? 27.88 : 0)) / 0.4386 + 0.5);
    last = sensor_degrees(v, last, range);
    CHECK(last >= degrees - 1.3 && last <= degrees + 1.3, "%.1f: %d", degrees, last);
  }
  // the word in the chip's memory: Wi-Fi begins, the word is overwritten, Wi-Fi begins anew
  constexpr uint32_t WORD = 0x3fcef944, TABLE = 0x3fcb1000, OTHER = 0x3fcb7004, HAND = 0x40378abc;
  for (const uint32_t bad : {0u, 0x01833136u, 0x3fcef945u, 0x3fcc0000u, 0xffffffffu, 0x3fd00000u}) {
    Fake::m.clear();
    Handed h = {};
    h.look<Fake>(WORD);                       // no Wi-Fi yet: nothing is known, nothing is written
    CHECK(!h.good && Fake::m.empty(), "%x", bad);
    Fake::m = {{WORD, TABLE}, {TABLE + 4, HAND}, {OTHER + 4, HAND}, {WORD - 8, 1}, {WORD - 4, 2},
               {WORD + 4, 3}, {WORD + 8, 4}};
    for (int k = 0; k < 3; k++) h.look<Fake>(WORD);
    CHECK(h.good == TABLE && h.hand == HAND && !h.mended && !h.misread, "%x", bad);
    Fake::m[WORD] = bad;
    h.look<Fake>(WORD);
    CHECK(Fake::m[WORD] == TABLE && h.mended == 1 && h.was == bad && !h.misread, "%x", bad);
    CHECK(h.beside[0] == 1 && h.beside[1] == 2 && h.beside[2] == 3 && h.beside[3] == 4, "%x", bad);
    Fake::once = bad;                         // the memory is right, one look is wrong
    h.look<Fake>(WORD);
    CHECK(Fake::m[WORD] == TABLE && h.mended == 1 && h.misread == 1, "%x", bad);
    Fake::m[WORD] = OTHER;                    // Wi-Fi was ended and has begun anew: no mistake
    h.look<Fake>(WORD);
    CHECK(h.good == OTHER && Fake::m[WORD] == OTHER && h.mended == 1, "%x", bad);
    Fake::m[WORD] = bad;
    Fake::m[OTHER + 4] = 7;                   // ... and the table is gone: nothing to put back
    h.look<Fake>(WORD);
    CHECK(Fake::m[WORD] == bad && h.mended == 1, "%x", bad);
  }
  // data frames beside the waves: only to learn who talks to whom
  static_assert(widened(F_MGMT) == (F_MGMT | F_CTRL | F_DATA) && widened(F_MGMT, false) == (F_MGMT | F_CTRL) &&
                widened(F_MGMT | F_DATA, false) == (F_MGMT | F_CTRL | F_DATA), "what the old one wants it gets");
  uint32_t with = 0, most = 0, run = 0;
  for (uint32_t ms = 0; ms < 3600000; ms += 100) {
    with += learns(ms);
    run = learns(ms) ? run + 1 : 0;
    if (run > most) most = run;
  }
  CHECK(learns(0) && learns(9900) && !learns(10000) && learns(120000) && !learns(123000), "%u", with);
  CHECK(with * 100 / 36000 == 2 && most == 100, "%u of 36000, %u", with, most);
  CHECK(!rest_after(0) && rest_after(1) == 60000 && rest_after(9) == 3600000, "%u", rest_after(2));
  Handed full = {1, 2, 4294967295u, 4294967295u, 4294967295u, {1, 2, 3, 4294967295u}};
  Status now = {};
  now.on = now.trial = now.wide = now.motion = now.csi = now.waves = true;
  now.ch = 13;
  now.up = 4294967295999ull;
  now.seen = now.lost = now.late = now.free = now.stack = now.took.looked = now.took.slow = 4294967295u;
  now.took.longest = now.took.sum = 4000000000u;
  now.cycles = 240;
  now.idle = 100;
  now.temp = -40;
  const uint8_t mac[6] = {2, 0, 0, 0, 0, 1};
  now.track = mac;
  now.why = "crashed";
  now.boot = "watchdog";
  now.handed = &full;
  now.rest = 3600;
  const int n = write_status(out, now);
  CHECK(n > 0 && n <= LINE_LONGEST && out[n - 1] == '\n' &&
        std::string(out, static_cast<size_t>(n)).find("\"mended\":[4294967295,") != std::string::npos, "%d", n);
  printf("  the longest status: %d bytes\n", n);
  return verdict("trace");
}
