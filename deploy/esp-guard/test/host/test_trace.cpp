// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// What is told after a restart: whatever stands in that memory, the line is a whole one and fits;
// the last steps in their order; and the warmth, reckoned from the sensor's own number.
#include "../../src/guard_trace.h"
#include "check.h"
using namespace guard;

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
  return verdict("trace");
}
