// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Weeks in fast motion: days and nights, floods, off and on again. In the end every frame must
// have been told exactly once, every line must have been whole and short enough, and the clocks
// (which begin again after 24.8 and 49.7 days) must not have shown. `test_weeks DAYS`; without a
// number two days are played, which begin shortly before the clock runs over.
#include "../../src/guard_talk.h"
#include <map>
#include "check.h"
using namespace guard;

static Radio radio; static Talk talk;
static uint64_t told[8]; static uint64_t line_count, bytes_said; static long broken;

static uint64_t number(const char* line, const char* name) {
  const std::string key = std::string("\"") + name + "\":";
  const char* at = strstr(line, key.c_str());
  return at ? strtoull(at + key.size(), nullptr, 10) : 0;
}

// Only what a reader needs to find a broken line: brackets and quotes in order, one end of line.
static bool whole_line(const char* s, int n) {
  if (n < 3 || n > LINE_LONGEST || s[0] != '{' || s[n - 1] != '\n' || s[n - 2] != '}') return false;
  std::string open; bool text = false;
  for (int i = 0; i < n - 1; i++) {
    const uint8_t c = static_cast<uint8_t>(s[i]);
    if (c < 0x20) return false;
    if (text) { if (c == '\\') i++; else if (c == '"') text = false; continue; }
    if (c == '"') text = true;
    else if (c == '{' || c == '[') open += static_cast<char>(c);
    else if (c == '}' || c == ']') {
      if (open.empty() || open.back() != (c == '}' ? '{' : '[')) return false;
      open.pop_back();
    }
  }
  return open.empty() && !text;
}

int main(int count, char** word) {
  const double days = count > 1 ? atof(word[1]) : 2;
  uint32_t now = 4294967295u - 3600000u;                 // one hour before the ticks begin again
  if (days > 40) now = 1000;                             // long runs pass both limits by themselves
  uint64_t up = 1000, frames = 0; uint64_t fed_mgmt = 0, fed_data = 0;
  Pace pace;
  static char line[LINE_LONGEST + 1];
  const uint64_t end = static_cast<uint64_t>(days * 86400000);
  std::vector<Bytes> beacons, home;
  for (uint32_t a = 1;
      a <= 6; a++) beacons.push_back(beacon(a, 0, 0, 100, "net " + std::to_string(a)));
  for (uint32_t d = 0; d < 30; d++) {
    home.push_back(data_frame(100 + d, 1 + d % 6, true));
    home.push_back(data_frame(100 + d, 1 + d % 6, false));
  }
  int number_of_day = -1; uint32_t fake = 1u << 20;
  while (up < end) {
    const int day = static_cast<int>(up / 86400000), hour = static_cast<int>(up / 3600000 % 24);
    if (day != number_of_day) {                          // off and on again once a day
      number_of_day = day;
      radio.clear(dice()); talk.begin(radio, now); Mac own(1); radio.name_own(own.b);
      told[0] = told[1] = 0; fed_mgmt = fed_data = 0;
    }
    const bool night = hour < 6, flood = hour == 20 && up / 60000 % 60 < 5;
    const uint32_t step = night ? 40 : 10;               // ms between two rounds
    now += step; up += step;
    auto hear = [&](int kind, Bytes& f, int rssi) {
      const Rx r{f.data(), now, now * 1000, static_cast<uint16_t>(f.size()),
          static_cast<int8_t>(rssi), 6};
      const uint32_t before = radio.c.shed; radio.frame(kind, r); frames++;
      if (radio.c.shed == before) (kind ? fed_data : fed_mgmt)++;
    };
    if (up / step % (100 / step + 1) == 0) for (auto& b : beacons) {
      const uint64_t clock = up * 1000;
      memcpy(&b[24], &clock, 8);
      b[22] = static_cast<uint8_t>(up);
      hear(0, b, -60);
    }
    if (!night || !roll(5)) hear(2, home[roll(static_cast<uint32_t>(home.size()))], -65);
    if (flood) for (int k = 0; k < 6; k++) {
      Bytes f = mgmt(roll(4) ? 12 : 4, UINT32_MAX, fake, fake, static_cast<int>(fake));
      fake++;
      hear(0, f, -40);
    }
    talk.listen(radio, now, true, 6, 7);
    if (!pace.may(now)) continue;
    const int n = talk.next(radio, now, up, false, line);
    if (talk.what == Say::NOTHING) continue;
    line[n > 0 ? n : 0] = 0; line_count++; bytes_said += static_cast<uint64_t>(n > 0 ? n : 0);
    if (!whole_line(line, n) && broken++ < 5) printf("  broken: %s", line);
    // now and then a line does not go out
    if (!roll(200)) { talk.failed(radio, now); continue; }
    pace.sent(now, n); talk.went(radio, now, 7);
    if (talk.what == Say::COUNT) {
      told[0] += number(line, "mgmt"); told[1] += number(line, "data");
      // What is not told yet is at most what came since that line was made.
      const uint64_t mgmt_missing = fed_mgmt - told[0], data_missing = fed_data - told[1];
      checks++;
      if (mgmt_missing || data_missing) CHECK(false, "day %d: %llu and %llu frames were never told",
          day,
                                              (unsigned long long)mgmt_missing,
                                                  (unsigned long long)data_missing);
    }
    for (const Slot<Station>& s : radio.st) if (s.ver & 1) broken++;
  }
  int known = 0;
  for (uint32_t d = 0; d < 30; d++) {
    Mac m(100 + d);
    for (int i = 0; i < STATIONS; i++) known += radio.skey[i] && same(radio.st[i].v.mac, m.b);
  }
  printf("  %.0f days: %.1f million frames, %llu lines, %.0f bytes a second, "
      "%d of 30 devices known at the end\n", days,
         static_cast<double>(frames) / 1e6, (unsigned long long)line_count,
             static_cast<double>(bytes_said) / (static_cast<double>(end) / 1000), known);
  CHECK(broken == 0, "%ld lines", broken); CHECK(known == 30); CHECK(line_count > 1000);
  return verdict("weeks");
}
