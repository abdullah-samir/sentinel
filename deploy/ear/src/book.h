// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// How an extra ear looks after itself: why it began, what it remembers of its falls, when it starts
// its Wi-Fi or itself anew, and when a new program has to go.
//
// Nobody presses the reset of a board in another room, and nobody reads its last words. So it notes
// them where a restart does not wipe them (Life), writes them into the flash after the next start
// (Note), and tells the box why it began.
//
// Pure logic: the chip's part is in ear.cpp, the tests play it on the Pi.
#pragma once
#include "talk.h"

namespace ear {

// Ages of the clock of milliseconds, which begins anew after 49.7 days. What was noted a moment
// after `now` was read is new, not 49 days old.
inline uint32_t since(uint32_t now, uint32_t then) {
  const uint32_t age = now - then;
  return age > 0x7fffffff ? 0 : age;
}

// ------------------------------------------------------------------ the last words
struct Fall {                                 // whole words: it lies in a slow memory
  uint32_t how;                               // 0: none; else a Reason: FELL or HUNG
  uint32_t cause, pc, address;                // as the chip says it
  uint32_t from[3];                           // the callers
  uint32_t task[2];                           // the first eight letters of its name
};
constexpr uint32_t LIFE_SURE = 0x45617231, LIFE_WHOLE = 0x6c696665;        // else it is only chance

struct Life {                                 // in the memory that only a power cut wipes
  uint32_t sure;
  uint32_t up;                                // seconds, written now and then
  uint32_t planned;                           // a wanted restart: its Reason + 1
  uint32_t alone;                             // restarts in a row because the Wi-Fi was silent
  Fall fall;
  uint8_t box[4];                             // where the box answered last; zeros: nowhere
  uint16_t box_port;
  uint8_t channel, pad;                       // where the access point was; 0: not known
  uint8_t point[6], pad2[2];
  uint32_t whole;

  bool is_sure() const { return sure == LIFE_SURE && whole == LIFE_WHOLE; }
  void begin() {
    memset(static_cast<void*>(this), 0, sizeof(*this));
    sure = LIFE_SURE;
    whole = LIFE_WHOLE;
  }
};

// What the chip says about its start, in our words.
enum class Start : uint8_t { POWER, ITSELF, FAULT, WATCHDOG, OTHER };
inline Reason why(Start start, const Life& before) {
  if (start == Start::POWER || !before.is_sure()) return start == Start::POWER ? POWER : OTHER;
  if (before.planned) return static_cast<Reason>((before.planned - 1) % REASONS);
  if (before.fall.how) return before.fall.how == HUNG ? HUNG : FELL;
  return start == Start::FAULT ? FELL : start == Start::WATCHDOG ? HUNG : OTHER;
}

// ------------------------------------------------------------------ the book of its starts
// One sector of the flash with a line for each start. The oldest go when it is full: then the
// sector is wiped and begins with the newest one, so it wears out after some millions of starts.
struct Note {
  uint32_t mark, ear;                         // another ear: the board was set up anew
  uint32_t starts;                            // since it was set up
  uint8_t reason, slot;
  uint16_t program;
  uint32_t up;                                // how long the life before lasted, seconds
  Fall fall;                                  // how it ended, if it fell
  uint8_t falls, pad[3];                      // of this program while it was on trial
  uint32_t sum;
};
static_assert(sizeof(Note) == 64, "64 of them fill the sector");
constexpr uint32_t NOTE_MARK = 0x31524145;
constexpr int NOTES = SETTINGS_SECTOR / static_cast<int>(sizeof(Note));

inline uint32_t sum_of(const Note& n) {
  uint8_t sum[32];
  Sha256 h;
  h.add(&n, offsetof(Note, sum));
  h.end(sum);
  return In(sum, 4).u32();
}
struct Place { int last, next; };             // the newest line, the free one; -1: there is none
inline Place look_up(const Note* book, uint32_t ear) {
  Place p = {-1, -1};
  for (int i = 0; i < NOTES; i++) {
    const Note& n = book[i];
    if (n.mark == NOTE_MARK && n.sum == sum_of(n) && n.ear == ear) { p.last = i; continue; }
    bool free = true;                         // else a line that the power has cut, or a stranger's
    for (size_t k = 0; k < sizeof(Note); k++)
      free = free && reinterpret_cast<const uint8_t*>(&n)[k] == 0xff;
    if (free) { p.next = i; break; }
  }
  return p;
}
// The line for this start.
constexpr int FALLS_ALLOWED = 3;              // of a program on trial: with the third one it goes
inline Note new_line(const Note* last, uint32_t ear, Reason reason, uint8_t slot, uint16_t program,
                     const Life& before) {
  Note n = {};
  n.mark = NOTE_MARK;
  n.ear = ear;
  n.starts = last ? last->starts + 1 : 1;
  n.reason = reason;
  n.slot = slot;
  n.program = program;
  if (reason != POWER && before.is_sure()) { n.up = before.up; n.fall = before.fall; }
  if (slot & ON_TRIAL) {
    const bool again = last && last->slot == slot && last->program == program;
    n.falls = static_cast<uint8_t>((again ? last->falls : 0) + (reason == FELL || reason == HUNG));
  }
  n.sum = sum_of(n);
  return n;
}

// ------------------------------------------------------------------ is the Wi-Fi alive?
// The chip's own Wi-Fi falls silent now and then while waves are measured (seen on the box's
// board). An access point speaks ten times a second, so three seconds without a word of it mean:
// begin anew. If that does not help, the whole chip begins anew. If a router really is gone, the
// next life finds nobody to connect to and simply goes on trying. Should the silence come back
// again and again, the restarts get rarer.
class Watch {
 public:
  enum class Do : uint8_t { NOTHING, WIFI_ANEW, RESTART };
  static constexpr uint32_t SILENT_MS = 3000, HELPS_MS = 10000, LONGEST_MS = 300000;

  // `alone`: restarts for this reason in a row, see Life; it is 0 again when all is well.
  // `heard_ms`: the last word of the access point. `can`: we are connected and really listening.
  Do look(uint32_t now, bool can, uint32_t heard_ms, uint32_t& alone) {
    if (trouble) {
      if (can && static_cast<int32_t>(heard_ms - trouble_ms) > 0) {
        trouble = false;
        well_ms = now;
      } else if (since(now, trouble_ms) >= patience(alone)) {
        alone++;
        trouble_ms = now;
        return Do::RESTART;
      }
      return Do::NOTHING;
    }
    if (!can) { can_ms = now; return Do::NOTHING; }
    if (since(now, heard_ms) < SILENT_MS || since(now, can_ms) < SILENT_MS) {
      if (alone && since(now, well_ms) >= LONGEST_MS) alone = 0;
      return Do::NOTHING;
    }
    trouble = true;
    trouble_ms = now;
    return Do::WIFI_ANEW;
  }
  static uint32_t patience(uint32_t alone) {
    const uint32_t ms = HELPS_MS << (alone < 6 ? alone : 6);
    return ms < LONGEST_MS ? ms : LONGEST_MS;
  }

 private:
  bool trouble = false;
  uint32_t trouble_ms = 0, can_ms = 0, well_ms = 0;
};

}  // namespace ear
