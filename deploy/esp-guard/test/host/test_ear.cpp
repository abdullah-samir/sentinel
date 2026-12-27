// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The command reader: it must understand exactly the lines that begin with "guard", whatever
// else goes over the line and in whatever pieces it comes. Compared with a slow and simple model.
#include "../../src/guard_talk.h"
#include "check.h"
using namespace guard;

// The model: cut at every end of line; a line is ours when it is "guard" or begins with
// "guard "; longer ones than 47 characters are nobody's; no more than 4 may wait.
struct Model {
  std::string line; std::vector<std::string> waiting;
  void feed(uint8_t c) {
    if (c != '\n' && c != '\r') { line += static_cast<char>(c); return; }
    const bool ours = line == "guard" || line.compare(0, 6, "guard ") == 0;
    if (ours && line.size() <= COMMAND_LONGEST && waiting.size() < 4) waiting.push_back(line);
    line.clear();
  }
};

static std::vector<std::string> all_of(Ear& ear) {
  std::vector<std::string> out; char text[48];
  for (int n; (n = ear.next(text)) >= 0;) {
    CHECK(n <= COMMAND_LONGEST && text[n] == 0);
    out.push_back(std::string(text, static_cast<size_t>(n)));
  }
  return out;
}

static void same(const std::string& typed, const char* what) {
  // At once, byte by byte, and in pieces of a random size: always the same commands.
  Model model;
  for (char c : typed) model.feed(static_cast<uint8_t>(c));
  for (int way = 0; way < 3; way++) {
    Ear ear{}; bool told = false;
    for (size_t at = 0; at < typed.size();) {
      size_t n = way == 0 ? typed.size() : way == 1 ? 1 : 1 + roll(9);
      if (n > 32) n = 32;                                    // the joint hands over at most so many
      if (n > typed.size() - at) n = typed.size() - at;
      told |= ear.feed(at_edge(Bytes(typed.begin() + at, typed.begin() + at + n)),
          static_cast<int>(n));
      at += n;
    }
    const auto got = all_of(ear);
    CHECK(got == model.waiting, "%s, way %d: %zu commands instead of %zu", what, way, got.size(),
        model.waiting.size());
    CHECK(told == !model.waiting.empty(), "%s", what);
  }
}

static void every_short_text() {       // all texts of up to 7 bytes out of what makes "guard"
  static const char letters[] = "guard x\n";
  for (int n = 1; n <= 7; n++) {
    long count = 1; for (int i = 0; i < n; i++) count *= 8;
    for (long k = 0; k < count; k++) {
      uint8_t b[8]; long rest = k;
      for (int i = 0; i < n; i++, rest /= 8) b[i] = static_cast<uint8_t>(letters[rest % 8]);
      Ear ear{}; Model model;
      const bool told = ear.feed(b, n);
      for (int i = 0; i < n; i++) model.feed(b[i]);
      char text[48]; const int got = ear.next(text);
      checks++;
      const bool right = model.waiting.empty() ? got < 0 && !told
          : got == static_cast<int>(model.waiting[0].size())
          && !memcmp(text, model.waiting[0].data(), static_cast<size_t>(got)) && told;
      if (!right) CHECK(false, "text %ld of length %d", k, n);
    }
  }
}

static void typed_texts() {
  same("guard status\n", "one"); same("guard status\r\n", "CR LF"); same("guard\n", "alone");
  same("status\nguard on\ndiag\nguard off\n", "between others");
  same(" guard status\n", "a space before it"); same("xguard status\n", "a letter before it");
  same("guardian\nGUARD on\nguar\nd on\n", "nearly"); same("guard on", "without an end");
  same("guard 1\nguard 2\nguard 3\nguard 4\nguard 5\nguard 6\n", "more than may wait");
  same("guard " + std::string(41, 'y') + "\n", "47 characters");
  same("guard " + std::string(42, 'y') + "\nguard on\n", "48 characters, then a good one");
  same(std::string(5000, 'z') + "\nguard on\n", "a very long line");
  std::string bytes; for (int i = 0; i < 256; i++) bytes += static_cast<char>(i);
  same(bytes + "\nguard on\n", "all bytes"); same("guard \0 on\n", "a zero");
  for (int k = 0; k < 20000; k++) {
    std::string t;
    while (roll(12)) {
      static const char* const parts[] = {"guard", "guard ", "on", "\n", "\r", "\r\n", "status",
          " ", "g", "gu",
          "track 02:00:00:00:00:01", "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"};
      t += roll(8) ? parts[roll(12)] : std::string(1, static_cast<char>(roll(256)));
    }
    same(t, "random");
  }
}

static Command read(const std::string& s) {
  return read_command(reinterpret_cast<const char*>(at_edge(Bytes(s.begin(), s.end()))),
      static_cast<int>(s.size()));
}
static void words() {
  struct { const char* line; Verb verb; bool named; } all[] = {
      {"guard status", Verb::STATUS, false}, {"guard on", Verb::ON, false},
          {"guard off", Verb::OFF, false},
      {"guard proof", Verb::PROOF, false}, {"guard track off", Verb::TRACK_OFF, false},
      {"guard motion off", Verb::MOTION_OFF, false}, {"guard keep", Verb::KEEP, false},
          {"guard narrow", Verb::NARROW, false},
      {"guard quick", Verb::QUICK, false}, {"guard fast", Verb::FAST, false},
          {"guard slow", Verb::SLOW, false}, {"guard fast 1", Verb::NONE, false},
      {"guard track 02:00:00:00:20:01", Verb::TRACK, true},
          {"guard motion on 02:00:00:00:20:01", Verb::MOTION, true},
      {"guard own 02:00:00:00:20:01", Verb::OWN, true},
          {"guard track 0a:bB:0C:dd:eE:Ff", Verb::TRACK, true}};
  for (auto& c : all) {
    const Command got = read(c.line);
    CHECK(got.verb == c.verb && got.named == c.named, "%s", c.line);
  }
  const uint8_t mac[6] = {0x0A, 0xBB, 0x0C, 0xDD, 0xEE, 0xFF};
  CHECK(!memcmp(read("guard track 0a:bB:0C:dd:eE:Ff").mac, mac, 6));
  // Not a command, or an address that no single device has.
  for (const char* line
      : {"guard", "guard ", "guard nonsense", "guard onn", "guard on now", "guard track",
       "guard track 02:00:00:00:20", "guard track 02:00:00:00:20:0G",
           "guard track 02:00:00:00:20:01:03",
       "guard track 02-00-00-00-20-01", "guard track FF:FF:FF:FF:FF:FF",
           "guard track 01:00:5E:00:00:01",
       "guard track 00:00:00:00:00:00", "guard own off", "guard own",
           "guard motion 02:00:00:00:20:01"})
    CHECK(!read(line).named, "%s", line);
  // Any text at all: read to its end and not further.
  for (int k = 0; k < 300000; k++) {
    std::string s = roll(3) ? "guard " : "guard track ";
    for (uint32_t n = roll(30); n--;) s += roll(4) ? "0123456789ABCDEFabcdef: "[roll(24)]
        : static_cast<char>(roll(256));
    if (s.size() > COMMAND_LONGEST) s.resize(COMMAND_LONGEST);
    const Command got = read(s);
    checks++;
    if (got.named && ((got.mac[0] & 1) || !memcmp(got.mac, "\0\0\0\0\0\0", 6))) CHECK(false, "%s",
        s.c_str());
  }
}

int main() {
  every_short_text(); typed_texts(); words();
  return verdict("ear");
}
