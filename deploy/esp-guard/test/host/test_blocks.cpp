// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The look at each received block before the Wi-Fi library takes it (struct Blocks). Beside it stands
// the library's own reckoning, as it was read in its machine code (wDev_SnifferRxData): how much memory
// it asks for, and how much it then copies into it. Without the look it writes far behind that memory,
// with it never, whatever the chip has left in a block; and no frame that it can take is kept from it.
#include "../../src/guard_talk.h"
#include "check.h"
using namespace guard;

constexpr uint32_t LIST = 0x3fcb0000, ROOM = 0x3fcc0000, SIZE = 2212, MOST = 10, FAR = 0xfff00000;
struct Chip {                                 // what stands beside the blocks, and the blocks
  static inline uint32_t list[3 * MOST], words[MOST][(SIZE + 4) / 4];
  static uint32_t* place(uint32_t a) {
    CHECK(!(a & 3), "%x", a);
    if (a - LIST < sizeof(list)) return &list[(a - LIST) / 4];
    if (a - ROOM < sizeof(words)) return &words[0][(a - ROOM) / 4];
    CHECK(false, "a look at %x", a);
    exit(1);
  }
  static uint32_t at(uint32_t a) { return *place(a); }
};
static uint32_t beside(uint32_t k) { return LIST + 12 * k; }

static uint32_t the_end(uint32_t blocks) { return beside(blocks - 1); }
// One frame in so many blocks, all but the last one full.
static void lay(uint32_t written, uint32_t wave, uint32_t blocks, uint32_t tail, uint32_t rest = 0) {
  for (uint32_t k = 0; k < blocks; k++) {
    const uint32_t there = !k ? written : k + 1 == blocks ? rest : SIZE;
    Chip::list[3 * k] = (k + 1 == blocks ? 0xC0000000u : 0x80000000u) | there << 12 | SIZE;
    Chip::list[3 * k + 1] = ROOM + k * (SIZE + 4);
    Chip::list[3 * k + 2] = k + 1 == blocks ? 0 : beside(k + 1);
  }
  uint32_t* w = Chip::words[0];
  w[7] = (w[7] & ~(0x3ffu << 8)) | wave << 8;
  w[(44 + ((wave + 3) & ~3u)) / 4] = tail;
}
// What the library does with it. `room`: what it asks for; the answer: how far behind that it writes.
// It reckons the room in 16 bits, and the copies in 32.
static uint64_t written_behind(uint32_t blocks, uint32_t& room) {
  const uint32_t wave = ((Chip::words[0][7] >> 8 & 0x3ff) + 3) & ~3u;
  uint32_t sum = 0;
  for (uint32_t k = 0; k < blocks; k++) sum += Chip::list[3 * k] >> 12 & 0xfff;
  room = (sum - wave) & 0xffff;
  uint64_t end = 44;
  const uint32_t first = (Chip::list[0] >> 12 & 0xfff) - 44 - wave;          // may be "less than 0"
  end += first;
  for (uint32_t k = 1; k < blocks; k++) end += Chip::list[3 * k] >> 12 & 0xfff;
  return end > room ? end - room : 0;
}

int main() {
  // every length with every wave, in one block and in several
  Blocks b = {};
  uint64_t worst = 0;
  uint32_t kept = 0, taken = 0, room = 0;
  for (uint32_t blocks : {1u, 2u, 3u, MOST}) {
    for (uint32_t wave = 0; wave < 1024; wave += blocks == 1 ? 1 : 7) {
      const uint32_t full = (wave + 3) & ~3u;
      for (uint32_t there = 0; there <= 4095; there += there < 1200 ? 1 : 97) {
        lay(there, wave, blocks, 0, blocks > 1 ? 1 + roll(SIZE) : 0);
        const bool good = b.whole<Chip>(LIST, the_end(blocks), blocks);
        const uint64_t behind = written_behind(blocks, room);
        CHECK(good == (there >= 48 + full && there <= SIZE), "%u there, wave %u, %u blocks", there, wave, blocks);
        CHECK(!good || !behind, "%u there, wave %u, %u blocks: %llu behind", there, wave, blocks,
              static_cast<unsigned long long>(behind));
        if (good) taken++; else kept++;
        if (!good && behind > worst) worst = behind;
      }
    }
  }
  CHECK(taken > 800000 && kept > 800000 && worst > FAR, "%u taken, %u not, worst %llu",
        taken, kept, static_cast<unsigned long long>(worst));
  CHECK(!b.shorts && !b.many && !b.word, "a look alone notes nothing of a short one");

  // what the real chip wrote for frames of 32 and 129 bytes, the check sum in them
  static_assert(Blocks::body(32) == 28 && Blocks::body(129) == 128 && Blocks::body(14) == 12 &&
                Blocks::body(0x0E000000 | 133) == 132 && Blocks::body(5) == 4, "the check sum stays away");
  b = {};
  lay(204, 128, 1, 32);
  CHECK(b.whole<Chip>(LIST, LIST, 1) && !b.odd);
  lay(176, 0, 1, 129);
  CHECK(b.whole<Chip>(LIST, LIST, 1) && !b.odd);

  // the shortest frames that there are: a receipt with and without its wave, a frame of the head alone
  lay(48 + 14, 0, 1, 14);
  CHECK(b.whole<Chip>(LIST, LIST, 1));
  lay(48 + 128 + 14, 128, 1, 14);
  CHECK(b.whole<Chip>(LIST, LIST, 1));
  lay(48, 0, 1, 0);
  CHECK(b.whole<Chip>(LIST, LIST, 1));
  lay(48 + 14, 128, 1, 14);                   // what the board fell over: a wave that is not there
  CHECK(!b.whole<Chip>(LIST, LIST, 1) && written_behind(1, room) > FAR && room == 65470, "%u", room);
  lay(128 + 20, 128, 1, 14);                  // ... here the library asks for 20 bytes, and writes 44
  CHECK(!b.whole<Chip>(LIST, LIST, 1) && written_behind(1, room) > FAR && room == 20, "%u", room);

  // ... more than there is room for, in the first block or in the last one; nothing in the last one
  for (const uint32_t rest : {0u, 1u, SIZE - 1, SIZE, SIZE + 1, 4095u}) {
    lay(SIZE, 128, 2, 14, rest);
    CHECK(b.whole<Chip>(LIST, the_end(2), 2) == (rest && rest <= SIZE), "%u", rest);
  }
  lay(SIZE, 128, 1, SIZE - 176);
  CHECK(b.whole<Chip>(LIST, LIST, 1));
  lay(SIZE + 1, 128, 1, SIZE - 175);
  CHECK(!b.whole<Chip>(LIST, LIST, 1));

  // ... and what it takes the head alone of, or nothing: as the library itself decides it
  for (uint32_t state = 0; state < 256; state++) {
    lay(68, 128, 1, state << 24 | 20);
    CHECK(b.whole<Chip>(LIST, LIST, 1) == (state == 64 || (state >= 120 && state < 128)), "%u", state);
    lay(48 + 128 + 20, 128, 1, state << 24 | 20);
    CHECK(b.whole<Chip>(LIST, LIST, 1), "%u", state);
  }

  // what is noted of it
  b = {};
  lay(62, 128, 3, 0x11223344, 5);
  Chip::words[0][0] = 0xB5B5B5B5;
  Chip::words[0][1] = 0x08000007;             // in a group, the eighth speed
  Chip::words[0][11] = 0x0000000E;
  b.note<Chip>(LIST, 3);
  CHECK(b.many == 3 && b.word == (0x80000000u | 62 << 12 | SIZE) && b.first == 0xB5B5B5B5 &&
        b.second == 0x08000007 && Blocks::wave(b.head) == 128 && b.plain == 14 && b.behind == 0x11223344 && !b.shorts,
        "%u %x %x %x %x %x", b.many, b.word, b.first, b.head, b.plain, b.behind);

  // a frame that says another length than the chip has written is only counted: not when it is right,
  // not when it is broken, not when it lies in several blocks
  b = {};
  for (const uint32_t wave : {0u, 128u, 384u}) {
    for (uint32_t frame = 10; frame < 1600; frame += 13) {
      const uint32_t there = 48 + wave + Blocks::body(frame);
      lay(there, wave, 1, frame);
      CHECK(b.whole<Chip>(LIST, LIST, 1) && !b.news(), "%u", frame);
      lay(there, wave, 1, 0x41000000 | (frame + 5));
      CHECK(b.whole<Chip>(LIST, LIST, 1) && !b.news(), "%u", frame);
      lay(there, wave, 2, frame + 5, 9);
      CHECK(b.whole<Chip>(LIST, the_end(2), 2) && !b.news(), "%u", frame);
    }
  }
  lay(48 + 128 + 300, 128, 1, 0x00005000 | 310);
  for (int k = 0; k < 3; k++) CHECK(b.whole<Chip>(LIST, LIST, 1));
  CHECK(b.odd == 3 && b.news() == 3 && b.odd_word == Chip::list[0] && b.odd_behind == 0x5136 &&
        Blocks::wave(b.odd_head) == 128, "%u", b.odd);

  // the line about it
  char out[LINE_LONGEST + 1];
  const auto said = [&](const Blocks& x, uint64_t up) {
    memset(out, 'x', sizeof out);
    const int n = write_blocks(out, x, up);
    CHECK(n > 0 && n <= LINE_LONGEST && out[n - 1] == '\n' && out[n] == 'x', "%d", n);
    return std::string(out, static_cast<size_t>(n > 0 ? n - 1 : 0));
  };
  CHECK(said({}, 7) == "{\"t\":\"guard_blocks\",\"up\":7,\"short\":0,\"odd\":0}", "%s", out);
  CHECK(said({2, 1, 0xC003E8A4, 0xB5, 7, 0x8000, 14, 0, 0x8001, 1, 0xC01DC8A4, 0x8000, 0x5130}, 600) ==
        "{\"t\":\"guard_blocks\",\"up\":600,\"short\":2,\"last\":[1,\"c003e8a4\",\"000000b5\","
        "\"00000007\",\"00008000\",\"0000000e\",\"00000000\",\"00008001\"],\"odd\":1,\"one\":[\"c01dc8a4\","
        "\"00008000\",\"00005130\"]}", "%s", out);
  const uint32_t all = 4294967295u;
  printf("  the longest line: %zu bytes\n",
         said({all, all, all, all, all, all, all, all, all, all, all, all, all}, 4294967295999ull).size());
  return verdict("blocks");
}
