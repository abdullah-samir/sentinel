// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The callback writes while our task reads. No lock is between them, only the version of each
// record. Here a writer and a reader run at the same time: a copy that the reader accepts must
// never be half old and half new. (The thread sanitizer reports the plain copy inside a record by
// design; what counts is that a torn copy is never accepted, and that is looked at here.)
#include "../../src/guard_radio.h"
#include <atomic>
#include <thread>
#include "check.h"
using namespace guard;

struct Pattern { uint32_t word[31]; };

int main() {
  static Slot<Pattern> slot{}; std::atomic<bool> stop{false};
  std::thread writer([&] {
    for (uint32_t n = 1; !stop; n++) {
      slot.open();
      for (auto& w : slot.v.word) w = n;
      slot.close();
      // between two frames the task has time
      for (volatile int rest = 0; rest < 2000; rest = rest + 1) {}
    }
  });
  long good = 0, refused = 0, torn = 0; uint32_t last = 0; bool back = false;
  for (long i = 0; i < 3000000; i++) {
    Pattern p;
    if (!slot.copy(p)) { refused++; continue; }
    good++;
    for (auto w : p.word) torn += w != p.word[0];
    back |= p.word[0] < last; last = p.word[0];
  }
  stop = true; writer.join();
  printf("  %ld copies, %ld refused, %ld torn, last %u\n", good, refused, torn, last);
  CHECK(good > 100000); CHECK(torn == 0); CHECK(!back); CHECK(last > 0);
  return verdict("threads");
}
