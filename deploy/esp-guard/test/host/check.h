// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// What all host tests share: a check that goes on after a fault, frames, and the edge of a page.
//
// The address sanitizer does not start on this Pi. The edge replaces it: a frame lies so that
// its last byte is the last byte of a page, and nothing is mapped behind it. Whoever reads one
// byte too many stops the program at once.
#pragma once
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <random>
#include <string>
#include <vector>

static int faults = 0, checks = 0;
#define CHECK(what, ...) do { \
    checks++; \
    if (!(what) && faults++ < 20) { \
      printf("  WRONG %s:%d: %s ", __FILE__, __LINE__, #what); \
      printf(" " __VA_ARGS__); \
      puts(""); \
    } \
  } while (0)

// Ends the program: 0 only if every check held, and if there were any.
static inline int verdict(const char* name) {
  printf("%-10s %d checks, %d wrong\n", name, checks, faults);
  return faults || !checks ? 1 : 0;
}

using Bytes = std::vector<uint8_t>;
static std::mt19937 dice(20261225);
static inline uint32_t roll(uint32_t below) { return below ? dice() % below : 0; }

class Edge {
 public:
  Edge() {
    base_ = static_cast<uint8_t*>(mmap(nullptr, ROOM + 4096, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (base_ == MAP_FAILED || mprotect(base_ + ROOM, 4096, PROT_NONE)) abort();
  }
  // A copy whose last byte is the last one that may be read.
  const uint8_t* put(const uint8_t* data, size_t n) {
    return static_cast<const uint8_t*>(n ? memcpy(base_ + ROOM - n, data, n) : base_ + ROOM);
  }
 private:
  static constexpr size_t ROOM = 8192;
  uint8_t* base_;
};
static inline const uint8_t* at_edge(const Bytes& b) {
  static Edge e;
  return e.put(b.data(), b.size());
}

// Invented addresses: the second digit says that they are made up.
static inline void put_mac(uint8_t* to, uint32_t n) {
  to[0] = 2; to[1] = 0;
  for (int i = 0; i < 4; i++) to[2 + i] = static_cast<uint8_t>(n >> (24 - 8 * i));
}
struct Mac { uint8_t b[6]; explicit Mac(uint32_t n) { put_mac(b, n); } };

static inline Bytes mgmt(int sub, uint32_t to, uint32_t by, uint32_t ap, int number,
    size_t body = 2) {
  Bytes f(24 + body);
  f[0] = static_cast<uint8_t>(sub << 4);
  if (to == UINT32_MAX) memset(&f[4], 255, 6); else put_mac(&f[4], to);
  put_mac(&f[10], by); put_mac(&f[16], ap);
  f[22] = static_cast<uint8_t>(number << 4); f[23] = static_cast<uint8_t>(number >> 4);
  return f;
}
static inline Bytes beacon(uint32_t ap, uint64_t clock_us, int number, int interval = 100,
                           const std::string& name = "Lab-WiFi", bool open = false,
                               int channel = 6) {
  Bytes f = mgmt(8, UINT32_MAX, ap, ap, number, 12);
  for (int i = 0; i < 8; i++) f[24 + i] = static_cast<uint8_t>(clock_us >> 8 * i);
  f[32] = static_cast<uint8_t>(interval); f[33] = static_cast<uint8_t>(interval >> 8);
  f[34] = open ? 0x01 : 0x11;
  f.push_back(0); f.push_back(static_cast<uint8_t>(name.size()));
  f.insert(f.end(), name.begin(), name.end());
  for (int b : {1, 4, 0x82, 0x84, 0x8B, 0x96, 3, 1, channel}) f.push_back(static_cast<uint8_t>(b));
  return f;
}
static inline Bytes data_frame(uint32_t device, uint32_t ap, bool up, bool locked = true,
    size_t size = 60) {
  Bytes f(size);
  f[0] = 0x88; f[1] = static_cast<uint8_t>((up ? 1 : 2) | (locked ? 0x40 : 0));
  put_mac(&f[up ? 4 : 10], ap); put_mac(&f[up ? 10 : 4], device); put_mac(&f[16], ap);
  return f;
}
static inline Bytes control(int sub, uint32_t to, uint32_t by, int us, size_t size) {
  Bytes f(size);
  f[0] = static_cast<uint8_t>(sub << 4 | 4);
  f[2] = static_cast<uint8_t>(us);
  f[3] = static_cast<uint8_t>(us >> 8);
  put_mac(&f[4], to);
  if (size >= 16) put_mac(&f[10], by);
  return f;
}
