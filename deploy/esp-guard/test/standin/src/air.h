// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The air for a chip without a radio. The bench writes a recording (frames with invented
// addresses, made by Python) into an unused part of the flash; a task plays it to whoever
// has registered with the invented Wi-Fi driver of air.cpp.
#pragma once
#include <stdint.h>

// One frame of the recording, followed by `kept` bytes, filled up to a multiple of four.
struct AirFrame {
  uint32_t gap_us;    // time since the frame before (only for airPlay)
  uint16_t sig_len;   // as the driver says it: with the four bytes of the check sum
  uint8_t kind;       // wifi_promiscuous_pkt_type_t
  int8_t rssi;
  uint8_t channel;    // 0: the channel that is set
  uint8_t rx_state;   // not 0: a broken frame
  uint8_t flags;      // 1: sent in a group  2: carries wave data
  uint8_t shape;      // of the wave data: another number, another shape
  uint16_t kept;      // bytes that stand in the recording; the rest is a fixed pattern
  uint16_t pad;
};

struct AirTotals {
  uint32_t played;    // frames that were in the air
  uint32_t deaf;      // ... while the sniffer was off
  uint32_t waited;    // times that a frame had to wait for memory
  uint32_t slowest_us;// the longest time that one call of the registered callback took
  uint32_t waves;     // calls with wave data
};

void airWarmth(int degrees);                        // the invented chip has this temperature now
void airBegin();                                    // starts the invented Wi-Fi task
void airPlay(uint32_t frames);                      // with the gaps of the recording
void airFlood(uint32_t frames, uint32_t perSecond); // as fast as asked
bool airBusy();
AirTotals airTotals();
