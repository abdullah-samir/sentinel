// Sentinel — © 2026 Abdullah Samir. All rights reserved.
#pragma once
#include <stdint.h>

struct RadioSums {        // what the stand-in's own callbacks were given, first and second one
  uint32_t frames, crc, bytes, frames2, crc2;
};

void radioBegin();                                   // listening with an own callback
// off, on, twice (the same callback again), second (another callback), first, filter N,
// none (no callback), again (driver down and up). What the driver answered, as JSON fields.
void radioDo(const char* what, uint32_t number, char* answer, unsigned size);
RadioSums radioSums();
