// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// setup() never comes back: this program lives in its own endless loop.
#include <Arduino.h>
#include <Console.h>

namespace guard {
extern int status;
void task();
}

void setup() {
  Console console(Serial0);
  for (;;) {
    guard::task();
    console.turn(guard::status + esp_random());
  }
}
