// Sentinel — © 2026 Abdullah Samir. All rights reserved.
#include "Console.h"
#include <esp_system.h>

extern "C" void __real_esp_restart(void);
extern "C" void __wrap_esp_restart(void) { __real_esp_restart(); for (;;) {} }

void Console::turn(uint32_t number) {
  line_.println(number);
  if (line_.peek() == 'r') esp_restart();
  line_.readString();
  delay(100);
}

void loop() {}
