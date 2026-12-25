// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Nothing starts here: setup() lies in a folder of its own, loop() in a library.
#include <Arduino.h>
#include <Console.h>

namespace guard {  // names that the addition uses too
int status = 1;
void task() { status = status + 1; }
}  // namespace guard

extern "C" uint32_t __real_esp_random(void);
extern "C" uint32_t __wrap_esp_random(void) { return __real_esp_random() | guard::status; }
