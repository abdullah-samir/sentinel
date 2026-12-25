// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The plainest one: everything through Serial0, the callback set once in setup().
#include <Arduino.h>
#include <Radio.h>

void setup() {
  Serial0.begin(115200);
  startRadio();
}

void loop() {
  Serial0.printf("{\"t\":\"beat\",\"frames\":%lu}\n", static_cast<unsigned long>(framesHeard()));
  while (Serial0.available()) Serial0.write(Serial0.read());
  delay(500);
}
