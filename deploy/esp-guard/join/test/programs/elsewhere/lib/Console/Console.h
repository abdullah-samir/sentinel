// Sentinel — © 2026 Abdullah Samir. All rights reserved.
#pragma once
#include <Arduino.h>

class Console {
 public:
  explicit Console(HardwareSerial &line) : line_(line) { line_.begin(115200); }
  void turn(uint32_t number);

 private:
  HardwareSerial &line_;
};
