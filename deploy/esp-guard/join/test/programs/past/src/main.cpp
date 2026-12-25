// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Two ways to the line that no joint can see: the printing of the chip's own ROM, and its
// registers.
#include <Arduino.h>
#include <Radio.h>
#include <esp_rom_sys.h>
#include <hal/uart_ll.h>

void setup() {
  Serial0.begin(115200);
  startRadio();
}

void loop() {
  static const uint8_t bytes[] = {'r', '\n'};
  ets_printf("from the ROM %d\n", 1);
  uart_ll_write_txfifo(UART_LL_GET_HW(0), bytes, sizeof bytes);
  Serial0.write(Serial0.read());
  delay(500);
}
