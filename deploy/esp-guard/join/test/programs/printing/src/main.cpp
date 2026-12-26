// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Talks through the C library and the log of ESP-IDF, first straight to the chip, then through the
// driver.
#include <Arduino.h>
#include <Radio.h>
#include <driver/uart.h>
#include <driver/uart_vfs.h>
#include <esp_log.h>
#include <unistd.h>

void setup() {
  startRadio();
  puts("{\"t\":\"boot\"}");
  uart_driver_install(UART_NUM_0, 256, 0, 0, nullptr, 0);
  uart_vfs_dev_use_driver(UART_NUM_0);
}

void loop() {
  static char line[48];
  printf("{\"t\":\"beat\",\"up\":%lu}\n", static_cast<unsigned long>(millis()));
  fprintf(stderr, "to the other stream\n");
  ESP_LOGE("small", "an error %d", 1);
  write(1, "w\n", 2);
  if (fgets(line, sizeof line, stdin)) puts(line);
  delay(500);
}
