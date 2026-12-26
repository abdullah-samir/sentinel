// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// No Serial at all: the UART driver is installed, written, read and deleted directly, from an own
// task with an event queue.
#include <Arduino.h>
#include <Radio.h>
#include <driver/uart.h>

static QueueHandle_t events;

static void console(void *) {
  static uint8_t bytes[128];
  uart_event_t event;
  for (;;) {
    if (xQueueReceive(events, &event, portMAX_DELAY) != pdTRUE || event.type != UART_DATA) continue;
    const int n = uart_read_bytes(UART_NUM_0, bytes, event.size, portMAX_DELAY);
    if (n > 0) uart_write_bytes(UART_NUM_0, bytes, n);
  }
}

void setup() {
  startRadio();
  uart_config_t line = {};
  line.baud_rate = 115200;
  line.data_bits = UART_DATA_8_BITS;
  line.source_clk = UART_SCLK_DEFAULT;
  uart_driver_install(UART_NUM_0, 256, 0, 8, &events, 0);
  uart_param_config(UART_NUM_0, &line);
  xTaskCreate(console, "console", 3072, nullptr, 2, nullptr);
}

void loop() {
  uart_write_bytes(UART_NUM_0, "{\"t\":\"beat\"}\n", 13);
  uart_tx_chars(UART_NUM_0, "a\n", 2);
  uart_write_bytes_with_break(UART_NUM_0, "b\n", 2, 10);
  if (millis() > 60000) uart_driver_delete(UART_NUM_0);
  delay(500);
}
