// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The plainest one: everything through Serial0, the callback set once in setup().
#include <Arduino.h>
#include <esp_wifi.h>

static volatile uint32_t frames;
static void onFrame(void *, wifi_promiscuous_pkt_type_t) { frames = frames + 1; }

void setup() {
  Serial0.begin(115200);
  wifi_init_config_t start = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&start);
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();
  const wifi_promiscuous_filter_t kinds = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
  esp_wifi_set_promiscuous_filter(&kinds);
  esp_wifi_set_promiscuous_rx_cb(&onFrame);
  esp_wifi_set_promiscuous(true);
}

void loop() {
  Serial0.printf("{\"t\":\"beat\",\"frames\":%lu}\n", static_cast<unsigned long>(frames));
  while (Serial0.available()) Serial0.write(Serial0.read());
  delay(500);
}
