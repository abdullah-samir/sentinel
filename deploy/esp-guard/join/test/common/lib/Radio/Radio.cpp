// Sentinel — © 2026 Abdullah Samir. All rights reserved.
#include "Radio.h"

#include <esp_wifi.h>

static volatile uint32_t frames;
static void onFrame(void *, wifi_promiscuous_pkt_type_t) { frames = frames + 1; }

void startRadio() {
  wifi_init_config_t start = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&start);
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();
  const wifi_promiscuous_filter_t kinds = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
  esp_wifi_set_promiscuous_filter(&kinds);
  esp_wifi_set_promiscuous_rx_cb(&onFrame);
  esp_wifi_set_promiscuous(true);
}

uint32_t framesHeard() { return frames; }
