// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The callback comes late, twice, once through an address that lies in the data; every other
// Wi-Fi call that the addition stands in for is used too.
#include <Arduino.h>
#include <esp_wifi.h>

typedef esp_err_t (*setter)(wifi_promiscuous_cb_t);
extern const setter table[];
const setter table[] = {esp_wifi_set_promiscuous_rx_cb};
static setter volatile kept = &esp_wifi_set_promiscuous_rx_cb;
static volatile uint32_t frames, waves;

static void first(void *, wifi_promiscuous_pkt_type_t) { frames = frames + 1; }
static void second(void *, wifi_promiscuous_pkt_type_t) { frames = frames + 2; }
static void wave(void *, wifi_csi_info_t *) { waves = waves + 1; }

static void radio(void *) {
  wifi_init_config_t start = WIFI_INIT_CONFIG_DEFAULT();
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(5000));
    esp_wifi_init(&start);
    esp_wifi_start();
    wifi_promiscuous_filter_t kinds = {.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL}, now = {};
    esp_wifi_set_promiscuous_filter(&kinds);
    esp_wifi_get_promiscuous_filter(&now);
    kinds.filter_mask = now.filter_mask & WIFI_PROMIS_CTRL_FILTER_MASK_RTS;
    esp_wifi_set_promiscuous_ctrl_filter(&kinds);
    esp_wifi_get_promiscuous_ctrl_filter(&now);
    esp_wifi_set_promiscuous_rx_cb(&first);
    esp_wifi_set_promiscuous(true);
    vTaskDelay(pdMS_TO_TICKS(1000));
    kept(&second);
    table[now.filter_mask & 0](&first);
    wifi_csi_config_t settings = {};
    settings.lltf_en = true;
    esp_wifi_set_csi_config(&settings);
    esp_wifi_set_csi_rx_cb(&wave, nullptr);
    esp_wifi_set_csi(true);
    vTaskDelay(pdMS_TO_TICKS(1000));
    esp_wifi_stop();
    esp_wifi_deinit();
  }
}

void setup() {
  Serial0.begin(115200);
  xTaskCreatePinnedToCore(radio, "radio", 4096, nullptr, 1, nullptr, 0);
}

void loop() {
  Serial0.println(frames + waves);
  delay(500);
}
