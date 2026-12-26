// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The stand-in's own radio part. It calls esp_wifi_* as any program does; in the emulator
// air.cpp answers, in the other build the real library.
#include <Arduino.h>
#include "esp_event.h"
#include "esp_rom_crc.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "radio.h"

static RadioSums sums;

static uint32_t digest(uint32_t crc, const void* buf, wifi_promiscuous_pkt_type_t type) {
  // Everything that a callback can see and that no clock decides: the kind, strength, channel,
  // length and every byte. For a frame of the kind MISC no byte exists.
  const auto* p = static_cast<const wifi_promiscuous_pkt_t*>(buf);
  const uint32_t n = type == WIFI_PKT_MISC || p->rx_ctrl.sig_len < 4 ? 0 : p->rx_ctrl.sig_len - 4;
  const uint8_t head[6] = {static_cast<uint8_t>(type), static_cast<uint8_t>(p->rx_ctrl.rssi),
      static_cast<uint8_t>(p->rx_ctrl.channel), static_cast<uint8_t>(p->rx_ctrl.rx_state),
      static_cast<uint8_t>(p->rx_ctrl.sig_len), static_cast<uint8_t>(p->rx_ctrl.sig_len >> 8)};
  return esp_rom_crc32_le(esp_rom_crc32_le(crc, head, sizeof head), p->payload, n);
}
static void first(void* buf, wifi_promiscuous_pkt_type_t type) {
  sums.crc = digest(sums.crc, buf, type); sums.frames++;
  sums.bytes += static_cast<const wifi_promiscuous_pkt_t*>(buf)->rx_ctrl.sig_len;
}
static void second(void* buf, wifi_promiscuous_pkt_type_t type) {
  sums.crc2 = digest(sums.crc2, buf, type); sums.frames2++;
}
// Some programs keep the function's address in a table; the joint must hold there too.
static esp_err_t (*volatile const setCallback)(wifi_promiscuous_cb_t)
    = esp_wifi_set_promiscuous_rx_cb;

static void listen() {
  wifi_init_config_t c = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&c); esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_NULL); esp_wifi_start();
  const wifi_promiscuous_filter_t f = {WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA};
  esp_wifi_set_promiscuous_filter(&f); esp_wifi_set_promiscuous_rx_cb(first);
  esp_wifi_set_promiscuous(true); esp_wifi_set_channel(6, WIFI_SECOND_CHAN_NONE);
}

void radioBegin() {
  nvs_flash_init(); esp_event_loop_create_default();
  listen();
}

void radioDo(const char* what, uint32_t number, char* answer, unsigned size) {
  esp_err_t r = ESP_OK;
  if (!strcmp(what, "off")) r = esp_wifi_set_promiscuous(false);
  else if (!strcmp(what, "on")) r = esp_wifi_set_promiscuous(true);
  else if (!strcmp(what, "twice")) r = setCallback(first);
  else if (!strcmp(what, "second")) r = setCallback(second);
  else if (!strcmp(what, "first")) r = esp_wifi_set_promiscuous_rx_cb(first);
  else if (!strcmp(what, "none")) r = esp_wifi_set_promiscuous_rx_cb(nullptr);
  else if (!strcmp(what, "down")) r = esp_wifi_deinit();
  else if (!strcmp(what, "up")) listen();
  else if (!strcmp(what, "channel")) r = esp_wifi_set_channel(number, WIFI_SECOND_CHAN_NONE);
  else if (!strcmp(what, "filter") || !strcmp(what, "ctrl")) {
    const wifi_promiscuous_filter_t f = {number};
    r = what[0] == 'f' ? esp_wifi_set_promiscuous_filter(&f)
        : esp_wifi_set_promiscuous_ctrl_filter(&f);
  }
  wifi_promiscuous_filter_t f = {0}, c = {0}; bool on = false;
  const esp_err_t a = esp_wifi_get_promiscuous_filter(&f),
      b = esp_wifi_get_promiscuous_ctrl_filter(&c);
  esp_wifi_get_promiscuous(&on);
  snprintf(answer,
      size, "\"did\":\"%.8s\",\"r\":%d,\"filter\":%lu,\"ctrl\":%lu,\"asked\":[%d,%d],\"on\":%s",
      what, r, (unsigned long)f.filter_mask, (unsigned long)c.filter_mask, a, b, on ? "true"
          : "false");
}
RadioSums radioSums() { return sums; }
