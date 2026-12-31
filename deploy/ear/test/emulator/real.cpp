// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The other way round: the ear's program with Espressif's real Wi-Fi library, as on a board. The
// emulator has no radio, so that ends when the library switches it on. But until then one can see
// whether it takes our settings, and how much memory it wants. build.sh wraps these four.
#include "esp_heap_caps.h"
#include "esp_wifi.h"
#include <cstdio>

namespace {
unsigned room() { return heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT); }
esp_err_t say(const char* what, esp_err_t result) {
  printf("REAL %s %d %u\n", what, result, room());
  fflush(stdout);
  return result;
}
}  // namespace

extern "C" {
esp_err_t __real_esp_wifi_init(const wifi_init_config_t*);
esp_err_t __real_esp_wifi_set_country(const wifi_country_t*);
esp_err_t __real_esp_wifi_set_config(wifi_interface_t, wifi_config_t*);
esp_err_t __real_esp_wifi_start(void);

esp_err_t __wrap_esp_wifi_init(const wifi_init_config_t* c) {
  say("before", 0);
  return say("init", __real_esp_wifi_init(c));
}
esp_err_t __wrap_esp_wifi_set_country(const wifi_country_t* c) {
  return say("country", __real_esp_wifi_set_country(c));
}
esp_err_t __wrap_esp_wifi_set_config(wifi_interface_t i, wifi_config_t* c) {
  return say("config", __real_esp_wifi_set_config(i, c));
}
esp_err_t __wrap_esp_wifi_start(void) {
  say("start", 0);
  return say("started", __real_esp_wifi_start());
}
}
