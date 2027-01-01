// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The way of a received frame through the real Wi-Fi library, with invented blocks (blocks.py).
//
// The emulator has no receiver, and the stand-in's invented radio goes round the library. Here it is the
// other way about: from the chip's own walk over the blocks to the two callbacks everything is the real
// code, and only the receiver is invented: receive() writes into a block what the chip would write there.
// The addition is joined to it and hears its commands over the line, as on the board. The functions by
// which it speaks to the driver are answered here, because no driver runs.
//
// Over the line: "blocks N" from now on every twelfth block is one of this kind (see wrong()), 0: none.
#include <Arduino.h>
#include "driver/gptimer.h"
#include "esp_heap_caps.h"
#include "esp_private/wifi_os_adapter.h"
#include "esp_wifi.h"
#include "freertos/queue.h"

struct Block { volatile uint32_t word; uint8_t* room; Block* next; };      // what stands beside a block

extern "C" {
// of the library and of the chip's own code
extern wifi_osi_funcs_t g_wifi_osi_funcs;
extern wifi_osi_funcs_t* g_osi_funcs_p;
extern void* g_intr_lock_mux;
extern QueueHandle_t xphyQueue;
extern volatile uint32_t pp_wdev_funcs;
extern volatile uint32_t wDevCtrl[];          // the first and the last block, ..., 13: the filter
extern volatile uint8_t pp_sig_cnt[];
extern uint32_t g_wifi_menuconfig[];
int wdev_funcs_init(int);
int wDev_Rxbuf_Init(int);
void wdevProcessRxSucDataAll(void);
void lmacProcessRxSucData(void);
void wDev_ProcessRxSucData(void*, uint32_t);
void wdev_set_csi_rx_cb(wifi_csi_cb_t, void*);
void ppRegisterPromisRxCallback(wifi_promiscuous_cb_t);
void ppProcessRxPktHdr(void*);
}

namespace {
constexpr int TAKES = 125, GIVES_BACK = 110;  // places in the library's table of functions
constexpr int WAVE = 128, EVERY = 12, KINDS = 4;
volatile uint32_t played, bad, frames, waves;
volatile int kind;
wifi_promiscuous_cb_t to_frames;
wifi_csi_cb_t to_waves;
// What the program itself wants to hear: frames that the radio could not read as well (kind 4).
wifi_promiscuous_filter_t filter = {WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_MISC}, ctrl = {0};

// Quick numbers: the chip's own source makes its caller wait, and then nobody else gets a turn.
uint32_t chance = 20270101;
uint32_t roll(uint32_t below) {
  chance = chance * 1664525 + 1013904223;
  return (chance >> 8) % below;
}

volatile uint32_t* table() { return reinterpret_cast<uint32_t*>(pp_wdev_funcs); }

// In place of the library's: it would tell the chip's receiver of the blocks that are free again.
void give_back(Block* first, Block* last, uint32_t) {
  for (Block* b = first; b; b = b->next) {
    const uint32_t size = b->word & 0xfff;
    b->word = 0x80000000u | size << 12 | size;
    *reinterpret_cast<uint32_t*>(b->room) = 0xdeadbeef;
  }
  if (wDevCtrl[0]) reinterpret_cast<Block*>(wDevCtrl[1])->next = first;
  else wDevCtrl[0] = reinterpret_cast<uint32_t>(first);
  wDevCtrl[1] = reinterpret_cast<uint32_t>(last);
}

// One frame in the first free block. `written`: what the chip says that it has written.
void receive(uint32_t written, uint32_t wave, uint32_t length, uint8_t state) {
  Block* b = reinterpret_cast<Block*>(wDevCtrl[0]);
  uint32_t* head = reinterpret_cast<uint32_t*>(b->room);
  memset(head, 0, 44);
  head[0] = 0x80000000u | 0xb5;               // for a listener; -75 dBm
  head[2] = state;
  head[7] = wave << 8;
  for (uint32_t i = 0; i < wave; i++) b->room[44 + i] = static_cast<uint8_t>(roll(30));
  *reinterpret_cast<uint32_t*>(b->room + 44 + wave) = length | static_cast<uint32_t>(state) << 24;
  uint8_t* f = b->room + 48 + wave;
  memset(f, 0x5a, length);
  f[0] = 0x80;                                // a beacon of an invented access point
  f[1] = 0;
  memset(f + 4, 0xff, 6);
  for (int at : {10, 16}) { memset(f + at, 0, 6); f[at] = 2; f[at + 5] = 1; }
  b->word = 0xC0000000u | written << 12 | (b->word & 0xfff);
}
// The head announces a wave, and it is not there. 1: what is there ends within the 44 bytes behind it.
// 2: a receipt. 3: a short data frame, of 80 to 123 bytes. 4: a frame that the radio could not read.
void wrong(int which) {
  const uint32_t length = which == 2 ? 14 : which == 3 ? 80 + roll(44) : 20;
  receive(which == 1 ? WAVE + 20 : 48 + length, WAVE, length, which == 4 ? 0x7a : 0);
}

struct Event { uint32_t what; void* with; };
void wifi(void*) {                            // what the library's own task does with the two events
  Event e;
  for (;;) {
    if (xQueueReceive(xphyQueue, &e, portMAX_DELAY) != pdTRUE) continue;
    if (e.what == 13) { ppProcessRxPktHdr(e.with); continue; }
    if (e.what != 25) continue;
    portDISABLE_INTERRUPTS();
    pp_sig_cnt[25] = pp_sig_cnt[25] - 1;
    portENABLE_INTERRUPTS();
    played = played + 1;
    if (kind && played % EVERY == 0) {
      bad = bad + 1;
      wrong(kind);
      esp_rom_delay_us(roll(900));            // at any moment between two ticks
    } else {
      const uint32_t length = 60 + roll(300);
      receive(48 + WAVE + ((length - 1) & ~3u), WAVE, length, 0);          // without the check sum
    }
    wdevProcessRxSucDataAll();
  }
}
bool IRAM_ATTR alarm(gptimer_handle_t, const gptimer_alarm_event_data_t*, void*) {
  lmacProcessRxSucData();
  return true;
}
void interrupt(void*) {                       // on core 0, as Wi-Fi's own
  gptimer_handle_t t;
  gptimer_config_t c = {};
  c.clk_src = GPTIMER_CLK_SRC_DEFAULT;
  c.direction = GPTIMER_COUNT_UP;
  c.resolution_hz = 1000000;
  gptimer_event_callbacks_t call = {};
  call.on_alarm = alarm;
  gptimer_alarm_config_t a = {};
  a.alarm_count = 1700;
  a.flags.auto_reload_on_alarm = true;
  ESP_ERROR_CHECK(gptimer_new_timer(&c, &t));
  ESP_ERROR_CHECK(gptimer_register_event_callbacks(t, &call, nullptr));
  ESP_ERROR_CHECK(gptimer_set_alarm_action(t, &a));
  ESP_ERROR_CHECK(gptimer_enable(t));
  ESP_ERROR_CHECK(gptimer_start(t));
  vTaskDelete(nullptr);
}
void waits(void*) { for (;;) vTaskDelay(2); } // tasks for somebody to stumble over
void works(void*) { for (volatile uint32_t x = 0;; x = x + 1) if (x % 4000 == 0) vTaskDelay(1); }
}  // namespace

// What the addition asks the driver for.
extern "C" {
esp_err_t __real_esp_wifi_deinit(void) { return ESP_OK; }
esp_err_t __real_esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) {
  to_frames = cb;
  ppRegisterPromisRxCallback([](void* b, wifi_promiscuous_pkt_type_t t) { frames = frames + 1; if (to_frames) to_frames(b, t); });
  return ESP_OK;
}
esp_err_t __real_esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t* f) {
  filter = *f;
  wDevCtrl[13] = f->filter_mask;
  return ESP_OK;
}
esp_err_t __real_esp_wifi_get_promiscuous_filter(wifi_promiscuous_filter_t* f) { *f = filter; return ESP_OK; }
esp_err_t __real_esp_wifi_set_promiscuous_ctrl_filter(const wifi_promiscuous_filter_t* f) { ctrl = *f; return ESP_OK; }
esp_err_t __real_esp_wifi_get_promiscuous_ctrl_filter(wifi_promiscuous_filter_t* f) { *f = ctrl; return ESP_OK; }
esp_err_t __real_esp_wifi_set_csi_config(const wifi_csi_config_t*) { return ESP_OK; }
esp_err_t __real_esp_wifi_set_csi(bool) { return ESP_OK; }
esp_err_t __real_esp_wifi_set_csi_rx_cb(wifi_csi_cb_t cb, void*) {
  to_waves = cb;
  wdev_set_csi_rx_cb([](void* c, wifi_csi_info_t* d) { waves = waves + 1; if (to_waves) to_waves(c, d); }, nullptr);
  return ESP_OK;
}
}

void setup() {
  Serial0.begin(115200);
  g_osi_funcs_p = &g_wifi_osi_funcs;
  g_intr_lock_mux = g_osi_funcs_p->_spin_lock_create();
  xphyQueue = xQueueCreate(64, 8);
  const int no_table = wdev_funcs_init(0);
  g_wifi_menuconfig[6] = 1;                   // wave measuring: bigger blocks
  const int no_blocks = wDev_Rxbuf_Init(4);   // as many as the framework gives it
  const bool known = table()[TAKES] == reinterpret_cast<uint32_t>(wDev_ProcessRxSucData);
  table()[GIVES_BACK] = reinterpret_cast<uint32_t>(give_back);
  reinterpret_cast<volatile uint8_t*>(wDevCtrl)[48] = 1;       // it listens to everything
  wDevCtrl[13] = filter.filter_mask;
  for (int i = 0; i < 4; i++) xTaskCreatePinnedToCore(waits, "waits", 2048, nullptr, 2, nullptr, 0);
  xTaskCreatePinnedToCore(works, "works", 3072, nullptr, 1, nullptr, 1);
  xTaskCreatePinnedToCore(wifi, "wifi", 6656, nullptr, 23, nullptr, 0);
  Serial0.printf("{\"t\":\"library\",\"known\":%s}\r\n{\"t\":\"boot\",\"fw\":\"stand-in\"}\r\n",
                 known && !no_table && !no_blocks ? "true" : "false");
  xTaskCreatePinnedToCore(interrupt, "interrupt", 3072, nullptr, 5, nullptr, 0);
}

void loop() {
  static uint32_t last;
  static char text[40];
  static unsigned n;
  while (Serial0.available()) {
    const int c = Serial0.read();
    if (c != '\n') { if (n + 1 < sizeof(text)) text[n++] = static_cast<char>(c); continue; }
    text[n] = 0;
    n = 0;
    if (!strncmp(text, "blocks ", 7)) kind = atoi(text + 7) % (KINDS + 1);
  }
  if (millis() - last > 500) {
    last = millis();
    Serial0.printf("{\"t\":\"now\",\"played\":%u,\"bad\":%u,\"frames\":%u,\"waves\":%u,\"look\":%s,\"largest\":%u}\r\n",
                   (unsigned)played, (unsigned)bad, (unsigned)frames, (unsigned)waves,
                   table()[TAKES] == reinterpret_cast<uint32_t>(wDev_ProcessRxSucData) ? "false" : "true",
                   (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT));
  }
  delay(3);
}
