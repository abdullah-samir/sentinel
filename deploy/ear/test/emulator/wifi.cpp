// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Only for the emulator, which has no radio: this file is the Wi-Fi library there. The ear's
// program is the very same one as on a board; only these functions are others, so everything above
// them is real: both cores, FreeRTOS, the network with its own way to an address, the flash, the
// watchdogs.
//
// The air is a recording in an unused part of the flash (air.h of deploy/esp-guard/test). One task
// plays it, as the real library was read: the waves of all frames that wait come before the first
// of these frames. The packets of the network go through the second serial line to a small Python
// side (home.py), which is the access point, the router and the box. What goes over that line:
// 0xC5, a letter, two bytes of length, the bytes. "E": a packet. "C": a command, see order().
//
// The emulator has no watchdogs either. So their part is played here as well: when nobody has fed
// the real one for the time that the program has set, or one core has heard no interrupt for 0.3 s,
// the alarm is raised on the very line on which it would come. All that follows is the system's own
// code. If both cores are deaf nobody is left to do that: then only the chip's last watchdog helps,
// and that one no test has seen.
//
// No frame is lost because somebody is late: the emulator's clock depends on how busy the Pi is, so
// a loss would measure the Pi. The air waits instead.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_event.h"
#include "esp_freertos_hooks.h"
#include "esp_heap_caps.h"
#include "esp_private/esp_task_wdt_impl.h"
#include "esp_private/wifi.h"
#include "esp_rom_sys.h"
#include "esp_task_wdt.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "soc/interrupt_core0_reg.h"
#include "soc/interrupts.h"
#include "soc/soc.h"
#include "soc/system_reg.h"
#include "spi_flash_mmap.h"
#include "../../../esp-guard/test/standin/src/air.h"
#include "../wave.h"

// What the program needs of the two libraries that are not there: the name of these events, and a
// word that the way of a received frame goes through on the real chip.
extern "C" {
ESP_EVENT_DEFINE_BASE(WIFI_EVENT);
extern uint32_t pp_wdev_funcs;
uint32_t pp_wdev_funcs;
}

namespace {

constexpr uint32_t TAPE_AT = 0x320000, TAPE_ROOM = 0x0E0000;
constexpr int QUEUE = 150, FRAMES_WAITING = 8, PACKETS_WAITING = 32;
constexpr uart_port_t LINE = UART_NUM_1;
const uint8_t MAC[6] = {2, 0, 0, 0, 0, 0xEE}, POINT[6] = {0, 0, 0x5E, 0, 0x53, 1};

struct Item {                         // what waits for the Wi-Fi task
  uint8_t* frame;                     // a received frame (rx_ctrl and bytes), ...
  uint16_t length;                    // ... or a packet of the network, if this is not 0, ...
  uint8_t kind;
  void (*call)(void*);                // ... or something that a task wants done
  void* arg;
  SemaphoreHandle_t done;
};
struct Packet { uint8_t* bytes; uint16_t length; };

QueueHandle_t queue, sending;
TaskHandle_t wifi;
SemaphoreHandle_t writing;
volatile bool started, up, sniffing, waves_on;
volatile bool away, silent, full;     // no access point; it says nothing any more; no room
uint32_t filter = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
uint32_t ctrl_asked, ctrl_in_chip;
wifi_promiscuous_cb_t on_frame;
wifi_csi_cb_t on_wave;
void* wave_arg;
wifi_rxcb_t on_packet;
wifi_config_t config;

const uint8_t* tape;
uint32_t tape_frames;
const AirFrame* next;
uint32_t next_nr;
volatile uint32_t rate;               // frames a second; 0: as they were recorded
volatile bool plays;
int64_t due;
uint64_t air_us;                      // the recording's own time: that of the stamps
struct { uint32_t played, waves, waited, packets, refused; } totals;

void write_line(char kind, const void* bytes, uint16_t n) {
  const uint8_t head[4] = {0xC5, static_cast<uint8_t>(kind), static_cast<uint8_t>(n),
                           static_cast<uint8_t>(n >> 8)};
  xSemaphoreTake(writing, portMAX_DELAY);
  uart_write_bytes(LINE, head, 4);
  uart_write_bytes(LINE, bytes, n);
  xSemaphoreGive(writing);
}

// ------------------------------------------------------------------ the air
const AirFrame* after(const AirFrame* f) {
  return reinterpret_cast<const AirFrame*>(reinterpret_cast<const uint8_t*>(f + 1) +
                                           ((f->kept + 3u) & ~3u));
}
bool wanted(const AirFrame& f, const uint8_t* bytes) {
  if (f.rx_state) return false;
  if (silent && f.kept >= 16 && !memcmp(bytes + 10, POINT, 6)) return false;
  switch (f.kind) {
    case WIFI_PKT_MGMT: return filter & WIFI_PROMIS_FILTER_MASK_MGMT;
    case WIFI_PKT_CTRL: return (filter & WIFI_PROMIS_FILTER_MASK_CTRL) &&
                               (ctrl_in_chip >> (16 + (bytes[0] >> 4)) & 1);
    case WIFI_PKT_DATA: return filter & WIFI_PROMIS_FILTER_MASK_DATA;
    default: return false;
  }
}
void wave(const AirFrame& f, uint8_t* frame) {
  static int8_t iq[128];
  make_wave(iq, f.shape, next_nr);
  wifi_csi_info_t info = {};
  info.rx_ctrl = *reinterpret_cast<wifi_pkt_rx_ctrl_t*>(frame);
  uint8_t* head = reinterpret_cast<uint8_t*>(&info.rx_ctrl);  // the two gains of the receiver
  head[22] = static_cast<uint8_t>(5 - f.shape);
  head[23] = static_cast<uint8_t>(20 + f.shape);
  info.first_word_invalid = true;
  info.buf = iq;
  info.len = sizeof(iq);
  info.hdr = frame + sizeof(wifi_pkt_rx_ctrl_t);
  totals.waves++;
  on_wave(wave_arg, &info);
}
bool receive(const AirFrame& f) {     // the chip has a frame: filter, copy, into the queue
  const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&f + 1);
  if (!sniffing || !wanted(f, bytes)) { totals.played++; return true; }
  if (uxQueueMessagesWaiting(queue) >= FRAMES_WAITING) return false;
  const size_t body = f.sig_len < 4 ? 0 : f.sig_len - 4u;
  uint8_t* copy = static_cast<uint8_t*>(malloc(sizeof(wifi_pkt_rx_ctrl_t) + body));
  if (!copy) { totals.waited++; return false; }
  totals.played++;
  auto* rx = reinterpret_cast<wifi_pkt_rx_ctrl_t*>(copy);
  memset(rx, 0, sizeof *rx);
  rx->sig_len = f.sig_len; rx->rssi = f.rssi; rx->channel = 6; rx->aggregation = f.flags & 1;
  rx->sig_mode = f.speed >= 16 || (f.flags & 1); rx->rate = f.speed & 15;
  rx->mcs = f.speed >= 16 ? f.speed - 16 : 0;
  rx->timestamp = static_cast<uint32_t>(air_us + f.gap_us + f.late_us);
  uint8_t* to = copy + sizeof *rx;
  const size_t have = f.kept < body ? f.kept : body;
  memcpy(to, bytes, have);
  memset(to + have, 0x5A, body - have);
  if (body >= 36) set_clock(to, air_us + f.gap_us);
  if (waves_on && on_wave && f.flags & 2) wave(f, copy);
  const Item item = {copy, 0, f.kind, nullptr, nullptr, nullptr};
  xQueueSend(queue, &item, 0);        // there is room: only calls and packets stand there as well
  return true;
}
void wifi_task(void*) {
  for (int64_t woke = esp_timer_get_time();;) {
    bool late = false;
    while (plays && !late && esp_timer_get_time() >= due && esp_timer_get_time() - woke < 5000) {
      if ((late = !receive(*next))) break;
      air_us += next->gap_us;
      const uint32_t gap = next->gap_us;
      next = ++next_nr % tape_frames ? after(next) : reinterpret_cast<const AirFrame*>(tape + 12);
      due += rate ? 1000000 / rate : gap;
      const int64_t now = esp_timer_get_time() - 5000;
      if (due < now) due = now;       // what this Pi was too slow for is not made up in a rush
    }
    TickType_t wait = portMAX_DELAY;
    if (late) wait = 1;
    else if (plays) {
      const int64_t us = due - esp_timer_get_time();
      wait = us > 1000 ? pdMS_TO_TICKS(us / 1000) : us > 0 ? 1 : 0;
    }
    // Others live on this core too: whoever worked for 5 ms rests for as long. The real driver is
    // quick enough to leave them time, this one on a busy Pi is not.
    const int64_t worked = esp_timer_get_time() - woke;
    if (worked >= 5000) {
      vTaskDelay(pdMS_TO_TICKS(worked / 1000));
      woke = esp_timer_get_time();
    }
    Item item;
    const bool slept = !uxQueueMessagesWaiting(queue) && wait;
    const bool got = xQueueReceive(queue, &item, wait) == pdTRUE;
    if (slept) woke = esp_timer_get_time();
    if (!got) continue;
    if (item.call) { item.call(item.arg); xSemaphoreGive(item.done); continue; }
    if (item.length) {
      if (up && on_packet) on_packet(item.frame, item.length, item.frame);
      else free(item.frame);
      continue;
    }
    if (on_frame && sniffing)
      on_frame(item.frame, static_cast<wifi_promiscuous_pkt_type_t>(item.kind));
    free(item.frame);
  }
}
template <class Work> esp_err_t in_wifi_task(Work work) {
  if (!wifi) return ESP_ERR_WIFI_NOT_INIT;
  struct Job { Work* work; esp_err_t result; } job{&work, ESP_OK};
  Item item{};
  item.call = [](void* p) { auto* j = static_cast<Job*>(p); j->result = (*j->work)(); };
  StaticSemaphore_t room;
  item.arg = &job;
  item.done = xSemaphoreCreateBinaryStatic(&room);
  xQueueSend(queue, &item, portMAX_DELAY);
  xSemaphoreTake(item.done, portMAX_DELAY);
  return job.result;
}

// ------------------------------------------------------------------ the access point
void joined() {
  up = true;
  wifi_event_sta_connected_t e = {};
  memcpy(e.ssid, config.sta.ssid, 32);
  e.ssid_len = static_cast<uint8_t>(strnlen(reinterpret_cast<char*>(config.sta.ssid), 32));
  memcpy(e.bssid, POINT, 6);
  e.channel = 6;
  esp_event_post(WIFI_EVENT, WIFI_EVENT_STA_CONNECTED, &e, sizeof(e), portMAX_DELAY);
}
void parted(uint8_t reason) {
  up = false;
  wifi_event_sta_disconnected_t e = {};
  e.reason = reason;
  esp_event_post(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, &e, sizeof(e), portMAX_DELAY);
}
esp_timer_handle_t joins;
void after_a_while(void*) {           // looking for it on all channels takes its time
  if (!started) return;
  if (away || strcmp(reinterpret_cast<char*>(config.sta.ssid), "Lab-WiFi")) parted(201);
  else joined();
}

// ------------------------------------------------------------------ the two watchdogs
// In the fast memory: the tick goes on while the flash is switched off.
#define IN_THE_TICK __attribute__((section(".iram1.tick"), noinline))
// The emulated chip is slow on a busy Pi, and its cores do not run at the same time: more patience.
constexpr int32_t SLOWER = 5, DEAF_MS = 6000;
volatile int32_t fed_ms, patience_ms, heard_ms[2];
IN_THE_TICK void raise(uint32_t source, int line, int its_line, uint32_t number) {
  esp_rom_route_intr_matrix(0, source, static_cast<uint32_t>(line));          // on core 0 ...
  esp_rom_route_intr_matrix(1, source, static_cast<uint32_t>(its_line));      // ... and core 1
  REG_WRITE(number, 1);
}
template <int CORE> IN_THE_TICK void tick() {                  // a thousand times a second
  const int32_t now = static_cast<int32_t>(esp_timer_get_time() / 1000);
  heard_ms[CORE] = now;
  if (now - heard_ms[!CORE] > DEAF_MS && heard_ms[!CORE])
    raise(ETS_FROM_CPU_INTR2_SOURCE, ETS_INT_WDT_INUM, ETS_INT_WDT_INUM,
          SYSTEM_CPU_INTR_FROM_CPU_2_REG);
  if (CORE && patience_ms && fed_ms && now - fed_ms > SLOWER * patience_ms) {
    const uint32_t line = REG_READ(DR_REG_INTERRUPT_CORE0_BASE + 4 * ETS_TG0_WDT_LEVEL_INTR_SOURCE);
    fed_ms = 0;
    raise(ETS_FROM_CPU_INTR3_SOURCE, static_cast<int>(line & 31), ETS_INVALID_INUM,
          SYSTEM_CPU_INTR_FROM_CPU_3_REG);
  }
}

// ------------------------------------------------------------------ what the bench may order
volatile bool stuck;
void do_the_worst(const char* what) {
  static volatile uint32_t nowhere = 4;
  if (!strcmp(what, "fault")) in_wifi_task([] {               // a fall in the Wi-Fi task
    *reinterpret_cast<volatile uint32_t*>(nowhere) = 1; return ESP_OK; });
  if (!strcmp(what, "abort")) abort();
  if (!strcmp(what, "wifi")) in_wifi_task([] {                // it hangs, with core 0
    for (volatile bool yes = true; yes;) { } return ESP_OK; });
  if (!strcmp(what, "dark")) in_wifi_task([] {                // ... with the interrupts off
    portDISABLE_INTERRUPTS();
    for (volatile bool yes = true; yes;) { } return ESP_OK; });
  if (!strcmp(what, "stuck")) stuck = true;                   // a call that never comes back
}
void order(char* text) {
  const char* word = strtok(text, " ");
  const char* more = strtok(nullptr, " ");
  const uint32_t n = more ? strtoul(more, nullptr, 10) : 0;
  if (!word) return;
  if (!strcmp(word, "air")) in_wifi_task([=] {
    if (n && !plays) due = esp_timer_get_time();
    plays = n && tape_frames; return ESP_OK; });
  else if (!strcmp(word, "rate")) in_wifi_task([=] {
    rate = n; due = esp_timer_get_time(); return ESP_OK; });
  else if (!strcmp(word, "away")) { away = n; if (n && up) parted(200); }
  else if (!strcmp(word, "silent")) silent = n;
  else if (!strcmp(word, "full")) full = n;
  else if (!strcmp(word, "worst")) do_the_worst(more);
  else if (!strcmp(word, "totals")) {
    char said[200];
    const int length = snprintf(said, sizeof(said), "%lu %lu %lu %lu %lu %u %u %u",
        (unsigned long)totals.played, (unsigned long)totals.waves, (unsigned long)totals.waited,
        (unsigned long)totals.packets, (unsigned long)totals.refused,
        (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
        (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
        (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    write_line('T', said, static_cast<uint16_t>(length));
  }
}
bool read_line(void* to, uint32_t n) {
  return uart_read_bytes(LINE, to, n, portMAX_DELAY) == static_cast<int>(n);
}
void line_task(void*) {               // what comes from the Python side
  for (;;) {
    uint8_t head[4];
    if (!read_line(head, 1) || head[0] != 0xC5 || !read_line(head + 1, 3)) continue;
    const uint16_t n = static_cast<uint16_t>(head[2] | head[3] << 8);
    uint8_t* bytes = static_cast<uint8_t*>(malloc(n + 1u));
    while (!bytes) { vTaskDelay(1); bytes = static_cast<uint8_t*>(malloc(n + 1u)); }
    if (!read_line(bytes, n)) { free(bytes); continue; }
    if (head[1] == 'E') {
      const Item item = {bytes, n, 0, nullptr, nullptr, nullptr};
      if (!n || xQueueSend(queue, &item, 0) != pdTRUE) free(bytes);
      continue;
    }
    bytes[n] = 0;
    order(reinterpret_cast<char*>(bytes));
    free(bytes);
  }
}
void send_task(void*) {               // ... and goes there
  for (Packet p;;) {
    xQueueReceive(sending, &p, portMAX_DELAY);
    write_line('E', p.bytes, p.length);
    totals.packets++;
    free(p.bytes);
  }
}

void begin() {
  const void* seen = nullptr;
  spi_flash_mmap_handle_t handle;
  if (spi_flash_mmap(TAPE_AT, TAPE_ROOM, SPI_FLASH_MMAP_DATA, &seen, &handle) == ESP_OK &&
      !memcmp(seen, "AIR1", 4)) {
    tape = static_cast<const uint8_t*>(seen);
    tape_frames = reinterpret_cast<const uint32_t*>(tape)[1];
    next = reinterpret_cast<const AirFrame*>(tape + 12);
  }
  uart_config_t c = {};
  c.baud_rate = 4000000;
  c.data_bits = UART_DATA_8_BITS;
  c.stop_bits = UART_STOP_BITS_1;
  c.source_clk = UART_SCLK_DEFAULT;
  uart_param_config(LINE, &c);
  uart_driver_install(LINE, 8192, 8192, 0, nullptr, 0);
  writing = xSemaphoreCreateMutex();
  queue = xQueueCreate(QUEUE, sizeof(Item));
  sending = xQueueCreate(PACKETS_WAITING, sizeof(Packet));
  const esp_timer_create_args_t t = {after_a_while, nullptr, ESP_TIMER_TASK, "joins", false};
  esp_timer_create(&t, &joins);
  xTaskCreatePinnedToCore(wifi_task, "wifi", 6656, nullptr, 23, &wifi, 0);
  xTaskCreatePinnedToCore(line_task, "line", 4096, nullptr, 19, nullptr, 0);
  xTaskCreatePinnedToCore(send_task, "send", 3072, nullptr, 19, nullptr, 0);
  REG_WRITE(SYSTEM_CPU_INTR_FROM_CPU_2_REG, 0);
  REG_WRITE(SYSTEM_CPU_INTR_FROM_CPU_3_REG, 0);
  esp_register_freertos_tick_hook_for_cpu(tick<0>, 0);
  esp_register_freertos_tick_hook_for_cpu(tick<1>, 1);
  write_line('B', "", 0);             // the board has begun
}

}  // namespace

extern "C" {
esp_err_t esp_wifi_init(const wifi_init_config_t*) { if (!wifi) begin(); return ESP_OK; }
esp_err_t esp_wifi_deinit(void) { return ESP_OK; }
esp_err_t esp_wifi_set_storage(wifi_storage_t) { return ESP_OK; }
esp_err_t esp_wifi_set_mode(wifi_mode_t) { return ESP_OK; }
esp_err_t esp_wifi_get_mode(wifi_mode_t* m) { *m = WIFI_MODE_STA; return ESP_OK; }
esp_err_t esp_wifi_set_country(const wifi_country_t* c) {   // knows none but "everywhere"
  return c->cc[0] == '0' ? ESP_OK : ESP_ERR_INVALID_ARG;
}
esp_err_t esp_wifi_set_ps(wifi_ps_type_t) { return ESP_OK; }
esp_err_t esp_wifi_set_bandwidth(wifi_interface_t, wifi_bandwidth_t) { return ESP_OK; }
esp_err_t esp_wifi_set_config(wifi_interface_t, wifi_config_t* c) { config = *c; return ESP_OK; }
esp_err_t esp_wifi_get_mac(wifi_interface_t, uint8_t* m) { memcpy(m, MAC, 6); return ESP_OK; }
esp_err_t esp_wifi_start(void) {
  started = true;
  return esp_event_post(WIFI_EVENT, WIFI_EVENT_STA_START, nullptr, 0, portMAX_DELAY);
}
esp_err_t esp_wifi_stop(void) {
  if (!started) return ESP_OK;
  started = up = false;
  sniffing = waves_on = false;
  esp_timer_stop(joins);
  return esp_event_post(WIFI_EVENT, WIFI_EVENT_STA_STOP, nullptr, 0, portMAX_DELAY);
}
esp_err_t esp_wifi_connect(void) {
  if (!started) return ESP_ERR_WIFI_NOT_STARTED;
  esp_timer_stop(joins);
  return esp_timer_start_once(joins, config.sta.channel ? 200000 : 2000000);
}
esp_err_t esp_wifi_disconnect(void) {
  if (up) parted(8);
  return ESP_OK;
}
esp_err_t esp_wifi_sta_get_ap_info(wifi_ap_record_t* a) {
  if (!up) return ESP_ERR_WIFI_NOT_CONNECT;
  *a = {};
  memcpy(a->bssid, POINT, 6);
  a->primary = 6;
  a->rssi = -53;
  return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous(bool on) {
  return in_wifi_task([=] { sniffing = on;
    if (on) ctrl_in_chip = (filter & WIFI_PROMIS_FILTER_MASK_CTRL) ? ctrl_asked : 0;
    return ESP_OK; });
}
esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) { on_frame = cb; return ESP_OK; }
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t* f) {
  const uint32_t mask = f->filter_mask;
  return in_wifi_task([=] { filter = mask; return ESP_OK; });
}
esp_err_t esp_wifi_get_promiscuous_filter(wifi_promiscuous_filter_t* f) {
  while (stuck) vTaskDelay(10);
  f->filter_mask = filter; return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous_ctrl_filter(const wifi_promiscuous_filter_t* f) {
  const uint32_t mask = f->filter_mask;
  return in_wifi_task([=] { ctrl_asked = mask;
    ctrl_in_chip = (filter & WIFI_PROMIS_FILTER_MASK_CTRL) ? mask : 0; return ESP_OK; });
}
esp_err_t esp_wifi_set_csi_rx_cb(wifi_csi_cb_t cb, void* arg) {
  return in_wifi_task([=] { on_wave = cb; wave_arg = arg; return ESP_OK; });
}
esp_err_t esp_wifi_set_csi_config(const wifi_csi_config_t* c) {
  // It writes the same two registers of the chip as the filter for control frames does.
  const bool acks = c->dump_ack_en;
  return in_wifi_task([=] {
    if (acks) ctrl_in_chip |= WIFI_PROMIS_CTRL_FILTER_MASK_ACK;
    else ctrl_in_chip &= ~static_cast<uint32_t>(WIFI_PROMIS_CTRL_FILTER_MASK_ACK);
    return ESP_OK; });
}
esp_err_t esp_wifi_set_csi(bool on) {
  return in_wifi_task([=] { waves_on = on; return ESP_OK; });
}
// --- the program feeds its watchdog and tells it how long to wait ---
esp_err_t __real_esp_task_wdt_impl_timer_feed(twdt_ctx_t);
esp_err_t __wrap_esp_task_wdt_impl_timer_feed(twdt_ctx_t c) {
  fed_ms = static_cast<int32_t>(esp_timer_get_time() / 1000);
  return __real_esp_task_wdt_impl_timer_feed(c);
}
esp_err_t __real_esp_task_wdt_impl_timer_reconfigure(twdt_ctx_t, const esp_task_wdt_config_t*);
esp_err_t __wrap_esp_task_wdt_impl_timer_reconfigure(twdt_ctx_t c, const esp_task_wdt_config_t* t) {
  patience_ms = static_cast<int32_t>(t->timeout_ms);
  return __real_esp_task_wdt_impl_timer_reconfigure(c, t);
}
// --- the way of the network ---
int esp_wifi_internal_tx(wifi_interface_t, void* buffer, uint16_t length) {
  if (!up) return ESP_ERR_WIFI_NOT_CONNECT;
  Packet p = {full ? nullptr : static_cast<uint8_t*>(malloc(length)), length};
  if (p.bytes) {
    memcpy(p.bytes, buffer, length);
    if (xQueueSend(sending, &p, 0) == pdTRUE) return ESP_OK;
    free(p.bytes);
  }
  totals.refused++;
  return ESP_ERR_NO_MEM;
}
esp_err_t esp_wifi_internal_tx_by_ref(wifi_interface_t i, void* buffer, size_t length, void*) {
  return esp_wifi_internal_tx(i, buffer, static_cast<uint16_t>(length));
}
void esp_wifi_internal_free_rx_buffer(void* buffer) { free(buffer); }
esp_err_t esp_wifi_internal_reg_rxcb(wifi_interface_t, wifi_rxcb_t fn) {
  on_packet = fn; return ESP_OK;
}
esp_err_t esp_wifi_internal_reg_netstack_buf_cb(wifi_netstack_buf_ref_cb_t,
                                                wifi_netstack_buf_free_cb_t) { return ESP_OK; }
esp_err_t esp_wifi_internal_set_sta_ip(void) { return ESP_OK; }
}
// The chip's own code knows this function, and the Wi-Fi library brings it as well, with all of its
// Wi-Fi behind it. The emulator's program has its own Wi-Fi, so it names the chip's one itself.
asm(".global lmacProcessRxSucData\n.set lmacProcessRxSucData, 0x4000537c\n");
