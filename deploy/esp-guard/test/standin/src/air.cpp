// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Only for the emulator, which has no radio: this file defines the esp_wifi_* functions that
// the stand-in and the addition call, so that the linker does not take them from the Wi-Fi
// library. It must be a file of its own: --wrap does not reach a call that lies in the same
// object as the function (a bench built that way was blind and said "the same").
//
// It behaves as the real driver was read (notes of the studies "joints" and "radio"): one
// queue and one task for received frames, for the callback and for the calls of others. The
// filter decides when a frame arrives, the callback comes later: a frame that was let in by a
// wide filter still arrives after the filter was narrowed. The wave of a frame does not go
// through the queue: the callback for waves is called at once, so the waves of all frames that wait
// come before the first of these frames (wdevProcessRxSucDataAll). A call from another task waits
// until the Wi-Fi task has carried it out; so a lock held around such a call can stop the
// board here exactly as it could there.
//
// One thing is not like the real driver: no frame is lost because somebody is late. The
// emulator's clock depends on how busy the Pi is, so a loss would measure the Pi. The air waits
// instead (when frames pile up, or there is no memory for the next one).
#if BENCH_AIR
#include <Arduino.h>
#include "air.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "soc/sens_struct.h"

// The emulator has no temperature sensor either: its words read as 0, and whoever waits for the
// bit "ready" waits for ever. The system calls that block of the chip SENS; here the name belongs
// to ordinary memory, in which the sensor is always ready. So the system's own code runs, both for
// the old program and for the addition, and only the value is invented. In a program for the board
// the name must lie at its place in the chip: join/check.py looks after that.
sens_dev_t SENS;
extern portMUX_TYPE rtc_spinlock;     // the system's own lock around this sensor

namespace {

constexpr int QUEUE = 150;            // entries that may wait in the real driver
constexpr int FRAMES_WAITING = 8;     // the air waits when so many frames are in the queue

struct Item {                         // what waits in the driver's queue
  uint8_t* frame;                     // a received frame (rx_ctrl and bytes) ...
  uint8_t kind;
  void (*call)(void*);                // ... or something that a task wants done
  void* arg;
  SemaphoreHandle_t done;
};

QueueHandle_t queue;
TaskHandle_t wifi;
bool begun, sniffing;
uint8_t channelNow = 1;
uint32_t filterNow = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
uint32_t ctrlAsked, ctrlInChip;       // the chip learns of control frames later than the filter
wifi_promiscuous_cb_t onFrame;
wifi_csi_cb_t onWaves;
void* wavesArg;
bool wavesOn;

const uint8_t* tape;                  // the recording
uint32_t tapeFrames;
const AirFrame* next;
uint32_t nextNumber;
volatile uint32_t left, rate;
int64_t due;
uint32_t radioClock;                  // of the stamps: the times of the recording added up
AirTotals totals;

void took(int64_t from) {             // the longest time that one call of a callback needed
  const uint32_t us = static_cast<uint32_t>(esp_timer_get_time() - from);
  if (us > totals.slowest_us) totals.slowest_us = us;
}

const AirFrame* after(const AirFrame* f) {
  return reinterpret_cast<const AirFrame*>(
      reinterpret_cast<const uint8_t*>(f + 1) + ((f->kept + 3u) & ~3u));
}

bool wanted(const AirFrame& f, const uint8_t* bytes) {
  // A broken frame passes only with both of these bits, and with that of its own kind.
  constexpr uint32_t BROKEN = WIFI_PROMIS_FILTER_MASK_FCSFAIL | WIFI_PROMIS_FILTER_MASK_MISC;
  if (f.rx_state && (filterNow & BROKEN) != BROKEN) return false;
  switch (f.kind) {
    case WIFI_PKT_MGMT: return filterNow & WIFI_PROMIS_FILTER_MASK_MGMT;
    case WIFI_PKT_CTRL: return (filterNow & WIFI_PROMIS_FILTER_MASK_CTRL) &&
                               (ctrlInChip >> (16 + (bytes[0] >> 4)) & 1);
    case WIFI_PKT_DATA: return (filterNow & WIFI_PROMIS_FILTER_MASK_DATA) ||
                               (filterNow & ((f.flags & 1) ? WIFI_PROMIS_FILTER_MASK_DATA_AMPDU
                                                          : WIFI_PROMIS_FILTER_MASK_DATA_MPDU));
    default: return filterNow & WIFI_PROMIS_FILTER_MASK_MISC;
  }
}

void waves(const AirFrame& f, uint8_t* frame);

bool receive(const AirFrame& f) {     // the chip has a frame: filter, copy, into the queue
  if (!sniffing) { totals.played++; totals.deaf++; return true; }
  const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&f + 1);
  if (!wanted(f, bytes)) { totals.played++; return true; }
  if (uxQueueMessagesWaiting(queue) >= FRAMES_WAITING) return false;
  // Exactly as much memory as the real driver takes: nothing lies behind the last byte, and
  // for a frame of the kind MISC there is not one byte of it.
  const size_t body = f.kind == WIFI_PKT_MISC || f.sig_len < 4 ? 0 : f.sig_len - 4u;
  uint8_t* copy = static_cast<uint8_t*>(malloc(sizeof(wifi_pkt_rx_ctrl_t) + body));
  if (!copy) { totals.waited++; return false; }
  totals.played++;
  auto* rx = reinterpret_cast<wifi_pkt_rx_ctrl_t*>(copy);
  memset(rx, 0, sizeof *rx);
  rx->sig_len = f.sig_len; rx->rssi = f.rssi; rx->rx_state = f.rx_state;
  rx->channel = f.channel ? f.channel : channelNow; rx->aggregation = f.flags & 1;
  rx->sig_mode = f.speed >= 16 || (f.flags & 1); rx->rate = f.speed & 15;
  rx->mcs = f.speed >= 16 ? f.speed - 16 : 0;
  rx->timestamp = radioClock + f.gap_us + f.late_us;
  uint8_t* to = copy + sizeof *rx;
  const size_t have = f.kept < body ? f.kept : body;
  memcpy(to, bytes, have);
  for (size_t i = have; i < body; i++) to[i] = static_cast<uint8_t>(i * 37 + 11);
  if (wavesOn && onWaves && f.flags & 2) waves(f, copy);
  Item item{copy, f.kind, nullptr, nullptr, nullptr};
  xQueueSend(queue, &item, 0);        // there is room: only calls stand in it besides the 8 frames
  return true;
}

void waves(const AirFrame& f, uint8_t* frame) {   // 64 pairs (imaginary, real), as the chip does it
  auto* rx = reinterpret_cast<wifi_pkt_rx_ctrl_t*>(frame);
  uint8_t* bytes = frame + sizeof *rx;
  static int8_t iq[128];
  for (int i = 0; i < 64; i++) {
    const int carrier = i < 32 ? i : i - 64;
    // A slow bend over the carriers that moves with `shape`, and a very small unrest.
    const int bend = (carrier + 32 + f.shape * 3) % 64;
    const int size = 40 + (bend < 32 ? bend : 64 - bend) + static_cast<int>(totals.waves % 2);
    // Its phase makes a quarter of a turn from one carrier to the next.
    const int turn = (i + f.shape) & 3;
    iq[2 * i] = static_cast<int8_t>(turn == 0 ? size : turn == 1 ? -size : 0);
    iq[2 * i + 1] = static_cast<int8_t>(turn == 2 ? size : turn == 3 ? -size : 0);
  }
  iq[0] = iq[1] = iq[2] = iq[3] = 77; // the first word is spoilt, and says so
  wifi_csi_info_t info = {};
  info.rx_ctrl = *rx; info.first_word_invalid = true; info.buf = iq; info.len = sizeof iq;
  if (f.flags & 4) info.rx_ctrl.rx_state = 65;
  uint8_t* head = reinterpret_cast<uint8_t*>(&info.rx_ctrl);  // the two gains of the receiver
  head[22] = static_cast<uint8_t>(5 - f.shape); head[23] = static_cast<uint8_t>(20 + f.shape);
  if (rx->sig_len >= 28) memcpy(info.mac, bytes + 10, 6);
  memcpy(info.dmac, bytes + 4, 6);
  info.hdr = bytes; info.payload = bytes + 24;
  info.payload_len = rx->sig_len >= 28 ? rx->sig_len - 28 : 0;
  totals.waves++;
  const int64_t from = esp_timer_get_time();
  onWaves(wavesArg, &info);
  took(from);
}

void deliver(const Item& item) {
  const int64_t from = esp_timer_get_time();
  if (onFrame) onFrame(item.frame, static_cast<wifi_promiscuous_pkt_type_t>(item.kind));
  took(from);
  free(item.frame);
}

void wifiTask(void*) {
  for (int64_t woke = esp_timer_get_time();;) {
    bool full = false;
    while (left && !full && esp_timer_get_time() >= due) {
      if ((full = !receive(*next))) break;
      radioClock += next->gap_us;
      next = after(next);
      if (++nextNumber == tapeFrames) {
        nextNumber = 0;
        next = reinterpret_cast<const AirFrame*>(tape + 12);
      }
      left = left - 1;
      due += rate ? 1000000 / rate : next->gap_us;
      const int64_t late = esp_timer_get_time() - 5000;
      if (due < late) due = late;     // what this Pi was too slow for is not made up in a rush
    }
    TickType_t wait = portMAX_DELAY;
    if (full) wait = 1;
    else if (left) {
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
    if (item.frame) deliver(item);
    else if (item.call) { item.call(item.arg); xSemaphoreGive(item.done); }
  }
}

template <class Work> esp_err_t inWifiTask(Work work) {
  if (!begun) return ESP_ERR_WIFI_NOT_INIT;
  if (xTaskGetCurrentTaskHandle() == wifi) return work();
  struct Job { Work* work; esp_err_t result; } job{&work, ESP_OK};
  Item item{};
  item.call = [](void* p) { auto* j = static_cast<Job*>(p); j->result = (*j->work)(); };
  StaticSemaphore_t room;
  item.arg = &job; item.done = xSemaphoreCreateBinaryStatic(&room);
  xQueueSend(queue, &item, portMAX_DELAY);
  xSemaphoreTake(item.done, portMAX_DELAY);
  return job.result;
}

void start(uint32_t frames, uint32_t perSecond) {
  if (!tapeFrames || !frames) return;
  inWifiTask([=] {
    rate = perSecond; next = reinterpret_cast<const AirFrame*>(tape + 12); nextNumber = 0;
    due = esp_timer_get_time(); left = frames; return ESP_OK; });
}

}  // namespace

extern "C" {
esp_err_t esp_wifi_init(const wifi_init_config_t*) {
  begun = true;
  if (!wifi) airBegin();
  return ESP_OK;
}
esp_err_t esp_wifi_deinit(void) {     // the callbacks lie in memory that is given back
  return inWifiTask([] { begun = false; sniffing = wavesOn = false; onFrame = nullptr;
    onWaves = nullptr; filterNow = 5; ctrlAsked = ctrlInChip = 0; return ESP_OK; });
}
esp_err_t esp_wifi_set_storage(wifi_storage_t) { return begun ? ESP_OK : ESP_ERR_WIFI_NOT_INIT; }
esp_err_t esp_wifi_set_mode(wifi_mode_t) { return begun ? ESP_OK : ESP_ERR_WIFI_NOT_INIT; }
esp_err_t esp_wifi_get_mode(wifi_mode_t* m) {
  *m = WIFI_MODE_NULL;
  return begun ? ESP_OK : ESP_ERR_WIFI_NOT_INIT;
}
esp_err_t esp_wifi_start(void) { return begun ? ESP_OK : ESP_ERR_WIFI_NOT_INIT; }
esp_err_t esp_wifi_stop(void) { return begun ? ESP_OK : ESP_ERR_WIFI_NOT_INIT; }

esp_err_t esp_wifi_set_promiscuous(bool on) {
  return inWifiTask([=] { sniffing = on;
    if (on) ctrlInChip = (filterNow & WIFI_PROMIS_FILTER_MASK_CTRL) ? ctrlAsked : 0;
    return ESP_OK; });
}
esp_err_t esp_wifi_get_promiscuous(bool* on) {
  if (!begun) return ESP_ERR_WIFI_NOT_INIT;
  *on = sniffing; return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) {
  if (!begun) return ESP_ERR_WIFI_NOT_INIT;
  onFrame = cb; return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t* f) {
  if (!f) return ESP_ERR_INVALID_ARG;
  const uint32_t mask = f->filter_mask;
  // the chip is not told of control frames
  return inWifiTask([=] { filterNow = mask; return ESP_OK; });
}
esp_err_t esp_wifi_get_promiscuous_filter(wifi_promiscuous_filter_t* f) {
  if (!begun) return ESP_ERR_WIFI_NOT_INIT;
  f->filter_mask = filterNow; return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous_ctrl_filter(const wifi_promiscuous_filter_t* f) {
  if (!f) return ESP_ERR_INVALID_ARG;
  const uint32_t mask = f->filter_mask;
  return inWifiTask([=] { ctrlAsked = mask;
    ctrlInChip = (filterNow & WIFI_PROMIS_FILTER_MASK_CTRL) ? mask : 0; return ESP_OK; });
}
esp_err_t esp_wifi_get_promiscuous_ctrl_filter(wifi_promiscuous_filter_t* f) {
  if (!begun) return ESP_ERR_WIFI_NOT_INIT;
  f->filter_mask = ctrlAsked; return ESP_OK;
}
esp_err_t esp_wifi_set_channel(uint8_t c, wifi_second_chan_t) {
  return inWifiTask([=] { channelNow = c; return ESP_OK; });
}
esp_err_t esp_wifi_get_channel(uint8_t* c, wifi_second_chan_t* second) {
  if (!begun) return ESP_ERR_WIFI_NOT_INIT;
  if (!c || !second) return ESP_ERR_INVALID_ARG;
  *c = channelNow; *second = WIFI_SECOND_CHAN_NONE; return ESP_OK;
}
esp_err_t esp_wifi_set_csi_rx_cb(wifi_csi_cb_t cb, void* arg) {
  return inWifiTask([=] { onWaves = cb; wavesArg = arg; return ESP_OK; });
}
esp_err_t esp_wifi_set_csi_config(const wifi_csi_config_t* c) {
  if (!begun) return ESP_ERR_WIFI_NOT_INIT;
  if (!c) return ESP_ERR_INVALID_ARG;
  // It writes the same two registers of the chip as the filter for control frames does.
  const bool acks = c->dump_ack_en;
  return inWifiTask([=] {
    if (acks) ctrlInChip |= WIFI_PROMIS_CTRL_FILTER_MASK_ACK;
    else ctrlInChip &= ~static_cast<uint32_t>(WIFI_PROMIS_CTRL_FILTER_MASK_ACK);
    return ESP_OK; });
}
esp_err_t esp_wifi_set_csi(bool on) { return inWifiTask([=] { wavesOn = on; return ESP_OK; }); }
}

void airWarmth(int degrees) {          // as the system reckons back: 0.4386 * value - 20.52
  portENTER_CRITICAL(&rtc_spinlock);
  SENS.sar_tctrl.tsens_out = (degrees * 10000 + 205200 + 4385) / 4386;
  SENS.sar_tctrl.tsens_ready = 1;
  portEXIT_CRITICAL(&rtc_spinlock);
}
void airCold() {                       // seen on real chips: espressif/esp-idf, issues 18320, 18392
  portENTER_CRITICAL(&rtc_spinlock);
  SENS.sar_tctrl.tsens_ready = 0;
  portEXIT_CRITICAL(&rtc_spinlock);
}

void airBegin() {
  const esp_partition_t* place = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
      ESP_PARTITION_SUBTYPE_DATA_SPIFFS, nullptr);
  const void* seen = nullptr; esp_partition_mmap_handle_t handle;
  if (place
      && esp_partition_mmap(place, 0, 0x170000, ESP_PARTITION_MMAP_DATA, &seen,
      &handle) == ESP_OK &&
      memcmp(seen, "AIR1", 4) == 0) {
    tape = static_cast<const uint8_t*>(seen);
    tapeFrames = reinterpret_cast<const uint32_t*>(tape)[1];
  }
  queue = xQueueCreate(QUEUE, sizeof(Item));
  xTaskCreatePinnedToCore(wifiTask, "wifi", 6656, nullptr, 23, &wifi, 0);
}
void airPlay(uint32_t frames) { start(frames, 0); }
void airFlood(uint32_t frames, uint32_t perSecond) { start(frames, perSecond ? perSecond : 1000); }
bool airBusy() { return left != 0 || (queue && uxQueueMessagesWaiting(queue)); }
AirTotals airTotals() { return totals; }
// The chip's own code knows this function, and the Wi-Fi library brings it as well, with all of its
// Wi-Fi behind it. The emulator's program has its own Wi-Fi, so it names the chip's one itself.
asm(".global lmacProcessRxSucData\n.set lmacProcessRxSucData, 0x4000537c\n");

#else
// The program with the real Wi-Fi library: linked and looked through, never run.
#include "air.h"
void airWarmth(int) {}
void airCold() {}
void airBegin() {}
void airPlay(uint32_t) {}
void airFlood(uint32_t, uint32_t) {}
bool airBusy() { return false; }
AirTotals airTotals() { return {}; }

#endif
