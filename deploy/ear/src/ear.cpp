// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// An extra ear: a small board in another room that listens to the home's own Wi-Fi and tells the
// box how the waves of the listed devices arrive there. This file is the part that touches the
// chip. What it does with it stands in mind.h, listen.h and book.h, which the Pi can test.
//
// What it promises: it only listens. The only packets that it ever sends are its own, to the box.
// Nothing of a frame's contents is looked at or kept. Without good settings the radio stays off.
//
// Rules of this file, most of them paid for by the box's own board (deploy/esp-guard/README.md):
//  - In the Wi-Fi task: no waiting, no memory, no text, no floating point, nothing in the flash.
//  - No wait without an end. The chip's reading of its own warmth has one, so it gets a bound here.
//  - Everything but the two callbacks happens in one task, on the other core than Wi-Fi.
//  - Three things watch over it: the task watchdog, the one for interrupts, and one of the chip's
//    always-on part that needs nobody's help. After a fall it notes where it was and begins anew
//    at once; nothing is printed, because nobody is there to read it.
//  - Nothing is taken for granted about the board: no more than 4 MB of flash, no extra memory, no
//    light, no button. What it says on USB comes out of both kinds of socket.
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_event.h"
#include "esp_flash_partitions.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_private/sar_periph_ctrl.h"
#include "esp_private/system_internal.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/wdt_hal.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"
#include "soc/rtc.h"
#include "soc/sens_struct.h"
#include "xtensa_context.h"

#define GUARD_FAST __attribute__((section(".iram1.guard")))   // see guard_radio.h
#include "../../esp-guard/src/guard_talk.h"                    // Handed: the way of a frame
#include "mind.h"

#define EAR_TEXT_(x) #x
#define EAR_TEXT(x) EAR_TEXT_(x)

extern "C" {
void __real_lmacProcessRxSucData(void);
int16_t __real_temp_sensor_get_raw_value(bool*);
extern volatile uint32_t pp_wdev_funcs;       // a word in the chip's own memory, see Handed
extern void* volatile pxCurrentTCBs[];        // which task runs on each core
extern bool g_twdt_isr;                       // the system gives up because a task has hung

// Who we are, in the place where the bootloader and the box look for it. No date: the same source
// gives the same bytes.
extern const esp_app_desc_t esp_app_desc;
__attribute__((section(".rodata_desc"), used)) const esp_app_desc_t esp_app_desc = {
    .magic_word = ESP_APP_DESC_MAGIC_WORD, .secure_version = 0, .reserv1 = {},
    .version = EAR_TEXT(EAR_PROGRAM), .project_name = "sentinel-ear", .time = "", .date = "",
    .idf_ver = IDF_VER, .app_elf_sha256 = {}, .min_efuse_blk_rev_full = 0,
    .max_efuse_blk_rev_full = 199, .mmu_page_size = 16, .reserv3 = {}, .reserv2 = {}};
}

using namespace ear;

static_assert(guard::F_MGMT == WIFI_PROMIS_FILTER_MASK_MGMT &&
              guard::F_CTRL == WIFI_PROMIS_FILTER_MASK_CTRL &&
              guard::F_DATA == WIFI_PROMIS_FILTER_MASK_DATA &&
              guard::C_ACK == WIFI_PROMIS_CTRL_FILTER_MASK_ACK &&
              guard::C_RTS == WIFI_PROMIS_CTRL_FILTER_MASK_RTS, "the driver's filters");
static_assert(WIFI_PKT_MGMT == 0 && WIFI_PKT_CTRL == 1 && WIFI_PKT_DATA == 2, "its kinds");
static_assert(sizeof(wifi_pkt_rx_ctrl_t) == 48, "what it puts before a frame");
static_assert(configTICK_RATE_HZ == 1000, "one tick is one millisecond");

namespace {

constexpr int OUR_CORE = 1, OUR_PRIORITY = 5;                 // Wi-Fi has core 0
constexpr uint32_t STACK = 8192, TURN_MS = 4, AT_ONCE = 8;
constexpr uint32_t HANGS_MS = 4000, LAST_NET_MS = 8000;       // the two watchdogs
constexpr uint32_t CHECK_MS = 5000;                           // is the driver set as we want it?
#ifndef EAR_FLOOD                             // less only in a test
#define EAR_FLOOD 8000
#endif
constexpr uint32_t FLOOD_PER_S = EAR_FLOOD, FLOOD_REST_MS = 10000;
constexpr uint32_t CONNECTS_MS = 30000, ADDRESS_MS = 45000;   // so long at most, else once more
constexpr uint32_t ASIDE_MS = 1000;

uint32_t ms() { return xTaskGetTickCount(); }
uint32_t us() { return static_cast<uint32_t>(esp_timer_get_time()); }
int64_t born;                                 // when the program began: the clock may run on
uint32_t seconds() { return static_cast<uint32_t>((esp_timer_get_time() - born) / 1000000); }

// ------------------------------------------------------------------ what a restart leaves alone
RTC_NOINIT_ATTR Life life;
Life before;                                  // the life that ended with the last restart
wdt_hal_context_t net = RWDT_HAL_CONTEXT_DEFAULT();

void feed() {                                 // both watchdogs: this task is alive
  esp_task_wdt_reset();
  wdt_hal_write_protect_disable(&net);
  wdt_hal_feed(&net);
  wdt_hal_write_protect_enable(&net);
}
void watch_over_us() {
  const esp_task_wdt_config_t c = {.timeout_ms = HANGS_MS, .idle_core_mask = 1,
                                   .trigger_panic = true};
  esp_task_wdt_reconfigure(&c);
  esp_task_wdt_add(nullptr);
  wdt_hal_init(&net, WDT_RWDT, 0, false);
  wdt_hal_write_protect_disable(&net);
  wdt_hal_config_stage(&net, WDT_STAGE0,
                       static_cast<uint32_t>(uint64_t{LAST_NET_MS} * rtc_clk_slow_freq_get_hz() /
                                             1000),
                       WDT_STAGE_ACTION_RESET_SYSTEM);
  wdt_hal_enable(&net);
  wdt_hal_write_protect_enable(&net);
}

// The system gives up. Where, and who had called: every address is looked at before it is read,
// because after a fault nothing is certain. In the fast memory: the flash may be switched off.
constexpr size_t NAME_AT = offsetof(StaticTask_t, ucDummy7) / 4;             // its name in a task
static_assert(offsetof(StaticTask_t, ucDummy7) % 4 == 0 && configMAX_TASK_NAME_LEN >= 8, "words");
GUARD_FAST const uint32_t* readable(uint32_t at) {            // words of the chip's own memory
  return at >= 0x3FC88000 && at < 0x3FCFFF00 && !(at & 3) ? reinterpret_cast<uint32_t*>(at)
                                                         : nullptr;
}
__attribute__((noinline)) GUARD_FAST void fell(const void* frame, bool alarm) {
  if (life.fall.how) return;
  life.fall.how = alarm || g_twdt_isr ? HUNG : FELL;
  const uint32_t* words = readable(reinterpret_cast<uint32_t>(pxCurrentTCBs[xPortGetCoreID() & 1]));
  if (words) { life.fall.task[0] = words[NAME_AT]; life.fall.task[1] = words[NAME_AT + 1]; }
  if (!readable(reinterpret_cast<uint32_t>(frame))) return;
  const XtExcFrame& f = *static_cast<const XtExcFrame*>(frame);
  life.fall.cause = static_cast<uint32_t>(f.exccause);
  life.fall.pc = static_cast<uint32_t>(f.pc);
  life.fall.address = static_cast<uint32_t>(f.excvaddr);
  uint32_t from = static_cast<uint32_t>(f.a0), at = static_cast<uint32_t>(f.a1);
  for (uint32_t& caller : life.fall.from) {   // the registers of all callers lie in the stack now
    caller = from;
    words = readable(at - 16);
    if (!words) return;
    from = words[0];
    at = words[1];
  }
}

// ------------------------------------------------------------------ places in the flash
const esp_partition_t* settings_place;
const esp_partition_t* book_place;
uint8_t sector[SETTINGS_SECTOR];              // one of them at a time

const esp_partition_t* place(const char* name) {
  return esp_partition_find_first(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, name);
}
const esp_partition_t* other_program() { return esp_ota_get_next_update_partition(nullptr); }

// ------------------------------------------------------------------ is this program on trial?
// The bootloader takes a new program back after its first restart, whatever the reason was. A
// power cut must not count, and a fall may happen: so at its very start the program asks for one
// more try, as long as it has not fallen three times. If it does not even come this far, the
// bootloader does its work.
bool on_trial() {
  esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
  return esp_ota_get_state_partition(esp_ota_get_running_partition(), &state) == ESP_OK &&
         state == ESP_OTA_IMG_PENDING_VERIFY;
}
void one_more_try() {
  const esp_partition_t* data = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                         ESP_PARTITION_SUBTYPE_DATA_OTA, nullptr);
  esp_ota_select_entry_t entry[2];
  if (!data || esp_partition_read(data, 0, &entry[0], sizeof(entry[0])) != ESP_OK ||
      esp_partition_read(data, SETTINGS_SECTOR, &entry[1], sizeof(entry[1])) != ESP_OK) return;
  for (uint32_t i = 0; i < 2; i++) {
    if (entry[i].ota_state != ESP_OTA_IMG_PENDING_VERIFY) continue;
    const uint32_t anew = ESP_OTA_IMG_NEW;    // only bits go from 1 to 0: nothing has to be wiped
    esp_partition_write(data, i * SETTINGS_SECTOR + offsetof(esp_ota_select_entry_t, ota_state),
                        &anew, sizeof(anew));
  }
}
void back_to_the_old() {                      // does not come back, if there is an old one
  life.planned = NEW_PROGRAM + 1;
  esp_ota_mark_app_invalid_rollback_and_reboot();
  life.planned = 0;
}

Reason reason;
uint16_t starts;
bool trial;
uint8_t slot;

Start start() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON: case ESP_RST_BROWNOUT: case ESP_RST_PWR_GLITCH: return Start::POWER;
    case ESP_RST_SW: return Start::ITSELF;
    case ESP_RST_PANIC: case ESP_RST_CPU_LOCKUP: return Start::FAULT;
    case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT: return Start::WATCHDOG;
    default: return Start::OTHER;
  }
}
void begin_a_life() {
  const Start how = start();
  before = life;
  reason = why(how, before);
  life.begin();
  if (how == Start::POWER || !before.is_sure()) return;
  if (reason == ALONE) life.alone = before.alone;
  memcpy(life.box, before.box, 4);
  life.box_port = before.box_port;
  life.channel = before.channel;
  memcpy(life.point, before.point, 6);
}
// One more line in the book of its starts.
void note_the_start(uint32_t ear) {
  const esp_partition_t* running = esp_ota_get_running_partition();
  slot = running->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_1 ? 1 : 0;
  trial = on_trial();
  Place p = {-1, -1};
  const Note* book = reinterpret_cast<const Note*>(sector);
  if (book_place && esp_partition_read(book_place, 0, sector, sizeof(sector)) == ESP_OK)
    p = look_up(book, ear);
  const Note n = new_line(p.last < 0 ? nullptr : &book[p.last], ear, reason,
                          static_cast<uint8_t>(slot | (trial ? ON_TRIAL : 0)), PROGRAM, before);
  starts = static_cast<uint16_t>(n.starts < 0xffff ? n.starts : 0xffff);
  if (book_place) {
    if (p.next < 0) { esp_partition_erase_range(book_place, 0, SETTINGS_SECTOR); p.next = 0; }
    esp_partition_write(book_place, static_cast<size_t>(p.next) * sizeof(Note), &n, sizeof(n));
  }
  if (!trial) return;
  if (n.falls >= FALLS_ALLOWED) back_to_the_old();
  one_more_try();
}

// ------------------------------------------------------------------ what it says on USB
// One line for each step, for whoever sets the board up. Never a name, a password or an address.
uint32_t id;
void say(const char* what) {
  printf("{\"t\":\"ear\",\"ms\":%lu,\"program\":%u,\"ear\":%lu,\"say\":\"%s\"}\n",
         static_cast<unsigned long>(esp_timer_get_time() / 1000), static_cast<unsigned>(PROGRAM),
         static_cast<unsigned long>(id), what);
  fflush(stdout);
}
const char* const REASON_NAMES[REASONS] = {"power", "update", "fell", "hung", "alone", "other"};

// ------------------------------------------------------------------ in the Wi-Fi task
struct Shared {                               // in one piece: the callbacks find it all from here
  volatile bool on;                           // we listen
  volatile bool aside;                        // our part of the callbacks shall stand aside
  volatile bool inside;                       // it runs
  volatile uint32_t frames;
} shared;
Listen hearing;

GUARD_TINY uint8_t speed(const wifi_pkt_rx_ctrl_t& c) {       // as guard.cpp
  if (!c.sig_mode) return static_cast<uint8_t>(c.rate & 15);
  return c.sig_mode == 1 && !c.cwb && c.mcs < 8
             ? static_cast<uint8_t>(guard::OLD_SPEEDS + c.mcs) : guard::NOBODY;
}
GUARD_TINY uint8_t flags(const wifi_pkt_rx_ctrl_t& c) {
  return static_cast<uint8_t>((c.sig_mode && c.aggregation ? guard::GROUPED : 0) |
                              (c.sig_mode && c.sgi ? guard::SHORT_GUARD : 0));
}
GUARD_FAST void on_frame(void* buf, wifi_promiscuous_pkt_type_t type) {
  Shared& now = guard::here(shared);
  if (type >= WIFI_PKT_MISC) return;          // behind its head there is not one byte of a frame
  now.frames = now.frames + 1;
  now.inside = true;
  guard::fence();
  if (now.on && !now.aside) {
    const auto& p = *static_cast<const wifi_promiscuous_pkt_t*>(buf);
    const int len = static_cast<int>(p.rx_ctrl.sig_len) - 4;
    if (!p.rx_ctrl.rx_state && len >= 10)     // a broken frame: none of its bytes is true
      hearing.frame(static_cast<int>(type),
                   {p.payload, xTaskGetTickCount(), p.rx_ctrl.timestamp, static_cast<uint16_t>(len),
                    static_cast<int8_t>(p.rx_ctrl.rssi), static_cast<uint8_t>(p.rx_ctrl.channel),
                    speed(p.rx_ctrl), flags(p.rx_ctrl)},
                   static_cast<uint32_t>(esp_timer_get_time()));
  }
  guard::fence();
  now.inside = false;
}
// The wave of a frame comes before the frame itself, in the same task, with the same time stamp.
constexpr int FFT_AT = 22, AGC_AT = 23;       // the two gains of the receiver, see guard.cpp
GUARD_FAST void on_wave(void*, wifi_csi_info_t* d) {
  if (!d || !d->buf || d->rx_ctrl.rx_state) return;
  Shared& now = guard::here(shared);
  now.inside = true;
  guard::fence();
  if (now.on && !now.aside && hearing.radio.crowd) {
    const uint8_t* head = reinterpret_cast<const uint8_t*>(&d->rx_ctrl);
    hearing.crowd.wave(d->rx_ctrl.timestamp, static_cast<int8_t>(d->rx_ctrl.rssi), d->buf, d->len,
                      d->first_word_invalid, head[AGC_AT], static_cast<int8_t>(head[FFT_AT]));
  }
  guard::fence();
  now.inside = false;
}
// Changes something that the callbacks use, while they stand aside. In our task.
template <class Work> void quietly(Work work) {
  shared.aside = true;
  guard::fence();
  for (uint32_t k = 0; shared.inside && k < ASIDE_MS; k++) vTaskDelay(1);
  work();
  guard::fence();
  shared.aside = false;
}

struct Memory {                               // of the chip, for Handed
  GUARD_TINY static uint32_t at(uint32_t a) { return *reinterpret_cast<volatile uint32_t*>(a); }
  GUARD_TINY static void put(uint32_t a, uint32_t v) {
    *reinterpret_cast<volatile uint32_t*>(a) = v;
  }
};
guard::Handed handed;                         // written by Wi-Fi's interrupt only

// ------------------------------------------------------------------ the Wi-Fi
struct Link {                                 // as the system told it last
  bool started, up, address;
  uint8_t point[6], channel, why;
  uint32_t turn;                              // grows with every change
};
portMUX_TYPE link_lock = portMUX_INITIALIZER_UNLOCKED;
Link told;
esp_netif_t* door;

template <class Work> void tell(Work work) {
  portENTER_CRITICAL(&link_lock);
  work(told);
  told.turn++;
  portEXIT_CRITICAL(&link_lock);
}
void on_event(void*, esp_event_base_t base, int32_t what, void* data) {       // the system's task
  if (base == IP_EVENT) {
    if (what == IP_EVENT_STA_GOT_IP) tell([](Link& l) { l.address = true; });
    if (what == IP_EVENT_STA_LOST_IP) tell([](Link& l) { l.address = false; });
    return;
  }
  switch (what) {
    case WIFI_EVENT_STA_START: tell([](Link& l) { l.started = true; }); return;
    case WIFI_EVENT_STA_STOP: tell([](Link& l) { l.started = l.up = l.address = false; }); return;
    case WIFI_EVENT_STA_CONNECTED: {
      const auto& e = *static_cast<const wifi_event_sta_connected_t*>(data);
      tell([&](Link& l) { l.up = true; l.channel = e.channel; memcpy(l.point, e.bssid, 6); });
      return;
    }
    case WIFI_EVENT_STA_DISCONNECTED: {
      const uint8_t why = static_cast<const wifi_event_sta_disconnected_t*>(data)->reason;
      tell([=](Link& l) { l.up = l.address = false; l.why = why; });
      return;
    }
    default: return;
  }
}

class Wifi {
 public:
  Link now = {};
  bool narrow = false;                        // a flood: only what is needed to stay

  // `s` is needed only here: the driver keeps what it needs in its own memory, never in the flash.
  bool begin(const Settings& s) {
    memcpy(country.cc, s.country, 2);
    country.cc[2] = ' ';
    const bool america = !memcmp(s.country, "US", 2) || !memcmp(s.country, "CA", 2) ||
                         !memcmp(s.country, "TW", 2);
    country.schan = 1;
    country.nchan = america ? 11 : 13;
    country.policy = WIFI_COUNTRY_POLICY_AUTO;                // what the access point says counts
    memcpy(want.sta.ssid, s.name, sizeof(want.sta.ssid));
    memcpy(want.sta.password, s.password, sizeof(want.sta.password));
    want.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    want.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    want.sta.threshold.authmode = s.password_bytes ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    want.sta.pmf_cfg.capable = true;
    want.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    want.sta.owe_enabled = !s.password_bytes;
    static const uint8_t none[6] = {};
    if (memcmp(s.point, none, 6)) {
      want.sta.bssid_set = true;
      memcpy(want.sta.bssid, s.point, 6);
    }
    if (life.channel >= 1 && life.channel <= 13) {            // where it was a moment ago
      want.sta.scan_method = WIFI_FAST_SCAN;
      want.sta.channel = life.channel;
    }

    if (esp_netif_init() != ESP_OK || esp_event_loop_create_default() != ESP_OK) return false;
    door = esp_netif_create_default_wifi_sta();
    if (!door) return false;
    esp_netif_set_hostname(door, "sentinel-ear");
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, nullptr);
    esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, on_event, nullptr);
    wifi_init_config_t c = WIFI_INIT_CONFIG_DEFAULT();
    c.nvs_enable = 0;                         // it shall write nothing of the settings anywhere
    c.static_rx_buf_num = 10;
    c.dynamic_rx_buf_num = 32;
    c.tx_buf_type = 1;
    c.static_tx_buf_num = 0;
    c.dynamic_tx_buf_num = 32;
    c.cache_tx_buf_num = 4;
    c.ampdu_rx_enable = 0;                    // our packets are few: no groups, less memory
    c.ampdu_tx_enable = 0;
    c.amsdu_tx_enable = 0;
    c.wifi_task_core_id = 0;
    return esp_wifi_init(&c) == ESP_OK && esp_wifi_set_storage(WIFI_STORAGE_RAM) == ESP_OK &&
           esp_wifi_set_mode(WIFI_MODE_STA) == ESP_OK && set_up() && esp_wifi_start() == ESP_OK;
  }
  void anew() {                               // all of it, but the driver's memory
    stand(false);
    esp_wifi_disconnect();
    esp_wifi_stop();
    tell([](Link& l) { l.started = l.up = l.address = false; });
    everywhere();
    esp_wifi_start();
    trying = false;
    pause_ms = 0;
  }
  // True: the connection is another one than before.
  bool look(uint32_t t) {
    portENTER_CRITICAL(&link_lock);
    const Link l = told;
    portEXIT_CRITICAL(&link_lock);
    const bool other = l.up != now.up || (l.up && memcmp(l.point, now.point, 6));
    if (l.turn != now.turn) {
      if (l.up && !now.up) { up_ms = t; pause_ms = 0; say("joined"); }
      if (l.address && !now.address) say("address");
      if (!l.up && (trying || now.up)) {
        if (trying) say("refused");
        everywhere();
      }
      if (l.up || trying) tried_ms = t;
      trying = false;
      now = l;
      if (l.address) { life.channel = l.channel; memcpy(life.point, l.point, 6); }
    }
    if (l.started && !l.up && !trying && since(t, tried_ms) >= pause_ms) {
      esp_wifi_set_ps(WIFI_PS_NONE);
      esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
      trying = true;
      tried_ms = t;
      pause_ms = pause_ms ? (pause_ms < 8000 ? 2 * pause_ms : 8000) : 250;
      esp_wifi_connect();
    }
    if (trying && since(t, tried_ms) >= CONNECTS_MS) { esp_wifi_disconnect(); trying = false; }
    if (l.up && !l.address && since(t, up_ms) >= ADDRESS_MS) { up_ms = t; esp_wifi_disconnect(); }
    return other;
  }

  // What the driver shall hand over. Data frames only in the short moments in which it is learned
  // who talks to whom: other boards of this kind fell while they took them (guard_radio.h).
  void stand(bool yes) {
    if (yes == standing) return;
    standing = yes;
    shared.on = yes;
    if (yes) {
      esp_wifi_set_promiscuous_rx_cb(on_frame);
      tune(true);
      esp_wifi_set_promiscuous(true);
    } else {
      waves(false);
      esp_wifi_set_promiscuous(false);
    }
  }
  void tune(bool again) {
    if (!standing) return;
    if (measures && !waves_on) { waves(true); again = true; }
    if (!measures && waves_on) { waves(false); again = true; }
    const bool learning = measures && guard::learns(since(ms(), measures_ms));
    const uint32_t frames = narrow || !measures
        ? guard::F_MGMT : guard::F_MGMT | guard::F_CTRL | (learning ? guard::F_DATA : 0);
    if (frames == asked && !again) return;
    asked = frames;                           // after set_csi(): both use the same switch
    wifi_promiscuous_filter_t f = {frames};
    esp_wifi_set_promiscuous_filter(&f);
    f.filter_mask = guard::CTRL_OURS | guard::C_ACK;
    esp_wifi_set_promiscuous_ctrl_filter(&f);
  }
  void check() {                              // does the driver still know what we want?
    wifi_promiscuous_filter_t f = {};
    if (standing && esp_wifi_get_promiscuous_filter(&f) == ESP_OK && f.filter_mask != asked)
      tune(true);
  }
  void measure(bool yes) {
    measures = yes;
    measures_ms = ms();
    tune(false);
  }
  bool stands() const { return standing; }

 private:
  bool set_up() {
    if (esp_wifi_set_country(&country) != ESP_OK) {           // a country that it does not know:
      memcpy(country.cc, "01", 3);                            // the rules that hold everywhere
      esp_wifi_set_country(&country);
    }
    return esp_wifi_set_config(WIFI_IF_STA, &want) == ESP_OK;
  }
  void everywhere() {                         // the hint was wrong, or is old now
    if (!want.sta.channel) return;
    want.sta.channel = 0;
    want.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    life.channel = 0;
    set_up();
  }
  void waves(bool yes) {
    if (yes == waves_on) return;
    waves_on = yes;
    if (yes) {                                // only the training field that every fast frame has
      wifi_csi_config_t c = {};
      c.lltf_en = true;
      esp_wifi_set_csi_config(&c);
      esp_wifi_set_csi_rx_cb(on_wave, nullptr);
    }
    esp_wifi_set_csi(yes);
  }

  wifi_config_t want = {};
  wifi_country_t country = {};
  bool trying = false, standing = false, measures = false, waves_on = false;
  uint32_t tried_ms = 0, up_ms = 0, pause_ms = 0, measures_ms = 0, asked = 0;
} wifi;

// ------------------------------------------------------------------ the board, as mind.h sees it
int line = -1;                                // our socket
extern Mind mind;

struct Board : Body {
  uint32_t chance() override { return esp_random(); }
  bool online() override { return wifi.now.up && wifi.now.address; }
  Address everybody() override {
    esp_netif_ip_info_t i = {};
    esp_netif_get_ip_info(door, &i);
    const uint32_t all = i.ip.addr | ~i.netmask.addr;
    Address a = {};
    memcpy(a.ip, &all, 4);
    return a;
  }
  bool send(const uint8_t* packet, int n, const Address& to) override {
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_port = htons(to.port);
    memcpy(&a.sin_addr, to.ip, 4);
    return sendto(line, packet, static_cast<size_t>(n), MSG_DONTWAIT,
                  reinterpret_cast<sockaddr*>(&a), sizeof(a)) == n;
  }
  void look(State& s) override {
    esp_wifi_get_mac(WIFI_IF_STA, s.mac);
    memcpy(s.point, wifi.now.point, 6);
    s.channel = wifi.now.channel;
    wifi_ap_record_t ap;
    if (wifi.now.up && esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
      s.channel = ap.primary;
      s.rssi = ap.rssi;
    }
    s.slot = slot;
    s.up = seconds();
    s.heard = hearing.radio.c.seen;
    const size_t free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) / 1024;
    s.free = static_cast<uint16_t>(free);
  }
  void measure(bool yes) override {
    quietly([=] { hearing.measure(yes, ms()); });
    wifi.measure(yes);
  }
  void welcomed(const Address& a) override {
    memcpy(life.box, a.ip, 4);
    life.box_port = a.port;
    say("talks");
  }
  void listed() override;
  void wifi_anew() override { wifi.anew(); }
  void restart(Reason why) override {
    life.planned = why + 1u;
    esp_restart();
  }
  // Written over first: a power cut in the middle must not leave a readable password.
  void forget() override {
    memset(sector, 0, sizeof(sector));
    esp_partition_write(settings_place, 0, sector, sizeof(sector));
    esp_partition_erase_range(settings_place, 0, SETTINGS_SECTOR);
    memset(static_cast<void*>(&life), 0, sizeof(life));
    say("forgotten");
    esp_restart();                            // and without settings the radio stays off
  }
  uint32_t room() override {
    const esp_partition_t* p = other_program();
    return p ? p->size : 0;
  }
  bool wipe(uint32_t at, uint32_t n) override {
    feed();
    return esp_partition_erase_range(other_program(), at, n) == ESP_OK;
  }
  bool write(uint32_t at, const uint8_t* from, uint32_t n) override {
    return esp_partition_write(other_program(), at, from, n) == ESP_OK;
  }
  bool read(uint32_t at, uint8_t* to, uint32_t n) override {
    return esp_partition_read(other_program(), at, to, n) == ESP_OK;
  }
  bool start_other() override {
    feed();                                   // the system looks at all of it once more
    if (esp_ota_set_boot_partition(other_program()) != ESP_OK) return false;
    restart(NEW_PROGRAM);
    return true;
  }
  void keep_this() override { esp_ota_mark_app_valid_cancel_rollback(); }
  void go_back() override { back_to_the_old(); }
} board;
Mind mind(board, hearing);
void Board::listed() { quietly([] { hearing.listed(mind.people); }); }

// ------------------------------------------------------------------ all of it, over and over
void look_after_the_wifi(uint32_t now) {
  static Watch watch;
  static uint32_t check_ms, second_ms, frames, narrow_ms;
  if (wifi.look(now)) {
    wifi.stand(false);                        // another access point, or none
    quietly([] {
      hearing.belongs(wifi.now.up ? wifi.now.point : nullptr);
      hearing.listed(mind.people);
    });
    wifi.stand(wifi.now.up);
  }
  if (now - second_ms >= 250) {
    const uint32_t heard = shared.frames;
    const bool flood = (heard - frames) * 1000 / (now - second_ms) > FLOOD_PER_S;
    frames = heard;
    second_ms = now;
    if (flood) { wifi.narrow = true; narrow_ms = now; }
    if (wifi.narrow && since(now, narrow_ms) >= FLOOD_REST_MS) wifi.narrow = false;
    life.up = seconds();
  }
  if (now - check_ms >= CHECK_MS) { check_ms = now; wifi.check(); }
  wifi.tune(false);
  uint32_t alone = life.alone;
  switch (watch.look(now, wifi.stands() && !wifi.narrow, hearing.last_of_point(), alone)) {
    case Watch::Do::WIFI_ANEW: wifi.anew(); break;
    case Watch::Do::RESTART: life.alone = alone; board.restart(ALONE); break;
    default: if (alone != life.alone) life.alone = alone;
  }
}
void live(void*) {
  static uint8_t in[PACKET_MAX + 4];          // longer ones are cut here and refused then
  esp_task_wdt_add(nullptr);
  bool first = false;                         // the first waves have gone out
  for (;;) {
    feed();
    sockaddr_in a = {};
    for (uint32_t k = 0; k < AT_ONCE; k++) {
      socklen_t room = sizeof(a);
      const int n = recvfrom(line, in, sizeof(in), k ? MSG_DONTWAIT : 0,
                             reinterpret_cast<sockaddr*>(&a), &room);
      if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) vTaskDelay(TURN_MS);
        break;
      }
      Address from = {};
      memcpy(from.ip, &a.sin_addr, 4);
      from.port = ntohs(a.sin_port);
      mind.hear(in, n, from, ms());
    }
    const uint32_t now = ms();
    look_after_the_wifi(now);
    mind.left_out(hearing.gather(mind.people, [=](const Heard& h) { mind.take(h, now); }));
    mind.turn(now, us());
    if (mind.sent() && !first) { first = true; say("waves"); }
  }
}
bool open_the_line(uint16_t port) {
  line = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  sockaddr_in a = {};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  const int yes = 1;
  const timeval wait = {0, TURN_MS * 1000};
  return line >= 0 && !setsockopt(line, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes)) &&
         !setsockopt(line, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait)) &&
         !bind(line, reinterpret_cast<sockaddr*>(&a), sizeof(a));
}

}  // namespace

extern "C" {

// Wi-Fi's interrupt, once for each received frame (struct Handed in guard_talk.h).
GUARD_FAST void __wrap_lmacProcessRxSucData(void) {
  handed.look<Memory>(reinterpret_cast<uintptr_t>(&pp_wdev_funcs));
  __real_lmacProcessRxSucData();
}

// Wi-Fi itself asks the chip for its warmth now and then, and the system's code waits for the
// answer without an end, with the interrupts off. On some boards the sensor never says "ready"
// while Wi-Fi is on (espressif/esp-idf, issues 18320 and 18392). So it is asked here first: no
// answer in a millisecond, no question.
int16_t __wrap_temp_sensor_get_raw_value(bool* changed) {
  static int16_t last = 25;
  SENS.sar_tctrl.tsens_dump_out = 1;
  for (uint32_t from = us(); !SENS.sar_tctrl.tsens_ready;) {
    if (us() - from < 1000) continue;
    SENS.sar_tctrl.tsens_dump_out = 0;
    if (changed) *changed = false;
    return last;
  }
  return last = __real_temp_sensor_get_raw_value(changed);
}

// The system gives up: a fault that nobody handles, or an alarm (no interrupt was heard for 0.3 s,
// a task has hung, the flash was used while it was off). It is noted, and all begins anew.
GUARD_FAST void __wrap_xt_unhandled_exception(void* frame) {
  fell(frame, false);
  guard::fence();
  esp_restart_noos();
}
GUARD_FAST void __wrap_panicHandler(void* frame) {
  fell(frame, reinterpret_cast<const XtExcFrame*>(frame)->exccause >= 5);
  guard::fence();
  esp_restart_noos();
}

void app_main(void) {
  born = esp_timer_get_time();
  esp_log_level_set("*", ESP_LOG_NONE);
  begin_a_life();
  settings_place = place("settings");
  book_place = place("book");
  static Settings s;
  bool good = settings_place &&
              esp_partition_read(settings_place, 0, sector, sizeof(sector)) == ESP_OK &&
              read_settings(sector, sizeof(sector), s);
  memset(sector, 0, sizeof(sector));
  if (good) {
    id = ear_id(s.key);
    note_the_start(id);
  } else {
    if (on_trial()) one_more_try();
    for (;;) {                                // the radio has never been switched on
      say("no settings");
      vTaskDelay(5000);
    }
  }
  char text[24];
  snprintf(text, sizeof(text), "began %s %u", REASON_NAMES[reason], static_cast<unsigned>(starts));
  say(text);
  watch_over_us();
  // Only the radio's own measurements lie there: they make the next start quicker.
  if (nvs_flash_init() != ESP_OK && nvs_flash_erase() == ESP_OK) nvs_flash_init();
  feed();
  hearing.begin(esp_random());
  static StaticTask_t us_;
  static StackType_t stack[STACK];
  if (!wifi.begin(s) || !open_the_line(s.port)) {
    say("no radio");
    vTaskDelay(3000);
    board.restart(OTHER);
  }
  const Address last = {{life.box[0], life.box[1], life.box[2], life.box[3]}, life.box_port};
  mind.begin(s, last, reason, starts, trial, ms());
  memset(&s, 0, sizeof(s));
  esp_task_wdt_delete(nullptr);
  xTaskCreateStaticPinnedToCore(live, "ear", STACK, nullptr, OUR_PRIORITY, stack, &us_, OUR_CORE);
}

}  // extern "C"
