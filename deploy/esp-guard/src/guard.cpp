// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// The addition itself: it stands between a firmware that nobody here has read and the system
// below it, and only listens. The linker option --wrap sends 20 functions of the ready-made
// libraries through this file (../join/names.txt); no file of the firmware is changed.
//
// The promise: what the old program does today it still does, bit for bit on its side of the
// line. So every joint calls the real function with the same values and returns its answer.
// While the addition is off a joint is one comparison (on the serial line: counting); nothing
// is listened to, no table exists, the old callback stands directly in the driver. Two of the
// joints stand where nobody comes by before the system gives up: they note it (guard_trace.h).
//
// Rules of this file, all for reasons that cost somebody a restart:
//  - The real functions only as __real_...: by their plain names we would call ourselves.
//  - No lock of ours around a Wi-Fi call. Such a call waits for the Wi-Fi task, and that one
//    may be in the old callback, which waits for the lock. Plain words and a turn number do.
//  - In the Wi-Fi task: no waiting, no memory, no text, no floating point.
//  - No printf, no log, nothing of Arduino. Memory is taken with the first `guard on`, and once
//    more for the waves of everybody, which is given back when nobody asks for them any more.
//  - Our joints run on stacks that we do not know: they are small, and most of what they need
//    is used after the real call has returned.
//  - No wait without an end, and none at all with the interrupts off. The system's own reading of
//    the temperature has one (`while (!ready)` inside its lock), and on some boards the sensor
//    never says "ready" while Wi-Fi is on (espressif/esp-idf, issues 18320 and 18392): so the
//    sensor is asked here.
#include <stddef.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_attr.h"
#include "esp_cpu.h"
#include "esp_efuse_rtc_calib.h"
#include "esp_heap_caps.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_private/esp_clk.h"
#include "esp_private/sar_periph_ctrl.h"
#include "esp_random.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_vfs.h"
#include "esp_vfs_ops.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "soc/sens_struct.h"
#include "soc/uart_struct.h"
#include "xtensa_context.h"

#define GUARD_FAST __attribute__((section(".iram1.guard")))   // see guard_radio.h
#include "guard_trace.h"

using namespace guard;

extern "C" {
void __real_app_main(void);
int __real_uart_write_bytes(uart_port_t, const void*, size_t);
int __real_uart_write_bytes_with_break(uart_port_t, const void*, size_t, int);
int __real_uart_tx_chars(uart_port_t, const char*, uint32_t);
int __real_uart_read_bytes(uart_port_t, void*, uint32_t, TickType_t);
esp_err_t __real_uart_driver_delete(uart_port_t);
esp_err_t __real_esp_vfs_register_fs(const char*, const esp_vfs_fs_ops_t*, int, void*);
esp_err_t __real_esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t);
esp_err_t __real_esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t*);
esp_err_t __real_esp_wifi_get_promiscuous_filter(wifi_promiscuous_filter_t*);
esp_err_t __real_esp_wifi_set_promiscuous_ctrl_filter(const wifi_promiscuous_filter_t*);
esp_err_t __real_esp_wifi_get_promiscuous_ctrl_filter(wifi_promiscuous_filter_t*);
esp_err_t __real_esp_wifi_deinit(void);
esp_err_t __real_esp_wifi_set_csi_rx_cb(wifi_csi_cb_t, void*);
esp_err_t __real_esp_wifi_set_csi_config(const wifi_csi_config_t*);
esp_err_t __real_esp_wifi_set_csi(bool);
esp_err_t __real_esp_ota_mark_app_valid_cancel_rollback(void);
void __real_panicHandler(void*);
void __real_xt_unhandled_exception(void*);
void __real_lmacProcessRxSucData(void);
extern volatile uint32_t pp_wdev_funcs;       // the word (struct Handed), in the chip's own memory
// For struct Blocks. The library keeps its blocks in a list, and its first word there shows what stands
// beside the oldest one: the first of the frame that is taken next. It takes them with the first of these
// two functions and gives them back to the chip with the second. Weak: the stand-in has no such library.
extern volatile uint32_t wDevCtrl_ptr;
__attribute__((weak)) void wDev_ProcessRxSucData(void* last, uint32_t blocks);
__attribute__((weak)) void wDev_DiscardFrame(void* last, uint32_t blocks);
extern portMUX_TYPE rtc_spinlock;             // the system's own lock around the sensor
extern void* volatile pxCurrentTCBs[];        // which task runs on each core
}

static_assert(F_MGMT == WIFI_PROMIS_FILTER_MASK_MGMT && F_CTRL == WIFI_PROMIS_FILTER_MASK_CTRL &&
              F_DATA == WIFI_PROMIS_FILTER_MASK_DATA && F_MISC == WIFI_PROMIS_FILTER_MASK_MISC &&
              F_MPDU == WIFI_PROMIS_FILTER_MASK_DATA_MPDU &&
              F_AMPDU == WIFI_PROMIS_FILTER_MASK_DATA_AMPDU, "the driver's filter");
static_assert(C_BAR == WIFI_PROMIS_CTRL_FILTER_MASK_BAR &&
              C_BA == WIFI_PROMIS_CTRL_FILTER_MASK_BA &&
              C_POLL == WIFI_PROMIS_CTRL_FILTER_MASK_PSPOLL &&
              C_RTS == WIFI_PROMIS_CTRL_FILTER_MASK_RTS &&
              C_CTS == WIFI_PROMIS_CTRL_FILTER_MASK_CTS &&
              C_ACK == WIFI_PROMIS_CTRL_FILTER_MASK_ACK &&
              C_END == WIFI_PROMIS_CTRL_FILTER_MASK_CFEND, "its filter for control frames");
static_assert(WIFI_PKT_MGMT == 0 && WIFI_PKT_CTRL == 1 && WIFI_PKT_DATA == 2, "its kinds");
static_assert(sizeof(wifi_pkt_rx_ctrl_t) == 48, "what it puts before a frame");
static_assert(configTICK_RATE_HZ == 1000, "one tick is one millisecond");

namespace {

constexpr uint32_t STACK = 3456;
constexpr uint32_t OLD_WAITS_MS = 1000;       // an old write waits for the end of a line of ours:
                                              // 42 ms. Longer only if our task is dead; then it
                                              // goes on, and nobody waits for us again
constexpr uint32_t END_WAITS_MS = 2000;       // the end of the driver: our line may be inside it
constexpr uint32_t SETTLED_MS = 300;          // a new driver is set up in this time
constexpr uint32_t FREE_TO_START = 65536, PIECE_TO_START = 26624;
constexpr uint32_t FREE_LOW = 24576, FREE_AGAIN = 32768;      // while on
constexpr uint32_t FLOOD_PER_S = 4000, FLOOD_REST_MS = 30000;
constexpr uint32_t SILENT_MS = 500, CHECK_MS = 5000, STATUS_MS = 30000;
constexpr uint32_t LEASE_MS = 15 * 60000, TRACK_ENDS_MS = 20 * 60000, TAIL_MS = 1000;
constexpr uint32_t MEMORY_CHECK_MS = 200, HOUR_MS = 3600000;
constexpr uint32_t ASIDE_MS = 1000;           // our part of a callback needs some microseconds
constexpr uint32_t BLOCKS_MS = 30000;         // between two lines about them
constexpr int ROUNDS = 8;                     // so often we follow somebody who changes his mind
constexpr uint32_t INSIDE_8BIT = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;

struct Room { Radio radio; Talk talk; };      // everything big, taken at the first `guard on`
static_assert(sizeof(Room) <= 20480, "it has to fit into the largest free piece easily");

// What `guard waves on` takes: this, and behind it up to PORTIONS times so many samples, as shapes
// for our own scores and raw for the Pi. 320 shapes are enough for 40 devices with eight samples
// a second each; with fewer the last second is a little shorter when much is going on. 96 raw ones
// are half a second of what the faster line can carry, and older ones are worth nothing. The old
// program keeps at least 64 KB, else we do without.
struct Hall { Crowd crowd; Everybody all; };
constexpr int PORTIONS = 4, SHAPES_EACH = 80, RAWS_EACH = 24;
constexpr uint32_t PORTION = SHAPES_EACH * sizeof(Shape) + RAWS_EACH * sizeof(Sample);
constexpr uint32_t FREE_TO_KEEP = 65536, WAVES_MS = 20000;    // `guard waves on` lasts so long
static_assert(sizeof(Hall) + PORTIONS * PORTION <= 43008 && !(sizeof(Hall) % 4) &&
              PORTIONS * RAWS_EACH < 256, "the waves of everybody");

struct Shared {                               // what the callback needs, in one piece: so its code
  wifi_promiscuous_cb_t volatile old_cb;      // finds all of it from one address
  volatile uint32_t withheld;                 // kinds that only we ask for
  volatile uint32_t narrow;
  volatile bool on;                           // the Pi wants us to listen, and the room is there
  volatile bool away;                         // Wi-Fi is being taken down: hands off
  volatile bool aside;                        // our part of the callback shall stand aside
  volatile uint8_t inside;                    // which part of ours runs
  Room* room;
  uint32_t second_ms, in_second;              // the brake, see look()
  volatile uint32_t flood_ms;
  Stopwatch watch;
} shared = {.old_cb = nullptr, .withheld = lacking(F_MGMT | F_DATA), .narrow = 0, .on = false,
            .away = false, .aside = false, .inside = 0, .room = nullptr, .second_ms = 0,
            .in_second = 0, .flood_ms = 0, .watch = {}};
constexpr auto &old_cb = shared.old_cb;
constexpr auto &withheld = shared.withheld, &narrow = shared.narrow, &flood_ms = shared.flood_ms;
constexpr auto &on = shared.on, &away = shared.away, &aside = shared.aside;
constexpr auto &inside = shared.inside;
constexpr auto &room = shared.room;
constexpr auto &watch = shared.watch;

StackType_t stack[STACK];
StaticTask_t task_room;
StaticSemaphore_t lock_room;
TaskHandle_t task;
char line[LINE_LONGEST + 1];

// The notes for after a restart (guard_trace.h). `life` is this one, from begin() on. `task` is
// known a moment after our task runs, so its very first steps may be missing.
RTC_NOINIT_ATTR Trace trace;
Life* life;
const Life* told;                             // the one before, while it is still to be told
bool told_off, told_twice;                    // it was told, but maybe nobody listened yet

struct Memory {                               // of the chip, for struct Handed
  GUARD_TINY static uint32_t at(uint32_t a) { return *reinterpret_cast<volatile uint32_t*>(a); }
  GUARD_TINY static void put(uint32_t a, uint32_t v) { *reinterpret_cast<volatile uint32_t*>(a) = v; }
};
Handed handed;                                // written by Wi-Fi's interrupt only

uint32_t ticks() { return xTaskGetTickCount(); }
void mark(Step what, uint32_t number = 0) {   // only our own task has steps
  if (!life || xTaskGetCurrentTaskHandle() != task) return;
  step(*life, what, number, ticks());
  fence();                                    // it stands there before the step begins
}
uint64_t uptime() { return static_cast<uint64_t>(esp_timer_get_time()) / 1000; }
void wake() { if (task) xTaskNotifyGive(task); }

// ---------------------------------------------------------------- the serial line
// The old program's writers do not wait for each other here: what they do among themselves
// stays as it is. They are only counted. A line of ours begins when nobody writes and the last
// byte ended a line; who comes while it goes out waits for its end. Our task holds `lock` in
// this time, a mutex, so that whoever waits lends it his priority.
SemaphoreHandle_t lock;
// Our three locks for a few words, none of them ever taken inside of another one.
struct Locks { portMUX_TYPE line, ear, words; } locks = {portMUX_INITIALIZER_UNLOCKED,
                                                         portMUX_INITIALIZER_UNLOCKED,
                                                         portMUX_INITIALIZER_UNLOCKED};
static_assert(sizeof(Locks) == LOCKS * sizeof(portMUX_TYPE), "as fell() reads them");
constexpr auto &line_lock = locks.line, &ear_lock = locks.ear, &words = locks.words;
volatile uint32_t writers;                    // old writers at work now
volatile uint32_t written;                    // how often one of them was done
volatile bool line_end = true;                // the last byte of the old program ended a line
volatile bool ours;                           // a line of ours goes out
volatile bool gave_up;                        // somebody has waited for its end in vain
volatile bool driver_known;                   // false: a new driver may have come

// For the joints: enter() before the old program's write, leave() after it.
void enter(uint32_t patience = 0) {
  portENTER_CRITICAL_SAFE(&line_lock);
  writers = writers + 1;
  const bool wait = ours;
  portEXIT_CRITICAL_SAFE(&line_lock);
  if (!wait || (gave_up && !patience) || xPortInIsrContext() ||
      xTaskGetSchedulerState() != taskSCHEDULER_RUNNING) return;
  if (xSemaphoreTake(lock, patience ? patience : OLD_WAITS_MS) == pdTRUE) xSemaphoreGive(lock);
  else gave_up = true;
}
void leave(const void* from = nullptr, int n = 0) {
  const bool end = n > 0 && static_cast<const char*>(from)[n - 1] == '\n';
  portENTER_CRITICAL_SAFE(&line_lock);
  if (n > 0) line_end = end;
  writers = writers - 1;
  written = written + 1;
  portEXIT_CRITICAL_SAFE(&line_lock);
}

void take_waves();
struct Port {                                 // what say() needs, for our own lines
  uint32_t now() { return ticks(); }
  void rest(uint32_t ms) {                    // only a few wave samples can wait
    if (room && room->radio.wave_on) room->talk.moving.gather(room->radio);
    take_waves();
    mark(Step::SLEEPS);
    vTaskDelay(ms);
  }
  bool take(uint32_t ms) {
    mark(Step::WAITS);
    return xSemaphoreTake(lock, ms) == pdTRUE;
  }
  void give() {
    claim(false);
    gave_up = false;
    xSemaphoreGive(lock);
  }
  bool may() {                                // from true on until give() every old writer waits
    mark(Step::WRITES);                       // nothing between the claim and the write itself
    claim(true);
    if (ours && !ready()) claim(false);       // asked now, when nobody can take the driver away
    return ours;
  }
  int write(const char* s, int n) {
    return __real_uart_write_bytes(UART_NUM_0, s, static_cast<size_t>(n));
  }
  // The three for turn_line(). The driver may say that all is out while something still waits in a
  // queue of its own (an old program can give it one), when an interrupt came late. A moment later
  // that has moved on, so it is asked twice.
  bool still(uint32_t ms) {
    return uart_wait_tx_done(UART_NUM_0, ms) == ESP_OK &&
           uart_wait_tx_done(UART_NUM_0, 0) == ESP_OK;
  }
  // Of the usual speed the Pi is the proof: we could not have read what it asked for. Of the fast
  // one it is what the chip got from us. (The driver's own question for it may print an error.)
  bool has(uint32_t baud) { return baud == USUAL_BAUD || UART0.clkdiv.val == fast_divider; }
  // The driver reckons the fast speed. The usual one is not reckoned anew: afterwards the chip has
  // bit for bit what the old program had put there.
  bool speed(uint32_t baud) {
    mark(Step::SPEED);
    if (baud == USUAL_BAUD) {
      UART0.clkdiv.val = usual_divider;
      UART0.clk_conf.val = usual_clock;
      return true;
    }
    usual_divider = UART0.clkdiv.val;
    usual_clock = UART0.clk_conf.val;
    if (uart_set_baudrate(UART_NUM_0, baud) != ESP_OK) return false;
    fast_divider = UART0.clkdiv.val;
    return true;
  }
  // The driver is there first and gets its speed a moment later: no line of ours in between.
  bool ready() {
    if (!uart_is_driver_installed(UART_NUM_0)) { driver_known = false; return false; }
    if (!driver_known) { driver_known = true; since = ticks(); }
    return ticks() - since >= SETTLED_MS;
  }
  uint32_t since = 0;

 private:
  uint32_t usual_divider = 0, usual_clock = 0, fast_divider = 0;
  void claim(bool yes) {
    portENTER_CRITICAL(&line_lock);
    ours = yes && line_end && !writers;
    portEXIT_CRITICAL(&line_lock);
  }
} port;
Pace pace;

// Only our task touches these, and only it changes the speed. After a start the line has the old
// program's speed again, whatever we did before.
bool fast, sure;                              // fast now; and the Pi was heard at this speed
bool tell_speed;                              // a guard_line is due
uint32_t fast_ms;                             // when the Pi last asked for it

// The samples of the Wi-Fi task become ours: often, because only some thirty can wait.
void take_waves() {
  if (!room || !room->talk.all) return;
  uint64_t up;
  const uint32_t now = one_moment(ticks, uptime, up);
  room->talk.all->gather(now, up, fast && sure);
}
// Has the old program written nothing for a moment?
bool calm(uint32_t now) {
  static uint32_t seen, last_ms;
  if (written != seen || writers) { seen = written; last_ms = now; }
  return now - last_ms >= CALM_MS;
}

void change_speed(bool to_fast) {
  const uint32_t from = to_fast ? USUAL_BAUD : FAST_BAUD, to = to_fast ? FAST_BAUD : USUAL_BAUD;
  const Turned turned = turn_line(port, pace, line, write_speed(line, to, uptime()), from, to);
  if (turned == Turned::NOT_NOW && !to_fast) return;          // tried again with the next turn
  fast = pace.fast = to_fast && turned == Turned::DONE;
  sure = false;
  fast_ms = ticks();
  tell_speed = true;                          // done or not: which speed it has now
}
void ask_for_fast(uint32_t now) {
  if (fast && port.has(FAST_BAUD)) { sure = true; fast_ms = now; return; }
  fast = pace.fast = false;                   // also when somebody else has set it back meanwhile
  change_speed(true);
}
// Back by itself: when nobody asks for it any more, or nobody was heard at the new speed at all.
void look_after_the_speed(uint32_t now) {
  if (fast && (!on || now - fast_ms >= (sure ? FAST_MS : UNSURE_MS))) change_speed(false);
}

// The commands. The old console gets every byte, also of ours; we only read along.
Ear ear;

void read_along(const uint8_t* b, int n) {
  bool waiting = false;
  for (int at = 0; at < n; at += 32) {
    portENTER_CRITICAL(&ear_lock);
    waiting = ear.feed(b + at, n - at < 32 ? n - at : 32);
    portEXIT_CRITICAL(&ear_lock);
  }
  if (waiting) wake();
}

// printf, puts and ESP_LOG go past the driver through the system's table of functions for
// "/dev/uart". The system gets a copy of that table with our write in it. Its members are
// constant, so it is copied byte by byte into plain memory.
alignas(esp_vfs_fs_ops_t) char files[sizeof(esp_vfs_fs_ops_t)];
ssize_t (*files_write)(int, const void*, size_t);

ssize_t file_write(int uart, const void* from, size_t n) {
  if (uart != UART_NUM_0) return files_write(uart, from, n);
  enter();
  const ssize_t r = files_write(uart, from, n);
  leave(from, static_cast<int>(r));
  return r;
}

// ---------------------------------------------------------------- Wi-Fi: who gets which frame
// What the old program has set last, and what we add to it. `turn` counts every change: whoever
// tells the driver something looks afterwards whether it is still true, and repeats it if not.
enum : uint32_t { ASKED = 1, MEMORY = 2, FLOOD = 4 };         // why we are not wide
volatile uint32_t turn;
volatile uint32_t old_filter = F_MGMT | F_DATA, old_ctrl;     // the driver's own start values
volatile bool standing;                       // our callback stands in the driver
volatile bool look_soon;                      // the old program has registered its callback anew
volatile uint32_t telling;                    // so many are telling the driver something now
volatile bool waves;                          // acknowledgements are wanted too
volatile bool learning = true;                // data frames are taken, too (see learns())

// Changes some of these words in one piece: both cores and the Wi-Fi task use them. Only plain
// words inside, never a call.
template <class Work> inline void at_once(Work work) {
  portENTER_CRITICAL(&words);
  work();
  turn = turn + 1;
  portEXIT_CRITICAL(&words);
}
void changed() { at_once([] {}); }
void begin_telling() { at_once([] { telling = telling + 1; }); }
void end_telling() { at_once([] { telling = telling - 1; }); }
void set_narrow(uint32_t why) { at_once([=] { narrow = narrow | why; }); }
void end_narrow(uint32_t why) { at_once([=] { narrow = narrow & ~why; }); }

bool wide() { return on && !away && !narrow; }
uint32_t filter_now() { return wide() ? widened(old_filter, !waves || learning) : old_filter; }
uint32_t ctrl_now() { return wide() ? widened_ctrl(old_filter, old_ctrl, waves) : old_ctrl; }

void remember_filter(uint32_t mask) {
  at_once([=] { old_filter = mask; withheld = lacking(mask); });
}
void remember_ctrl(uint32_t mask) { at_once([=] { old_ctrl = mask; }); }

// Tells the driver what it shall take. The second call is needed too: the first one alone does
// not reach the chip's own switch for control frames. Returns the driver's answer to the first,
// or to the second if `second`.
esp_err_t set_filters(bool second = false) {
  esp_err_t r = ESP_OK, r2 = ESP_OK;
  uint32_t before;
  int rounds = 0;
  mark(Step::DRIVER, 3);
  do {
    before = turn;
    wifi_promiscuous_filter_t f = {filter_now()};
    r = __real_esp_wifi_set_promiscuous_filter(&f);
    f.filter_mask = ctrl_now();
    r2 = __real_esp_wifi_set_promiscuous_ctrl_filter(&f);
  } while (before != turn && ++rounds < ROUNDS);
  return second ? r2 : r;
}

// ---- in the Wi-Fi task ----
// Nothing on the usual way of a frame may lie in the flash (guard_radio.h says why): GUARD_FAST on
// every function, and no function of the system that lies there. join/check.py looks after that.

// The rare way out of it. The driver copies every frame it takes. If that fills core 0, our task
// cannot help any more, so the brake is here: called from this task the driver obeys at once.
__attribute__((noinline)) void brake(uint32_t ms) {
  flood_ms = ms;
  begin_telling();
  set_narrow(FLOOD);
  const wifi_promiscuous_filter_t f = {old_filter};
  __real_esp_wifi_set_promiscuous_filter(&f);
  end_telling();
}

// How fast a frame was sent, as SPEEDS counts, and how. 40 MHz and more than one stream: not known.
GUARD_TINY uint8_t speed(const wifi_pkt_rx_ctrl_t& c) {
  if (!c.sig_mode) return static_cast<uint8_t>(c.rate & 15);
  return c.sig_mode == 1 && !c.cwb && c.mcs < 8 ? static_cast<uint8_t>(OLD_SPEEDS + c.mcs) : NOBODY;
}
GUARD_TINY uint8_t flags(const wifi_pkt_rx_ctrl_t& c) {
  return static_cast<uint8_t>((c.sig_mode && c.aggregation ? GROUPED : 0) |
                              (c.sig_mode && c.sgi ? SHORT_GUARD : 0));
}

// Our part. A function of its own, so that its stack is not below the old callback's.
__attribute__((noinline)) GUARD_FAST void look(const wifi_promiscuous_pkt_t* p, int kind,
                                               uint32_t ms) {
  Shared& now = here(shared);
  now.inside = IN_FRAME;
  fence();
  if (now.on && !now.aside && !now.away) {
    const uint32_t from = esp_cpu_get_cycle_count();
    const int len = static_cast<int>(p->rx_ctrl.sig_len) - 4;
    if (!p->rx_ctrl.rx_state && len >= 10)    // a broken frame: none of its bytes is true
      now.room->radio.frame(kind, {p->payload, ms, p->rx_ctrl.timestamp,
                                   static_cast<uint16_t>(len),
                                   static_cast<int8_t>(p->rx_ctrl.rssi),
                                   static_cast<uint8_t>(p->rx_ctrl.channel), speed(p->rx_ctrl),
                                   flags(p->rx_ctrl)});
    now.watch.took(esp_cpu_get_cycle_count() - from);
    if (ms - now.second_ms >= 1000) { now.second_ms = ms; now.in_second = 0; }
    if (++now.in_second > FLOOD_PER_S && !now.narrow && now.withheld) brake(ms);
  }
  fence();
  now.inside = 0;
}

// Stands in the library's own table of functions, in place of the one that takes a received frame out of
// its blocks (struct Blocks). In the Wi-Fi task, before anybody else has seen the frame.
Blocks blocks;                                // written in the Wi-Fi task only
constexpr uint32_t LATER_US = 50;             // does the chip still write there? Only to know it
GUARD_FAST void before_it_is_taken(void* last, uint32_t many) {
  Blocks& all = here(blocks);
  const uint32_t at = Memory::at(Memory::at(reinterpret_cast<uintptr_t>(&wDevCtrl_ptr)));
  if (all.whole<Memory>(at, reinterpret_cast<uintptr_t>(last), many)) {
    wDev_ProcessRxSucData(last, many);
    return;
  }
  all.note<Memory>(at, many);
  esp_rom_delay_us(LATER_US);
  all.later = Memory::at(Memory::at(at + 4) + Blocks::WAVE_AT);
  fence();
  all.shorts++;
  wDev_DiscardFrame(last, many);
}

// Stands in the driver while we are on. The old callback comes first, with the untouched
// buffer, and gets exactly the kinds of frames that its own filter lets through.
GUARD_FAST void on_frame(void* buf, wifi_promiscuous_pkt_type_t type) {
  const uint32_t ms = xTaskGetTickCount();
  const Shared& now = here(shared);
  const wifi_promiscuous_cb_t theirs = now.old_cb;
  if (theirs && !(now.withheld >> type & 1)) theirs(buf, type);
  // MISC is a frame that the radio cannot read: behind its 48 bytes there is not one of it.
  if (now.on && type < WIFI_PKT_MISC)
    look(static_cast<const wifi_promiscuous_pkt_t*>(buf), static_cast<int>(type), ms);
}

// The two gains that the receiver had set for a frame. The chip writes them into words that the
// system's header calls reserved; Espressif's own tools for such waves name these two bytes
// (esp-csi, wifi_pkt_rx_ctrl_phy_t: the same for S3 and C3), and the library here hands them on
// untouched. We only read them. Whether they make sense on the board only the board can say.
constexpr int FFT_AT = 22, AGC_AT = 23;

// The wave of a frame comes before the frame itself, in the same task, with the same time stamp.
GUARD_FAST void on_wave(void*, wifi_csi_info_t* d) {
  if (!d || !d->hdr || !d->buf) return;
  Shared& now = here(shared);
  now.inside = IN_WAVE;
  fence();
  if (now.on && !now.aside && !now.away) {
    const uint32_t from = esp_cpu_get_cycle_count();
    Radio& radio = now.room->radio;
    if (d->rx_ctrl.rx_state) {                // a damaged end: nobody knows whose it was
      if (radio.crowd) radio.crowd->tally.broken++;
    } else {
      const uint8_t* head = reinterpret_cast<const uint8_t*>(&d->rx_ctrl);
      if (radio.crowd)
        radio.crowd->wave(d->rx_ctrl.timestamp, static_cast<int8_t>(d->rx_ctrl.rssi), d->buf,
                          d->len, d->first_word_invalid, head[AGC_AT],
                          static_cast<int8_t>(head[FFT_AT]));
      radio.waves_in(d->hdr, static_cast<int>(d->rx_ctrl.sig_len),
                     static_cast<uint8_t>(d->rx_ctrl.sig_mode),
                     static_cast<int8_t>(d->rx_ctrl.rssi), xTaskGetTickCount(), d->buf,
                     d->len, d->first_word_invalid);
    }
    now.watch.took(esp_cpu_get_cycle_count() - from);
  }
  fence();
  now.inside = 0;
}

// ---- when the system gives up ----
// Before it does anything else: afterwards it may stop once more, as on 26 December. Whatever
// happened may have happened here, too, so nothing is taken for granted: every address is looked at
// before it is read, and a fault while this runs, or later while the system prints, is not noted
// again. In the fast memory, because the flash may be switched off.
constexpr size_t NAME_AT = offsetof(StaticTask_t, ucDummy7) / 4;             // its name in a task
static_assert(offsetof(StaticTask_t, ucDummy7) % 4 == 0 && configMAX_TASK_NAME_LEN >= 8, "words");
GUARD_FAST const uint32_t* readable(uint32_t at) {            // whole words of the chip's own memory
  return at >= 0x3FC88000 && at < 0x3FCFFF00 && !(at & 3) ? reinterpret_cast<uint32_t*>(at) : nullptr;
}
__attribute__((noinline)) GUARD_FAST void fell(const void* frame, uint32_t how) {
  Life* const l = life;
  if (!l) return;
  const int core = xPortGetCoreID() & 1;
  Fallen& me = l->fallen[core];
  if (me.how) return;
  me.how = how;
  me.ms = xTaskGetTickCount();
  const Shared& now = here(shared);
  l->place = now.inside;
  if (now.room) l->frame_ms = now.room->radio.at_ms;
  const portMUX_TYPE* const all = &locks.line;
  for (int i = 0; i < LOCKS; i++) l->owner[i] = all[i].owner;
  // Not by the system's own functions: they complain with a text from the flash.
  const uint32_t* words = readable(reinterpret_cast<uint32_t>(pxCurrentTCBs[core]));
  if (words) { me.task[0] = words[NAME_AT]; me.task[1] = words[NAME_AT + 1]; }
  words = readable(reinterpret_cast<uint32_t>(frame));
  if (!words) return;
  const XtExcFrame& f = *static_cast<const XtExcFrame*>(frame);
  me.cause = static_cast<uint32_t>(f.exccause);
  me.pc = static_cast<uint32_t>(f.pc);
  me.address = static_cast<uint32_t>(f.excvaddr);
  uint32_t from = static_cast<uint32_t>(f.a0), at = static_cast<uint32_t>(f.a1);
  for (int i = 0; i < CALLERS; i++) {         // the registers of all callers lie in the stack now
    me.from[i] = from;
    words = readable(at - 16);
    if (!words) return;
    from = words[0];
    at = words[1];
  }
}

// ---- in our task ----
// Changes something that the callback uses, while its part of ours stands aside. To wait for it is
// only necessary when Wi-Fi runs on the other core. If it does not come out in a second, its task
// was ended in the middle of a frame: then it never will.
template <class Work> void quietly(Work work) {
  aside = true;
  fence();
  if (inside) {
    mark(Step::ASIDE);
    for (uint32_t ms = 0; inside && ms < ASIDE_MS; ms++) vTaskDelay(1);
    inside = 0;
  }
  work();
  fence();
  aside = false;
}

// What the driver has now is what the old program wants. False: there is no Wi-Fi yet.
bool ask_for_the_old() {
  for (int round = 0; round < ROUNDS; round++) {
    const uint32_t before = turn;
    wifi_promiscuous_filter_t f = {}, c = {};
    if (__real_esp_wifi_get_promiscuous_filter(&f) != ESP_OK ||
        __real_esp_wifi_get_promiscuous_ctrl_filter(&c) != ESP_OK) return false;
    portENTER_CRITICAL(&words);
    const bool still = before == turn;        // else somebody has set it anew in the meantime
    if (still) {
      old_filter = f.filter_mask;
      withheld = lacking(f.filter_mask);
      old_ctrl = c.filter_mask;
    }
    portEXIT_CRITICAL(&words);
    if (still) return true;
  }
  look_soon = true;                           // it is being changed all the time: later
  return true;
}

// Our callback goes into the driver. The filters are asked from the driver itself; nobody can
// ask it for the old callback, that one we know from its registration.
void stand() {
  if (away || (!standing && !ask_for_the_old())) return;
  if (__real_esp_wifi_set_promiscuous_rx_cb(on_frame) == ESP_OK) standing = true;
}

// One second after `off`: frames that we asked for have left the driver's queue, so the old
// callback can stand there itself again.
void stand_down() {
  for (int round = 0; round < ROUNDS; round++) {
    const uint32_t before = turn;
    if (on || away) return;
    mark(Step::DRIVER, 0);
    __real_esp_wifi_set_promiscuous_rx_cb(old_cb);
    if (before == turn) { standing = false; return; }
  }                                           // else tried again with the next turn
}

// ---------------------------------------------------------------- the fuse
// Survives a restart, not a power cut. A note is made before we switch on and wiped out when we
// switch off. A start after a crash that finds the note counts against us: after one no wave
// data, after two no `on`, until the board has run for an hour.
enum : uint32_t { NOTHING_ON = 0, LISTENING = 1, WAVES_TOO = 2 };
struct Fuse { uint32_t note, strikes, sum; };
RTC_NOINIT_ATTR Fuse fuse;

uint32_t fuse_sum() { return ~((fuse.note * 2654435761u) ^ (fuse.strikes * 40503u) ^ 0x47554152u); }
// Waves are refused for a while after a crash.
bool resting() { return fuse.strikes && uptime() < rest_after(fuse.strikes); }
__attribute__((noinline)) void note(uint32_t what) {
  fuse.note = what;
  fuse.sum = fuse_sum();
}

const char* boot = "other";
uint32_t reset;                               // the chip's own number for it
bool trial;                                   // a new program that the kit has not accepted yet

bool on_trial() {
  // Without that block nobody can be on trial, and the system would print an error text.
  if (!esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_OTA, nullptr))
    return false;
  esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
  return esp_ota_get_state_partition(esp_ota_get_running_partition(), &state) == ESP_OK &&
         state == ESP_OTA_IMG_PENDING_VERIFY;
}

void begin() {
  const esp_reset_reason_t why = esp_reset_reason();
  bool crash = false;
  switch (why) {
    case ESP_RST_POWERON: boot = "power"; break;
    case ESP_RST_SW: boot = "soft"; break;
    case ESP_RST_PANIC: boot = "crash"; crash = true; break;
    case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT:
      boot = "watchdog"; crash = true; break;
    case ESP_RST_BROWNOUT: boot = "brownout"; break;
    default: break;
  }
  if (why == ESP_RST_POWERON || fuse.sum != fuse_sum() || fuse.strikes > 100) fuse.strikes = 0;
  else if (crash && fuse.note != NOTHING_ON) fuse.strikes++;
  note(NOTHING_ON);
  trial = on_trial();

  reset = static_cast<uint32_t>(esp_rom_get_reset_reason(0));
  if (why == ESP_RST_POWERON || trace.sure != TRACE_SURE) {
    memset(&trace, 0, sizeof(trace));
    trace.sure = TRACE_SURE;
  } else if (why != ESP_RST_SW) {
    told = &trace.life[trace.turn & 1];
  }
  trace.turn = trace.turn + 1;
  life = &trace.life[trace.turn & 1];
  memset(life, 0, sizeof(*life));
}

// ---------------------------------------------------------------- wave data
// The old program comes first here too: from its first own call on we never touch them again.
volatile bool their_waves;                    // the old program uses wave data itself
volatile bool waves_set;                      // ours are switched on in the driver
bool waves_possible = true;                   // the driver was started with them
// Only the training field that every fast frame has, whatever else it carries. These settings go
// into the chip's receiver itself, so afterwards it gets back the ones it starts with (as the
// system's header names them). `dump_ack_en` is the same switch in the chip as the one of the
// filter for control frames and would undo it: so the filters are always set after this.
const wifi_csi_config_t OUR_CONFIG = {.lltf_en = true, .htltf_en = false, .stbc_htltf2_en = false,
                                      .ltf_merge_en = false, .channel_filter_en = false,
                                      .manu_scale = false, .shift = 0, .dump_ack_en = false};
const wifi_csi_config_t FIRST_CONFIG = {.lltf_en = true, .htltf_en = true, .stbc_htltf2_en = true,
                                        .ltf_merge_en = true, .channel_filter_en = true,
                                        .manu_scale = false, .shift = 0, .dump_ack_en = false};

// Our look at each block goes into that table, or the library's own function back. It is one word,
// written in one piece: whichever of the two the Wi-Fi task finds there, it is right. Nothing is done
// where neither of them stands. The library makes the table when Wi-Fi begins and gives its memory back
// when it ends. Whoever ends it says so first, under the same lock: then it is hands off.
constexpr uint32_t TAKES = 125;               // the place in the table that `pp_wdev_funcs` shows
volatile bool watching;                       // ours stands there
void watch_the_blocks(bool yes) {
  const uint32_t theirs = reinterpret_cast<uintptr_t>(wDev_ProcessRxSucData);
  const uint32_t ours = reinterpret_cast<uintptr_t>(before_it_is_taken);
  if (!theirs) return;                        // no such library
  portENTER_CRITICAL(&words);
  const uint32_t table = Memory::at(reinterpret_cast<uintptr_t>(&pp_wdev_funcs));
  if (!away) {
    watching = false;
    if (Handed::is_memory(table)) {           // else there is no Wi-Fi
      const uint32_t place = table + 4 * TAKES;
      if (Memory::at(place) == (yes ? theirs : ours)) Memory::put(place, yes ? ours : theirs);
      watching = Memory::at(place) == ours;
    }
  }
  portEXIT_CRITICAL(&words);
}

void waves_out() {
  if (!waves_set) return;
  waves_set = false;
  mark(Step::WAVES_OFF);
  __real_esp_wifi_set_csi(false);
  __real_esp_wifi_set_csi_rx_cb(nullptr, nullptr);
  __real_esp_wifi_set_csi_config(&FIRST_CONFIG);
}
void their_turn() {                           // in the old program's task
  if (their_waves) return;
  their_waves = true;
  waves_out();
  wake();
}
void waves_in() {
  if (waves_set || their_waves || away) return;
  mark(Step::WAVES_ON);
  // This one first: without wave data in the driver it says so quietly, set_csi would print.
  esp_err_t r = __real_esp_wifi_set_csi_config(&OUR_CONFIG);
  if (r == ESP_FAIL) waves_possible = false;
  if (r != ESP_OK) return;                    // no Wi-Fi yet: tried again with the next check
  waves_set = true;
  watch_the_blocks(true);                     // before the first wave, and until we are off: frames
                                              // with a wave may still wait when the waves have ended
  if (__real_esp_wifi_set_csi_rx_cb(on_wave, nullptr) != ESP_OK ||
      __real_esp_wifi_set_csi(true) != ESP_OK) waves_out();
}
// Two may want them: `guard motion on` those of one access point, `guard waves on` everybody's.
bool waves_wanted() { return room->radio.wave_on || room->radio.crowd; }

// Whoever ends one of the two calls this. The filters are the caller's work.
void waves_ended() {
  if (waves_wanted()) return;
  waves = false;
  changed();
  if (!their_waves) waves_out();
  if (fuse.note == WAVES_TOO) note(LISTENING);
}
void end_motion() {
  quietly([] { room->radio.wave_on = 0; });
  waves_ended();
}

Hall* hall;                                   // the waves of everybody, while they are asked for
uint32_t hall_ms;                             // when they were asked for last

bool open_hall(uint32_t now) {
  const uint32_t free = heap_caps_get_free_size(INSIDE_8BIT);
  int many = PORTIONS + 1;
  while (!hall && --many) {
    const uint32_t size = sizeof(Hall) + static_cast<uint32_t>(many) * PORTION;
    if (free >= FREE_TO_KEEP + size)
      hall = static_cast<Hall*>(heap_caps_malloc(size, INSIDE_8BIT));
  }
  if (!hall) return false;
  Sample* raws = reinterpret_cast<Sample*>(hall + 1);
  hall->crowd.begin(now);
  hall->all.begin(&hall->crowd, reinterpret_cast<Shape*>(raws + many * RAWS_EACH),
                  many * SHAPES_EACH, raws, many * RAWS_EACH, now);
  room->talk.all = &hall->all;
  quietly([] { room->radio.crowd = &hall->crowd; });
  return true;
}
void end_hall() {
  if (!hall) return;
  quietly([] { room->radio.crowd = nullptr; });
  room->talk.all = nullptr;
  heap_caps_free(hall);
  hall = nullptr;
  waves_ended();
}
void end_waves() {
  end_hall();
  end_motion();
}

// ---------------------------------------------------------------- the warmth of the chip
// The sensor exists once, and Wi-Fi uses it as well. So its power comes from the system, which
// counts the users, and its words are only touched under the system's own lock. The driver for this
// sensor is never touched: an old program that installs it for itself would find it taken.
//
// Nor is the system's own reading: it waits for the sensor's "ready" with every interrupt of this
// core switched off, and if the sensor never says it, for ever. Here it is asked, our task sleeps,
// and looks again. If nothing comes there is no temperature, and nobody was held up.
int warmth = NO_TEMP;
constexpr int LOOKS = 5;                      // with 2 ms between them
constexpr uint32_t LOCK_CYCLES = 240 * 100;   // so long at most we wait for the system's lock

int ask_the_sensor() {                        // its number, -1: it said none
  bool asked = false;
  for (int look = 0; look <= LOOKS; look++) {
    if (look) vTaskDelay(2);
    if (portTRY_ENTER_CRITICAL(&rtc_spinlock, LOCK_CYCLES) != pdPASS) continue;
    decltype(SENS.sar_tctrl) s;
    s.val = SENS.sar_tctrl.val;
    // If the chip has slept in between, the sensor is off. If the wish is gone, somebody else has
    // just read it: then its number is as new as ours would be.
    const bool off = !s.tsens_power_up, done = asked && (s.tsens_ready || !s.tsens_dump_out);
    if (!off) {
      s.tsens_dump_out = !done && look < LOOKS;
      SENS.sar_tctrl.val = s.val;
      asked = true;
    }
    s.val = SENS.sar_tctrl.val;
    portEXIT_CRITICAL(&rtc_spinlock);
    if (done && !off) return static_cast<int>(s.tsens_out);
    if (off) break;
  }
  return -1;
}

// At most once in five seconds, and only in our task. A sensor that nobody used needs 0.2 ms after
// it was switched on. Not in the first five seconds: then the old program starts, and Wi-Fi
// measures things of its own.
void feel(uint32_t now) {
  static bool ever;
  static uint32_t felt_ms, known_ms;
  static int known = NO_TEMP, range;          // what the sensor said last, without the correction
  static float correction;                    // of the factory, in tenths of a degree
  if (ever ? now - felt_ms < CHECK_MS : uptime() < CHECK_MS) return;
  // Without one (an old chip) it stays 0, as the system's own driver does it.
  if (!ever) esp_efuse_rtc_calib_get_tsens_val(&correction);
  ever = true;
  felt_ms = now;
  mark(Step::WARMTH);
  temperature_sensor_power_acquire();
  vTaskDelay(2);
  const int value = ask_the_sensor();
  temperature_sensor_power_release();
  warmth = NO_TEMP;
  if (value < 0) return;
  if (now - known_ms > 12 * CHECK_MS) known = NO_TEMP;
  known = sensor_degrees(static_cast<uint32_t>(value), known, range);
  known_ms = now;
  warmth = chip_degrees(known, static_cast<int>(correction));
}

// ---------------------------------------------------------------- what the Pi asks for
const char* refused;                          // why the last wish was not granted
uint32_t seen_before, lost_before;            // what the tables had counted when they were cleared
uint32_t last_command, track_began, off_ms, check_ms, memory_ms, ask_ms, channel_ms;
uint32_t status_ms, status_wait, late, idle_at, idle_was;
uint16_t empty_proofs;
bool answer_status = true, answer_no_proof, hearing;
uint8_t channel;

// What the next status says of our time and of the idle one counts from here on.
void begin_report() {
  watch.slow_from = SLOW_US * esp_rom_get_cpu_ticks_per_us();
  watch.turn = watch.turn + 1;
  idle_at = static_cast<uint32_t>(esp_timer_get_time());
  idle_was = ulTaskGetIdleRunTimeCounterForCore(0);
}

void switch_on(uint32_t now) {
  refused = nullptr;
  if (told_off) { told_off = false; told = &trace.life[(trace.turn - 1) & 1]; }   // now the Pi listens
  if (fuse.strikes >= 4) { refused = "crashed"; return; }        // until it has run for an hour
  if (!room) {
    if (heap_caps_get_free_size(INSIDE_8BIT) >= FREE_TO_START &&
        heap_caps_get_largest_free_block(INSIDE_8BIT) >= PIECE_TO_START)
      room = static_cast<Room*>(heap_caps_calloc(1, sizeof(Room), INSIDE_8BIT));
    if (!room) { refused = "memory"; return; }
    room->talk.proofs.id = empty_proofs;
  }
  if (!on) {
    quietly([] {
      seen_before += room->radio.c.seen - room->radio.c.shed;
      lost_before += room->radio.c.shed;
      room->radio.clear(esp_random());
    });
    room->talk.begin(room->radio, now);
    note(LISTENING);
    narrow = 0;
    waves = false;
    hearing = false;
    channel = 0;
    check_ms = now;
    ask_ms = now - SILENT_MS;
    channel_ms = now - CHECK_MS;
    begin_report();
    at_once([] { on = true; });
    stand();
  } else {
    end_narrow(ASKED);
  }
  if (standing) set_filters();
}

void switch_off(uint32_t now) {
  if (!on) return;
  end_waves();
  at_once([] { on = false; });
  quietly([] { room->radio.follow.on = 0; });
  room->talk.end();
  if (standing && !away) {
    set_filters();
    // Frames taken with the wide filter may still wait in the driver's queue. The filter call
    // waits in the same queue, so when a second one returns they are gone.
    const wifi_promiscuous_filter_t f = {old_filter};
    __real_esp_wifi_set_promiscuous_filter(&f);
  }
  off_ms = now;
  note(NOTHING_ON);
}

void begin_waves() {
  note(WAVES_TOO);
  waves = true;
  changed();
  waves_in();
  if (!waves_possible) end_waves();
  if (standing) set_filters();
}

void obey(const Command& c, uint32_t now) {
  last_command = now;
  mark(Step::COMMAND, static_cast<uint32_t>(c.verb));
  tell_speed = c.verb == Verb::FAST || c.verb == Verb::SLOW;
  answer_status = c.verb != Verb::PROOF && !tell_speed;
  switch (c.verb) {
    case Verb::ON: switch_on(now); break;
    case Verb::OFF: switch_off(now); refused = nullptr; break;
    case Verb::NARROW: if (on) { set_narrow(ASKED); if (standing) set_filters(); } break;
    case Verb::PROOF:
      if (on) room->talk.prove(room->radio, now, uptime()); else answer_no_proof = true;
      break;
    case Verb::TRACK: {
      if (!on || !c.named) break;
      track_began = now;
      Follow& follow = room->radio.follow;
      if (follow.on && same(follow.mac, c.mac)) break;        // the same again: only for longer
      quietly([&] { memcpy(follow.mac, c.mac, 6); follow.n = 0; follow.on = 1; });
      room->talk.follow(room->radio, now);
      break;
    }
    case Verb::TRACK_OFF: if (on) quietly([] { room->radio.follow.on = 0; }); break;
    case Verb::OWN: if (on && c.named) quietly([&] { room->radio.name_own(c.mac); }); break;
    case Verb::MOTION: {
      if (!on || !c.named || their_waves || !waves_possible) break;
      refused = resting() ? "crashed" : nullptr;
      if (refused) break;
      Radio& radio = room->radio;
      if (radio.wave_on && same(radio.wave_from, c.mac)) break;
      quietly([&] { memcpy(radio.wave_from, c.mac, 6); radio.wave_on = 1; });
      room->talk.waves(radio, now);
      begin_waves();
      break;
    }
    case Verb::MOTION_OFF:
      refused = nullptr;
      if (on && room->radio.wave_on) { end_motion(); if (standing) set_filters(); }
      break;
    case Verb::WAVES:
      if (!on || their_waves || !waves_possible) break;
      refused = resting() ? "crashed" : nullptr;
      if (refused) break;
      hall_ms = now;
      if (hall) { hall->all.loudest = c.loudest; break; }   // only for longer
      if (!open_hall(now)) { refused = "memory"; break; }
      hall->all.loudest = c.loudest;
      begin_waves();
      break;
    case Verb::WAVES_OFF:
      refused = nullptr;
      if (hall) { end_hall(); if (standing) set_filters(); }
      break;
    case Verb::BEAM: if (hall) hall->all.aim(c.line, c.many, now); break;
    case Verb::QUICK: if (on) room->talk.quick(room->radio, now); break;
    case Verb::FAST: if (on) ask_for_fast(now); break;
    case Verb::SLOW: fast_ms = now - FAST_MS; break;          // look_after_the_speed() does it
    case Verb::KEEP:
      if (trial && __real_esp_ota_mark_app_valid_cancel_rollback() == ESP_OK) trial = false;
      break;
    case Verb::STATUS: case Verb::NONE: break;
  }
}

// Do we hear at all, and on which channel? While frames come they tell it themselves.
void ask_the_driver(uint32_t now) {
  Radio& radio = room->radio;
  if (standing && radio.c.seen && since(now, radio.at_ms) < SILENT_MS) {
    hearing = true;
    channel = radio.ch;
    ask_ms = now;
    return;
  }
  if (now - ask_ms < SILENT_MS) return;
  ask_ms = now;
  mark(Step::DRIVER, 2);
  bool listens = false;
  hearing = standing && !away && esp_wifi_get_promiscuous(&listens) == ESP_OK && listens;
  if (hearing && now - channel_ms >= CHECK_MS) {              // silence, or an empty channel?
    channel_ms = now;
    uint8_t first = 0;
    wifi_second_chan_t second;
    if (esp_wifi_get_channel(&first, &second) == ESP_OK && first <= 14) channel = first;
  }
}

// Is our callback, is our filter still there? After a new start of Wi-Fi both are gone.
void look_after_the_driver(uint32_t now) {
  if (away || (!look_soon && now - check_ms < CHECK_MS)) return;
  look_soon = false;
  check_ms = now;
  mark(Step::DRIVER, 1);
  if (standing) {
    const uint32_t before = turn;
    wifi_promiscuous_filter_t f = {};
    if (__real_esp_wifi_get_promiscuous_filter(&f) != ESP_OK) return;
    const bool other = f.filter_mask != filter_now();
    if (telling || before != turn) { look_soon = true; return; }      // just being changed
    if (other) ask_for_the_old();
    else if (waves_set || !waves_wanted()) return;            // all as it should be
  }
  stand();
  if (waves_wanted()) waves_in();
  if (standing) set_filters();
}

void look_after_the_memory(uint32_t now) {
  if (now - memory_ms < MEMORY_CHECK_MS) return;
  memory_ms = now;
  const uint32_t free = heap_caps_get_free_size(INSIDE_8BIT);
  if (!(narrow & MEMORY) && free < FREE_LOW) set_narrow(MEMORY);
  else if (narrow & MEMORY && free > FREE_AGAIN) end_narrow(MEMORY);
  else return;
  if (standing) set_filters();
}

// The memory for the waves of everybody goes back when nobody asks for them any more, and at once
// when the old program needs it itself.
void look_after_the_hall(uint32_t now) {
  if (!hall) return;
  const bool scarce = heap_caps_get_free_size(INSIDE_8BIT) < FREE_TO_KEEP;
  if (!scarce && now - hall_ms < WAVES_MS) return;
  end_hall();
  if (scarce) refused = "memory";
  if (standing) set_filters();
}

void look_after_the_flood(uint32_t now) {
  static bool known;
  if (narrow & FLOOD && since(now, flood_ms) >= FLOOD_REST_MS) end_narrow(FLOOD);
  const bool flood = narrow & FLOOD;
  if (flood != known && standing) set_filters();              // the callback has set only one
  known = flood;
}

// Data frames only now and then while waves are measured.
void look_after_the_data(uint32_t now) {
  static uint32_t began;
  static bool were;
  if (waves && !were) began = now;
  were = waves;
  const bool now_too = !waves || learns(now - began);
  if (now_too == learning) return;
  at_once([=] { learning = now_too; });
  if (standing) set_filters();
}

// Everything that has to happen without a command.
void housekeeping(uint32_t now) {
  if (fuse.strikes && uptime() >= HOUR_MS) { fuse.strikes = 0; note(fuse.note); }
  if (!on) {
    if (now - off_ms < TAIL_MS) return;
    if (standing) stand_down();
    if (watching) watch_the_blocks(false);
    return;
  }
  if (waves_set) watch_the_blocks(true);      // Wi-Fi may have begun anew, with a new table
  if (now - last_command >= LEASE_MS) { switch_off(now); return; }  // a Pi that does not know us
  Radio& radio = room->radio;
  if (radio.follow.on && now - track_began >= TRACK_ENDS_MS)
    quietly([] { room->radio.follow.on = 0; });
  if (waves_wanted() && (their_waves || !waves_possible)) {
    end_waves();
    if (standing) set_filters();
  }
  look_after_the_hall(now);
  look_after_the_data(now);
  look_after_the_flood(now);
  look_after_the_memory(now);
  look_after_the_driver(now);
  ask_the_driver(now);
  if (radio.wave_on) room->talk.moving.gather(radio);
  take_waves();
  feel(now);
  room->talk.temp = warmth;
  room->talk.listen(radio, now, hearing, channel, complete(filter_now(), ctrl_now()));
}

// ---------------------------------------------------------------- what is said
uint32_t looks() {                            // changes when something changed by itself
  const bool motion = on && room->radio.wave_on && waves_set;
  return (on ? 1u : 0u) | (motion ? 2u : 0u) | (wide() ? 4u : 0u) | (trial ? 8u : 0u) |
         (on && hearing ? 16u : 0u) | (on && room->radio.follow.on ? 32u : 0u) |
         (their_waves || !waves_possible || resting() ? 64u : 0u) |
         (hall && waves_set ? 128u : 0u) | narrow << 8;
}
uint32_t looked;                              // ... when the last status went out
uint32_t blocks_told, blocks_ms;              // what the last line about the blocks knew, and when

bool status_due(uint32_t now) {
  const uint32_t age = now - status_ms;
  return age >= status_wait || (age >= 1000 && looks() != looked);
}

int build_status(uint32_t now) {
  feel(now);
  Status s = {};
  s.temp = warmth;
  s.on = on;
  s.trial = trial;
  s.up = uptime();
  s.csi = !their_waves && waves_possible && !resting();
  if (resting()) s.rest = static_cast<uint32_t>((rest_after(fuse.strikes) - uptime()) / 1000) + 1;
  s.wide = wide() && withheld;
  s.seen = seen_before + (room ? room->radio.c.seen - room->radio.c.shed : 0);
  s.lost = lost_before + (room ? room->radio.c.shed : 0);
  s.late = late;
  s.free = heap_caps_get_free_size(INSIDE_8BIT);
  s.stack = uxTaskGetStackHighWaterMark(nullptr);
  s.boot = boot;
  s.handed = &handed;
  s.idle = -1;
  s.why = refused;
  if (on) {
    const Radio& radio = room->radio;
    s.motion = radio.wave_on && waves_set;
    s.waves = hall && waves_set;
    s.ch = hearing ? channel : 0;
    s.track = radio.follow.on ? radio.follow.mac : nullptr;
    s.took = watch.since_report();
    s.cycles = esp_rom_get_cpu_ticks_per_us();
    const uint32_t passed = static_cast<uint32_t>(esp_timer_get_time()) - idle_at;
    const uint32_t idle = ulTaskGetIdleRunTimeCounterForCore(0) - idle_was;
    if (passed >= 100000) s.idle = idle >= passed ? 100 : static_cast<int>(idle / (passed / 100));
    if (!s.why)
      s.why = narrow & FLOOD ? "flood" : narrow & MEMORY ? "memory" : hearing ? nullptr : "deaf";
  }
  return write_status(line, s);
}

void status_told(uint32_t now, uint32_t as_it_was) {
  status_ms = now;
  status_wait = STATUS_MS;
  looked = as_it_was;
  begin_report();
}

// Says at most one line. Returns how long our task may sleep.
uint32_t speak(uint32_t now) {
  // While everybody's waves come some hundred samples a second want to be taken over. And they may
  // go out soon after the old program has become silent.
  const bool still = calm(now), waves_go = hall && fast && sure;
  const uint32_t longest_sleep = !on ? 1000 : waves_go && !still ? CALM_MS : hall ? 10 : 50;
  if (!port.ready()) return on ? 50 : SETTLED_MS;             // no line to talk on yet
  uint32_t wait = pace.wait(now);
  Say extra = Say::NOTHING;                   // the faster line may have room for another one
  if (on) {
    room->talk.quick_line = fast && sure;
    room->talk.calm = still;
  }
  if (wait && waves_go) {
    const uint32_t gap = pace.wait(now, true);
    if (gap) wait = gap;
    else if ((extra = room->talk.extra(room->radio, now)) != Say::NOTHING) wait = 0;
  }
  if (wait) return wait < longest_sleep ? wait : longest_sleep;

  enum { NO, SPEED, STATUS_LINE, EMPTY_PROOF, TRACE, BLOCKS, TALK } what = NO;
  int n = 0;
  if (extra != Say::NOTHING) {
    n = room->talk.next(room->radio, now, uptime(), false, line, extra);
    what = TALK;
  } else if (tell_speed) {
    what = SPEED;
    n = write_speed(line, fast ? FAST_BAUD : USUAL_BAUD, uptime());
  } else if (answer_status) {
    what = STATUS_LINE;
  } else if (answer_no_proof) {
    what = EMPTY_PROOF;
    n = write_no_proof(line, static_cast<uint16_t>(empty_proofs + 1), uptime());
  } else if (told && status_wait) {           // behind the first status, which says that we are here
    what = TRACE;
    const uint32_t slow = esp_clk_slowclk_cal_get();          // microseconds, 19 binary places
    n = write_trace(line, *told, boot, reset, slow ? 524288000u / slow : 0, uptime());
  } else if (blocks.news() != blocks_told && (!blocks_told || now - blocks_ms >= BLOCKS_MS)) {
    what = BLOCKS;                            // the first one at once, then twice a minute at most
    blocks_ms = now;
    blocks_told = blocks.news();
    n = write_blocks(line, blocks, uptime());
  } else if (on) {
    n = room->talk.next(room->radio, now, uptime(), status_due(now), line);
    what = room->talk.what == Say::NOTHING ? NO
         : room->talk.what == Say::STATUS ? STATUS_LINE : TALK;
  } else if (status_due(now)) {
    what = STATUS_LINE;
  }
  const uint32_t as_it_was = looks();
  if (what == STATUS_LINE) n = build_status(now);
  if (what == NO) {
    if (on) return room->talk.rest(now, longest_sleep);
    // Off: until the next status, or until the old callback goes back to its place.
    const uint32_t age = now - status_ms, rest = age < status_wait ? status_wait - age : 1;
    return (standing || watching) && rest > TAIL_MS ? TAIL_MS : rest;
  }

  const bool talks = what == TALK;
  const bool out = n > 0 && say(port, pace, line, n,
                                talks ? Talk::patience(room->talk.what) : PATIENCE_MS,
                                talks && room->talk.is_extra(),
                                talks && room->talk.what == Say::RAW);
  if (!out && !(talks && Talk::may_be_left_out(room->talk.what))) late++;
  switch (what) {
    case STATUS_LINE:
      answer_status = false;
      if (out) status_told(now, as_it_was);
      else { status_ms = now; status_wait = CHECK_MS; }       // soon again
      break;
    case SPEED: tell_speed = false; break;
    case EMPTY_PROOF:
      answer_no_proof = false;
      empty_proofs = static_cast<uint16_t>(empty_proofs + 1);
      if (room) room->talk.proofs.id = empty_proofs;
      break;
    case TALK:
      if (out) room->talk.went(room->radio, now, complete(filter_now(), ctrl_now()));
      else room->talk.failed(room->radio, now);
      if (room->talk.what == Say::PROOF) empty_proofs = room->talk.proofs.id;
      break;
    case TRACE:                               // told again with the first `guard on`
      if (out) { told = nullptr; told_off = !told_twice; told_twice = true; }
      break;
    case BLOCKS: case NO: break;              // what did not go out is told with the next one
  }
  mark(Step::SLEEPS);
  vTaskDelay(1);
  return 1;
}

void run(void*) {
  begin();
  for (;;) {
    if (!tell_speed && !answer_status && !answer_no_proof && !(on && room->talk.answering())) {
      char text[COMMAND_LONGEST + 1];         // one command after the other, each is answered
      portENTER_CRITICAL(&ear_lock);
      const int n = ear.next(text);
      portEXIT_CRITICAL(&ear_lock);
      if (n >= 0) obey(read_command(text, n), ticks());
    }
    housekeeping(ticks());
    look_after_the_speed(ticks());
    const uint32_t sleep = speak(ticks());
    mark(Step::SLEEPS);
    ulTaskNotifyTake(pdTRUE, sleep ? sleep : 1);
  }
}

}  // namespace

// ================================================================ the joints
extern "C" {

// The start. Our task comes after everything that the real one does; it does not matter whether
// setup() ever returns, because that runs in a task of its own.
void __wrap_app_main(void) {
  lock = xSemaphoreCreateMutexStatic(&lock_room);
  __real_app_main();
  task = xTaskCreateStaticPinnedToCore(run, "guard", STACK, nullptr, 1, stack, &task_room, 0);
}

int __wrap_uart_write_bytes(uart_port_t uart, const void* from, size_t n) {
  if (uart != UART_NUM_0) return __real_uart_write_bytes(uart, from, n);
  enter();
  const int r = __real_uart_write_bytes(uart, from, n);
  leave(from, r);
  return r;
}
int __wrap_uart_write_bytes_with_break(uart_port_t uart, const void* from, size_t n, int brk) {
  if (uart != UART_NUM_0) return __real_uart_write_bytes_with_break(uart, from, n, brk);
  enter();
  const int r = __real_uart_write_bytes_with_break(uart, from, n, brk);
  leave(from, r);
  return r;
}
int __wrap_uart_tx_chars(uart_port_t uart, const char* from, uint32_t n) {
  if (uart != UART_NUM_0) return __real_uart_tx_chars(uart, from, n);
  enter();
  const int r = __real_uart_tx_chars(uart, from, n);
  leave(from, r);
  return r;
}
esp_err_t __wrap_uart_driver_delete(uart_port_t uart) {
  if (uart != UART_NUM_0) return __real_uart_driver_delete(uart);
  enter(END_WAITS_MS);                        // else a line of ours writes into freed memory
  const esp_err_t r = __real_uart_driver_delete(uart);
  driver_known = false;
  leave();
  return r;
}
esp_err_t __wrap_esp_vfs_register_fs(const char* path, const esp_vfs_fs_ops_t* ops, int flags,
                                     void* ctx) {
  if (!path || !ops || strcmp(path, "/dev/uart") || (flags & ESP_VFS_FLAG_CONTEXT_PTR) ||
      !ops->write || ops->write == file_write)
    return __real_esp_vfs_register_fs(path, ops, flags, ctx);
  ssize_t (*const ours)(int, const void*, size_t) = file_write;
  files_write = ops->write;
  memcpy(files, ops, sizeof(files));
  memcpy(files + offsetof(esp_vfs_fs_ops_t, write), &ours, sizeof(ours));
  return __real_esp_vfs_register_fs(path, reinterpret_cast<const esp_vfs_fs_ops_t*>(files), flags,
                                    ctx);
}
int __wrap_uart_read_bytes(uart_port_t uart, void* to, uint32_t n, TickType_t wait) {
  const int r = __real_uart_read_bytes(uart, to, n, wait);
  if (uart == UART_NUM_0 && r > 0) read_along(static_cast<const uint8_t*>(to), r);
  return r;
}

esp_err_t __wrap_esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) {
  const wifi_promiscuous_cb_t before = old_cb;
  old_cb = cb;
  begin_telling();
  esp_err_t r;
  bool ours, still;
  int rounds = 0;
  do {
    const uint32_t then = turn;
    ours = on && !away;
    if (ours && !standing) ask_for_the_old(); // Wi-Fi was started anew: so was its filter
    r = __real_esp_wifi_set_promiscuous_rx_cb(ours ? on_frame : cb);
    portENTER_CRITICAL(&words);
    still = then == turn || ++rounds == ROUNDS;               // else we were switched on or off
    if (still && r == ESP_OK) standing = ours;
    portEXIT_CRITICAL(&words);
  } while (!still);
  end_telling();
  if (r != ESP_OK) old_cb = before;
  else if (ours) { look_soon = true; wake(); }                // our filter: from our own task
  return r;
}
esp_err_t __wrap_esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t* f) {
  if (!f || !standing) {
    const esp_err_t r = __real_esp_wifi_set_promiscuous_filter(f);
    if (r == ESP_OK) {
      remember_filter(f->filter_mask);
      if (standing) set_filters();            // we came in between
    }
    return r;
  }
  const uint32_t before = old_filter;
  begin_telling();
  remember_filter(f->filter_mask);
  const esp_err_t r = set_filters();
  if (r != ESP_OK) remember_filter(before);
  end_telling();
  return r;
}
esp_err_t __wrap_esp_wifi_set_promiscuous_ctrl_filter(const wifi_promiscuous_filter_t* f) {
  if (!f || !standing) {
    const esp_err_t r = __real_esp_wifi_set_promiscuous_ctrl_filter(f);
    if (r == ESP_OK) {
      remember_ctrl(f->filter_mask);
      if (standing) set_filters();
    }
    return r;
  }
  const uint32_t before = old_ctrl;
  begin_telling();
  remember_ctrl(f->filter_mask);
  const esp_err_t r = set_filters(true);
  if (r != ESP_OK) remember_ctrl(before);
  end_telling();
  return r;
}
esp_err_t __wrap_esp_wifi_get_promiscuous_filter(wifi_promiscuous_filter_t* f) {
  const esp_err_t r = __real_esp_wifi_get_promiscuous_filter(f);
  if (standing && r == ESP_OK) f->filter_mask = old_filter;
  return r;
}
esp_err_t __wrap_esp_wifi_get_promiscuous_ctrl_filter(wifi_promiscuous_filter_t* f) {
  const esp_err_t r = __real_esp_wifi_get_promiscuous_ctrl_filter(f);
  if (standing && r == ESP_OK) f->filter_mask = old_ctrl;
  return r;
}
// The driver goes, and our callback with it. We come back when the old program registers its own
// again, or with the next check. If the driver refuses, everything stays as it was.
esp_err_t __wrap_esp_wifi_deinit(void) {
  if (!standing && !waves_set && !watching) {
    const esp_err_t r = __real_esp_wifi_deinit();
    if (r == ESP_OK) old_cb = nullptr;
    return r;
  }
  away = true;
  changed();
  set_filters();                              // back to its own, should the driver keep them
  const esp_err_t r = __real_esp_wifi_deinit();
  if (r == ESP_OK) {
    standing = false;
    waves_set = false;
    old_cb = nullptr;
  }
  away = false;
  changed();
  if (r != ESP_OK) set_filters();
  return r;
}

esp_err_t __wrap_esp_wifi_set_csi_rx_cb(wifi_csi_cb_t cb, void* ctx) {
  their_turn();
  return __real_esp_wifi_set_csi_rx_cb(cb, ctx);
}
esp_err_t __wrap_esp_wifi_set_csi_config(const wifi_csi_config_t* config) {
  their_turn();
  return __real_esp_wifi_set_csi_config(config);
}
esp_err_t __wrap_esp_wifi_set_csi(bool yes) {
  their_turn();
  return __real_esp_wifi_set_csi(yes);
}

// Whoever says "this new program is good" (the system does at every start) says it too early:
// that is for the kit to decide, with `guard keep`. Until then any restart brings the old
// program back. Not on trial: straight through.
esp_err_t __wrap_esp_ota_mark_app_valid_cancel_rollback(void) {
  return on_trial() ? ESP_OK : __real_esp_ota_mark_app_valid_cancel_rollback();
}

// Wi-Fi's interrupt, once for each received frame (struct Handed).
GUARD_FAST void __wrap_lmacProcessRxSucData(void) {
  handed.look<Memory>(reinterpret_cast<uintptr_t>(&pp_wdev_funcs));
  __real_lmacProcessRxSucData();
}

// The system gives up: a fault that nobody handles, and everything that comes as an alarm (no
// interrupt was heard for 0.3 s, the flash was used while it was off). It goes on as always.
GUARD_FAST void __wrap_xt_unhandled_exception(void* frame) {
  fell(frame, FAULT);
  fence();
  __real_xt_unhandled_exception(frame);
}
GUARD_FAST void __wrap_panicHandler(void* frame) {
  fell(frame, ALARM);
  fence();
  __real_panicHandler(frame);
}

}  // extern "C"
