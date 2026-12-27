// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// A stand-in for a firmware that nobody of us has seen: only its known outside (a console, a
// heartbeat, detections, long answers, Wi-Fi listening). Everything it says comes from
// counters, never from a clock, an address or a memory number, so two builds must say the same
// byte for byte, and the bench can compute the text itself. The only exceptions are lines that
// begin with {"t":"x": they are never compared.
//
// How it reads and writes is chosen by a "scene", a text that the bench writes into an unused
// block of the flash before the start: one program plays all of them.
#include <esp_rom_sys.h>
#include <soc/interrupts.h>
#include <soc/soc.h>
#include <soc/system_reg.h>
#include <Arduino.h>
#include "driver/uart.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_rom_crc.h"
#include "hal/uart_ll.h"
#include "air.h"
#include "radio.h"

namespace {

constexpr uint32_t SCENE_AT = 0x7E0000;

struct Scene {
  bool whole = true;          // whole lines; else two tasks write pieces without a lock
  bool usb = false;           // the same text on the native USB too
  uint32_t beat = 5000, detect = 200, late = 0, leave = 0, holes = 0;
  uint32_t buffer = 0;        // bytes of a sending queue of the driver's own
  char read = 'r';            // how the console reads, see console()
  char voice[4] = "sss";      // how heartbeat, answers and detections write, see Voice
  bool stay = false;          // setup() never returns
  bool deafStart = false;     // no callback is registered at the start
} scene;

// ------------------------------------------------------------------ the ways to write
class Voice : public Print {
 public:
  explicit Voice(char way) : way_(way) {}
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t* b, size_t n) override {
    const uint32_t from = micros();
    out(b, n);
    const uint32_t took = micros() - from;
    if (took > slowest) slowest = took;
    if (scene.usb) Serial.write(b, n);
    return n;
  }
  // The system's own files turn "\n" into "\r\n"; the others send what they are given.
  void end() { print(way_ == 'p' || way_ == 'w' || way_ == 'l' ? "\n" : "\r\n"); flushed(); }
  static uint32_t slowest;
  static volatile uint32_t wrong;     // writes that gave back another number than they were given

 private:
  void flushed() { if (way_ == 'p') fflush(stdout); }
  void out(const uint8_t* b, size_t n) {
    const char* s = reinterpret_cast<const char*>(b);
    switch (way_) {
      case 'u': told(uart_write_bytes(UART_NUM_0, s, n), n); break;
      case 't':                                       // takes what fits and says how much
        while (n) {
          const int k = uart_tx_chars(UART_NUM_0, s, n);
          if (k > 0) { s += k; n -= k; } else delay(1);
        }
        break;
      case 'p': ::printf("%.*s", static_cast<int>(n), s); break;
      case 'w': told(::write(fileno(stdout), s, n), n); break;
      case 'l': esp_log_write(ESP_LOG_ERROR, "stand-in", "%.*s", static_cast<int>(n), s); break;
      default: told(Serial0.write(b, n), n);
    }
  }
  void told(int wrote, size_t n) { if (wrote != static_cast<int>(n)) wrong = wrong + 1; }
  char way_;
};
uint32_t Voice::slowest;
volatile uint32_t Voice::wrong;
Voice *beatOut, *answerOut, *detectOut;

SemaphoreHandle_t lineLock;
void lock() { if (scene.whole) xSemaphoreTake(lineLock, portMAX_DELAY); }
void unlock() { if (scene.whole) xSemaphoreGive(lineLock); }

// ------------------------------------------------------------------ what it says by itself
volatile bool detecting = true;

void detections(void*) {              // a second task on the other core, capitals only
  static const char* const kinds[] = {"DEAUTH_FLOOD_SRC", "BEACON_FLOOD", "EVIL_TWIN",
                                      "BEACON_SSID_SPAM"};
  Voice& out = *detectOut;
  for (uint32_t n = 0;;) {
    vTaskDelay(pdMS_TO_TICKS(scene.detect));
    if (!detecting) continue;
    const uint32_t h = n * 2654435761u;
    lock();
    if (!scene.whole) {               // small pieces: every byte in the mixture shows whose it is
      for (unsigned i = 0; i < 6 + (h >> 16) % 40;) {
        char piece[8]; unsigned k = 0; const unsigned many = 1 + (h + i) % 7;
        while (k < many) piece[k++] = static_cast<char>('A' + (h + i++) % 26);
        out.write(reinterpret_cast<const uint8_t*>(piece), k);
      }
      out.print("\n");
    } else {
      out.print("{\"T\":\"DETECTION\",\"Q\":"); out.print(n, HEX);
      out.print(",\"TYPE\":\""); out.print(kinds[h >> 30]);
      out.print("\",\"MAC\":\"02:00:00:00:");
      out.print(static_cast<unsigned>(16 + (h >> 8) % 200), HEX);
      out.print(":AA\",\"E\":\"");
      for (unsigned i = 0; i < 4 + (h >> 16) % 40; i++)
        out.print(static_cast<char>('A' + (h + i) % 26));
      out.print("\"}"); out.end();
    }
    unlock();
    n++;
  }
}

void heartbeat() {
  static uint32_t n = 0;
  Voice& out = *beatOut;
  lock();
  out.printf("{\"t\":\"heartbeat\",\"mode\":\"monitor\",\"channel\":6,\"uptime_ms\":%lu,",
      (unsigned long)n * 5000);
  out.printf("\"frames_seen\":%lu,\"dropped\":0,", (unsigned long)n * 1234);
  out.print("\"wifi_connected\":false,\"detections_total\":"); out.print(n);
  out.print("}"); out.end();
  unlock();
  n++;
}

// ------------------------------------------------------------------ the console's answers
uint32_t gotBytes, gotCrc;

void sweep(const char* kind, int passes, int modules) {   // about 5.4 KB in some hundred pieces
  Voice& out = *answerOut;
  lock();
  out.printf("{\"t\":\"%s\",\"passes\":%d,\"channels_total\":126,\"dwell_us\":130,", kind, passes);
  out.print("\"mode\":0,\"mode_name\":\"all\",\"modules\":[");
  for (int m = 0; m < modules; m++) {
    out.printf("%s{\"id\":%d,\"name\":\"nrf%d\",\"ok\":true,", m ? "," : "", m, m + 1);
    out.print("\"status\":14,\"active_count\":84,\"hits\":[");
    for (int c = 0; c < 84; c++) {
      out.print(c ? ",{\"ch\":" : "{\"ch\":"); out.print(c);
      out.print(",\"freq\":"); out.print(2400 + c);
      out.print(",\"hits\":"); out.print((c * 7 + passes + m) % (passes + 1)); out.print("}");
    }
    out.print("]}");
  }
  out.print("]}"); out.end();
  unlock();
}

void sums() {                         // what came in, for the bench to compare with what it sent
  while (airBusy()) delay(5);
  delay(100);
  const bool heap = heap_caps_check_integrity_all(true);
  const RadioSums r = radioSums(); const AirTotals a = airTotals();
  Voice& out = *answerOut;
  lock();
  auto put = [&](const char* name, uint32_t n) {
    out.printf("\"%s\":%lu,", name, (unsigned long)n);
  };
  auto crc = [&](const char* name, uint32_t n) {
    out.printf("\"%s\":\"%08lx\",", name, (unsigned long)n);
  };
  out.print("{\"t\":\"sums\",");
  put("rx", gotBytes); crc("rx_crc", gotCrc);
  put("frames", r.frames); crc("frames_crc", r.crc); put("bytes", r.bytes);
  put("frames2", r.frames2); crc("frames2_crc", r.crc2);
  put("played", a.played); put("wrong_writes", Voice::wrong);
  out.printf("\"heap_ok\":%s}", heap ? "true" : "false");
  out.end();
  out.print("{\"t\":\"x\",");
  put("free", esp_get_free_heap_size()); put("least", esp_get_minimum_free_heap_size());
  put("block", heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
  put("write_us", Voice::slowest); put("frame_us", a.slowest_us);
  put("waited", a.waited); put("deaf", a.deaf);
  out.printf("\"waves\":%lu}", (unsigned long)a.waves);
  out.end();
  unlock();
}

void stacks() {                       // how much of its stack each task has never used
  static TaskStatus_t t[24]; uint32_t total;
  const UBaseType_t k = uxTaskGetSystemState(t, 24, &total);
  Voice& out = *answerOut;
  lock();
  for (UBaseType_t i = 0; i < k; i++) {
    out.printf("{\"t\":\"x\",\"task\":\"%s\",\"prio\":%u,\"left\":%lu}", t[i].pcTaskName,
        (unsigned)t[i].uxCurrentPriority, (unsigned long)t[i].usStackHighWaterMark);
    out.end();
  }
  out.print("{\"t\":\"x\",\"task\":\"\"}"); out.end();
  unlock();
}

// The speed of the line, seen from outside once a millisecond: every change, how many bytes were
// still in the chip's queue then, and after how long somebody spoke again (0: nobody has yet). It is
// reckoned from the chip's divider, with the first one as 115200. On a busy Pi this task may look
// late, so a change counts from the look before it; and a look that falls into the middle of a
// change, half old and half new, is taken again.
struct Change { uint32_t ms, baud, left, silent; bool mine; } changes[40];
volatile int changed;
volatile bool myChange;               // the stand-in itself sets the speed now
void speedWatch(void*) {
  auto divider = [] {
    return (UART0.clkdiv.clkdiv << 4 | UART0.clkdiv.clkdiv_frag) * (UART0.clk_conf.sclk_div_num + 1);
  };
  const uint32_t first = divider() * 115200 / 16;
  uint32_t was = 0, is = 0, before = millis();
  for (;; vTaskDelay(1), was = is) {
    uint32_t seen = divider();
    for (uint32_t again; (again = divider()) != seen; seen = again) {}
    is = first / seen * 16;
    const uint32_t left = UART_LL_FIFO_DEF_LEN - uart_ll_get_txfifo_len(&UART0);
    const uint32_t now = millis();
    if (was && is != was && changed < 40) {
      changes[changed] = {before, is, left, 0, myChange};
      changed = changed + 1;
    } else if (changed && left && !changes[changed - 1].silent) {
      changes[changed - 1].silent = now - changes[changed - 1].ms;
    }
    before = now;
  }
}
void speeds() {
  Voice& out = *answerOut;
  lock();
  out.print("{\"t\":\"x\",\"speeds\":[");
  for (int i = 0; i < changed; i++) {
    const Change& c = changes[i];
    out.printf("%s[%lu,%lu,%lu,", i ? "," : "", (unsigned long)c.ms, (unsigned long)c.baud,
        (unsigned long)c.left);
    out.printf("%lu,%d]", (unsigned long)c.silent, c.mine);
  }
  out.printf("],\"clock\":%u}", (unsigned)UART0.clk_conf.sclk_sel); out.end();
  unlock();
}

// The way of a frame in the chip's own code (struct Handed of the addition). "hand N": Wi-Fi begins,
// three frames; the word is overwritten with N; three frames more. Says how many got through.
extern "C" { void lmacProcessRxSucData(void); extern volatile uint32_t pp_wdev_funcs; }
volatile int got_through;
void IRAM_ATTR gets_through(int what, int) { if (what == 25) got_through = got_through + 1; }
int handOn(uint32_t bad) {
  static uint32_t table[8];
  table[1] = reinterpret_cast<uint32_t>(gets_through);
  got_through = 0;
  pp_wdev_funcs = reinterpret_cast<uint32_t>(table);
  for (int k = 0; k < 3; k++) lmacProcessRxSucData();
  pp_wdev_funcs = bad;
  for (int k = 0; k < 3; k++) lmacProcessRxSucData();
  return got_through;
}

void say(const char* kind, const char* name, int number) {
  Voice& out = *answerOut;
  lock();
  out.print("{\"t\":\""); out.print(kind); out.print("\",\"cmd\":\""); out.print(name);
  out.print("\",\"arg\":"); out.print(number); out.print("}"); out.end();
  unlock();
}

uint32_t restUntil;

void answer(char* line) {
  char* w[4] = {}; int n = 0;
  for (char* p = strtok(line, " "); p && n < 4; p = strtok(nullptr, " ")) w[n++] = p;
  if (!n) return;
  Voice& out = *answerOut;
  const String c = w[0];
  const int a = n > 1 ? atoi(w[1]) : 0, b = n > 2 ? atoi(w[2]) : 0;
  if (c == "status") {
    lock();
    out.print("{\"t\":\"status_result\",\"mode\":\"monitor\",\"channel\":6,");
    out.print("\"radios\":\"rest\"}");
    out.end();
    unlock();
  } else if (c == "diag") {
    lock();
    out.print("{\"t\":\"diag_result\",\"ok\":true,");
    out.print("\"modules\":[true,true]}");
    out.end();
    unlock();
  } else if (c == "scan") sweep("scan_result", a ? a : 10, 1);
  else if (c == "search") sweep("search_result", a ? a : 10, 2);
  else if (c == "quiet") { detecting = a == 0; say("ack", "quiet", a); }
  else if (c == "flood") { airFlood(a, b); say("ack", "flood", a); }   // frames while all talks
  else if (c == "play") { airPlay(a); say("ack", "play", a); }
  else if (c == "wait") { while (airBusy()) delay(5); delay(20); say("ack", "wait", a); }
  else if (c == "heat") { airWarmth(a); say("ack", "heat", a); }
  else if (c == "cold") { airCold(); say("ack", "cold", a); }
  else if (c == "hand") say("ack", "hand", handOn(a));
  else if (c == "warm") {             // the old program reads the temperature itself
    const float warm = temperatureRead();
    lock();
    out.print("{\"t\":\"warm\",\"c\":"); out.print(warm, 2); out.print("}"); out.end();
    unlock();
  } else if (c == "wifi" && n > 1) {
    char text[120]; radioDo(w[1], n > 2 ? strtoul(w[2], nullptr, 0) : 0, text, sizeof text);
    lock(); out.print("{\"t\":\"wifi\","); out.print(text); out.print("}"); out.end(); unlock();
  } else if (c == "rest") restUntil = millis() + a;       // answers when this time is over
  else if (c == "busy") { delay(a); say("ack", "busy", a); }   // reads nothing in this time
  else if (c == "end") sums();
  else if (c == "stacks") stacks();
  else if (c == "watch") {            // from now on it notes every change of the line's speed
    xTaskCreatePinnedToCore(speedWatch, "watch", 3072, nullptr, 5, nullptr, 1);
    say("ack", "watch", 0);
  } else if (c == "speeds") speeds();
  else if (c == "baud") {             // the old program sets the speed itself
    lock();
    Serial0.flush();
    myChange = true;
    Serial0.updateBaudRate(a);
    delay(3);
    myChange = false;
    unlock();
    say("ack", "baud", a);
  }
  else if (c == "restart") ESP.restart();
  else if (c == "crash") *reinterpret_cast<volatile int*>(4) = a;
  else if (c == "stuck") {            // this core waits for ever and hears no interrupt
    // The emulator has no watchdog that would notice it. So its alarm is raised here after the same
    // 0.3 s, on the very line of both cores on which it would come.
    static portMUX_TYPE never = portMUX_INITIALIZER_UNLOCKED;
    for (uint32_t core = 0; core < 2; core++)
      esp_rom_route_intr_matrix(core, ETS_FROM_CPU_INTR2_SOURCE, ETS_INT_WDT_INUM);
    portENTER_CRITICAL(&never);
    esp_rom_delay_us(300000);
    REG_WRITE(SYSTEM_CPU_INTR_FROM_CPU_2_REG, 1);
    for (volatile bool yes = true; yes;) {}
  }
  else if (c == "port") {             // the console's line is closed and opened again
    lock();
    Serial0.flush();
    myChange = true;
    Serial0.end();
    delay(a);
    Serial0.begin(115200);
    delay(3);
    myChange = false;
    unlock();
    say("ack", "port", a);
  } else {
    lock();
    out.print("{\"t\":\"cmd_error\",\"cmd\":\"");
    out.print(w[0]);
    out.print("\",\"msg\":\"unknown command\"}");
    out.end();
    unlock();
  }
}

// ------------------------------------------------------------------ the ways to read
void take(int ch) {                   // the console: 47 characters, 4 words
  static char line[48]; static int n = 0;
  const uint8_t b = static_cast<uint8_t>(ch);
  gotCrc = esp_rom_crc32_le(gotCrc, &b, 1); gotBytes++;
  if (ch == '\r') return;
  if (ch == '\n') { line[n] = 0; if (n) answer(line); n = 0; return; }
  if (n < 47) line[n++] = static_cast<char>(ch);
}

uint8_t ring[1024]; volatile uint16_t ringIn, ringOut;    // onReceive -> loop
void console() {
  switch (scene.read) {
    case 'r': while (Serial0.available()) take(Serial0.read()); break;
    case 'b': {
      uint8_t b[32]; size_t k = Serial0.available();
      if (k) {
        k = Serial0.readBytes(b, k < sizeof b ? k : sizeof b);
        for (size_t i = 0; i < k; i++) take(b[i]);
      }
      break; }
    case 'p':
      while (Serial0.peek() >= 0) {
        const int c = Serial0.peek();
        if (Serial0.read() == c) take(c);
      }
      break;
    case 'c':
      while (ringOut != ringIn) {
        const uint8_t c = ring[ringOut % sizeof ring];
        ringOut = ringOut + 1;
        take(c);
      }
      break;
    case 'g':                         // the system's own input, without any driver on the line
      for (int c; (c = getchar()) != EOF;) take(c);
      clearerr(stdin);
      break;
    default: break;                   // 'd' and 'q' have a task of their own
  }
}
void onSerial() {
  while (Serial0.available()) { ring[ringIn % sizeof ring] = Serial0.read(); ringIn = ringIn + 1; }
}
void waitingReader(void*) {           // the driver directly, without a limit of time
  for (uint8_t b;;) if (uart_read_bytes(UART_NUM_0, &b, 1, portMAX_DELAY) == 1) take(b);
}
QueueHandle_t events;
// reads exactly as many bytes as the event names, and waits for them
void eventReader(void*) {
  static uint8_t b[256]; uart_event_t e;
  for (;;) {
    if (xQueueReceive(events, &e, portMAX_DELAY) != pdTRUE || e.type != UART_DATA) continue;
    const int k = uart_read_bytes(UART_NUM_0, b, e.size, portMAX_DELAY);
    for (int i = 0; i < k; i++) take(b[i]);
  }
}

// ------------------------------------------------------------------ the scene
uint32_t number(const char* text, const char* key, uint32_t other) {
  const char* p = strstr(text, key);
  return p ? strtoul(p + strlen(key), nullptr, 0) : other;
}
void readScene() {
  char s[256] = {};
  esp_flash_read(nullptr, s, SCENE_AT, sizeof s - 1);
  if (memcmp(s, "scene ", 6) != 0) return;
  scene.whole = number(s, " whole=", 1); scene.usb = number(s, " usb=", 0);
  scene.beat = number(s, " beat=", 5000); scene.detect = number(s, " det=", 200);
  scene.leave = number(s, " leave=", 0); scene.holes = number(s, " holes=", 0);
  scene.late = number(s, " late=", 0); scene.stay = number(s, " stay=", 0);
  scene.buffer = number(s, " buffer=", 0);
  scene.deafStart = number(s, " nocb=", 0);
  if (const char* p = strstr(s, " read=")) scene.read = p[6];
  if (const char* p = strstr(s, " voice=")) memcpy(scene.voice, p + 7, 3);
}
void eatMemory() {
  if (scene.holes) {                  // much memory, but none of it in one large piece
    static void* piece[200]; int n = 0;
    while (n < 200 && heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) > scene.holes)
      piece[n++] = malloc(scene.holes / 2);
    for (int i = 0; i < n; i += 2) free(piece[i]);
  }
  if (scene.leave) while (esp_get_free_heap_size() > scene.leave + 1100) if (!malloc(1024)) break;
}
void turn() {
  static uint32_t last = 0; static bool eaten = false;
  if (millis() - last >= scene.beat) { last += scene.beat; heartbeat(); }
  if (scene.late && !eaten && millis() > scene.late) { eaten = true; eatMemory(); }
  if (restUntil && static_cast<int32_t>(millis() - restUntil) >= 0) {
    restUntil = 0;
    say("ack", "rest", 0);
  }
  console();
  delay(2);
}

}  // namespace

void setup() {
  readScene();
  airWarmth(53);
  if (scene.read == 'q') {            // no Arduino on this line at all
    const uart_config_t c = {.baud_rate = 115200, .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
                             .stop_bits = UART_STOP_BITS_1, .flow_ctrl = UART_HW_FLOWCTRL_DISABLE};
    uart_param_config(UART_NUM_0, &c); uart_driver_install(UART_NUM_0, 256, 0, 20, &events, 0);
  } else if (scene.read != 'g') {
    if (scene.buffer) Serial0.setTxBufferSize(scene.buffer);
    Serial0.begin(115200);
  }
  Serial.begin(115200);
  lineLock = xSemaphoreCreateMutex();
  beatOut = new Voice(scene.voice[0]);
  answerOut = new Voice(scene.voice[1]);
  detectOut = new Voice(scene.voice[2]);
  answerOut->print("{\"t\":\"boot\",\"fw\":\"stand-in\"}"); answerOut->end();
  radioBegin();
  if (scene.deafStart) { char text[120]; radioDo("none", 0, text, sizeof text); }
  if (!scene.late) eatMemory();
  if (scene.read == 'c') Serial0.onReceive(onSerial);
  if (scene.read == 'd' || scene.read == 'q') {
    const TaskFunction_t reader = scene.read == 'd' ? waitingReader : eventReader;
    xTaskCreatePinnedToCore(reader, "reader", 4096, nullptr, 3, nullptr, 1);
  }
  xTaskCreatePinnedToCore(detections, "detect", 4096, nullptr, 2, nullptr, 0);
  while (scene.stay) turn();
}
void loop() { turn(); }
