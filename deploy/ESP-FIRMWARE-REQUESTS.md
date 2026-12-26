# ESP32-S3 sensor: what the Pi would like the firmware to add

For the firmware's maintainer. Written without seeing the firmware: everything here is
based on the serial frames it sends today. All of it is optional. The Pi works without any
of these additions and starts using each one as soon as it appears; no Pi change is needed.

**December 2026:** number 2 and a part of 3 come with the [radio addition](esp-guard/README.md),
without a change to your program. Numbers 1, 4 and 5 are still open. Number 5 would also help the
live picture of the air, and number 1 would let the radio guard hear other channels.

| # | Addition | What a scan gains | Priority |
|---|----------|-------------------|----------|
| 1 | Wi-Fi channel select / hop (`wifich`) | Attacks are seen on every channel, not only on the one the detector sits on (6 today) | high |
| 2 | Station roster frame (`wifi_roster`) | Access points and clients in range appear in the report with their signal strength | high |
| 3 | `rssi` on detections | Shows how strong, so roughly how near, an attacker is | medium |
| 4 | `uptime_ms` on result frames | Lets a delayed sweep be placed in time | low |
| 5 | `swept` on `scan_result` and `search_result` | The channels a sweep listened to are known in every mode, so a channel without a hit can be called quiet | medium |

Rules every addition keeps:

- **Additive.** New frame types and new fields only. Existing commands, frames and defaults
  stay as they are. After boot nothing hops until somebody types `wifich auto`.
- **Receive-only.** Nothing below transmits.
- **Console limits.** At most 47 characters and 4 words per command.
- **One JSON object per line, at most 32 KB.** The Pi drops anything longer.
- **Scans never send these commands.** A scan may only send `status`, `diag`, `scan [n]` and
  `search [n]` (`PASSIVE_COMMANDS` in `core/esp_link.py`). `wifich` is typed by a person in
  the command box on the ESP control page.

## The code

One header plus five one-line hooks. It compiles against stub headers and its output is
accepted by the Pi's parser, but it has **not run on an ESP32**. Please read it before use.
It assumes an Arduino-ESP32 (or ESP-IDF 4.4+) build with promiscuous mode already running.

Save as `sentinel_ext.h`:

```cpp
// sentinel_ext.h -- BEGIN ADDITION: Wi-Fi channel hop + station roster. Receive-only.
#pragma once
#include <Arduino.h>
#include <esp_wifi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace sentinel_ext {

// --- settings ---
// Keep the dwell longer than the detector's own counting window (its evidence texts say
// "in 1000ms"); with a shorter one its thresholds would never be reached.
static const uint32_t kDwellMs = 1500;
static const uint32_t kRosterMs = 30000;
static const uint8_t kChannels[] = {1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 5, 10};
static const size_t kMaxStations = 64;      // the strongest are not preferred: first come
static const size_t kPerFrame = 20;         // stations per line; the Pi merges the lines
static const uint32_t kForgetMs = 300000;

struct Station {
  uint8_t mac[6];
  uint8_t bssid[6];
  char ssid[33];
  int8_t rssi;
  uint8_t channel;
  bool ap;
  bool hasBssid;
  uint32_t seen;
};

static Station gStations[kMaxStations];
static size_t gCount = 0;
static portMUX_TYPE gMux = portMUX_INITIALIZER_UNLOCKED;
static volatile uint16_t gHeard = 0;        // bit n = a frame arrived on channel n
static bool gHop = false;
static size_t gIndex = 0;
static uint32_t gHopAt = 0;
static uint32_t gRosterAt = 0;

static void note(const uint8_t *mac, const uint8_t *bssid, bool ap, const uint8_t *ssid,
                 size_t ssidLen, int8_t rssi, uint8_t channel) {
  if (mac[0] & 1) return;                   // group addresses are not stations
  uint32_t now = millis();
  portENTER_CRITICAL(&gMux);
  size_t slot = gCount;
  for (size_t i = 0; i < gCount; i++) {
    if (memcmp(gStations[i].mac, mac, 6) == 0) { slot = i; break; }
    if (slot == gCount && now - gStations[i].seen > kForgetMs) slot = i;
  }
  if (slot < kMaxStations) {
    Station &s = gStations[slot];
    if (slot == gCount || memcmp(s.mac, mac, 6) != 0) {
      memset(&s, 0, sizeof(s));
      memcpy(s.mac, mac, 6);
      s.rssi = -127;
      if (slot == gCount) gCount++;
    }
    if (rssi > s.rssi) s.rssi = rssi;
    s.channel = channel;
    s.seen = now;
    if (ap) s.ap = true;
    if (bssid && !(bssid[0] & 1)) { memcpy(s.bssid, bssid, 6); s.hasBssid = true; }
    if (ssid && ssidLen > 0 && ssidLen <= 32 && ssid[0] != 0) {
      memcpy(s.ssid, ssid, ssidLen);
      s.ssid[ssidLen] = 0;
    }
  }
  portEXIT_CRITICAL(&gMux);
}

// HOOK 1: first line of the existing promiscuous callback. Short: it runs in the Wi-Fi task.
static void onFrame(const void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA) return;
  const wifi_promiscuous_pkt_t *p = (const wifi_promiscuous_pkt_t *)buf;
  const uint8_t *f = p->payload;
  size_t len = p->rx_ctrl.sig_len;
  if (len < 28) return;                     // header + checksum
  len -= 4;                                 // the checksum
  uint8_t channel = p->rx_ctrl.channel;
  int8_t rssi = p->rx_ctrl.rssi;
  if (channel >= 1 && channel <= 14) gHeard = gHeard | (uint16_t)(1u << channel);
  uint8_t kind = (f[0] >> 2) & 3, subtype = f[0] >> 4;
  if (kind == 0 && (subtype == 8 || subtype == 5)) {          // beacon, probe response
    bool named = len >= 38 && f[36] == 0 && 38u + f[37] <= len;
    note(f + 10, NULL, true, named ? f + 38 : NULL, named ? f[37] : 0, rssi, channel);
  } else if (kind == 0 && subtype == 4) {                     // probe request
    note(f + 10, NULL, false, NULL, 0, rssi, channel);
  } else if (kind == 2 && (f[1] & 3) == 1) {                  // data, client -> access point
    note(f + 10, f + 4, false, NULL, 0, rssi, channel);
  }
}

static size_t quoted(char *out, const char *text) {           // JSON string, <= 6x + 2 bytes
  size_t n = 0;
  out[n++] = '"';
  for (; *text; text++) {
    unsigned char c = (unsigned char)*text;
    if (c == '"' || c == '\\') { out[n++] = '\\'; out[n++] = (char)c; }
    else if (c < 0x20 || c == 0x7f) n += (size_t)sprintf(out + n, "\\u%04x", c);
    else out[n++] = (char)c;
  }
  out[n++] = '"';
  out[n] = 0;
  return n;
}

static size_t address(char *out, const uint8_t *m) {
  return (size_t)sprintf(out, "\"%02X:%02X:%02X:%02X:%02X:%02X\"",
                         m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void sendRoster() {
  static char line[160 + kPerFrame * 330];
  for (size_t start = 0; ; start += kPerFrame) {
    size_t n = (size_t)sprintf(line, "{\"t\":\"wifi_roster\",\"uptime_ms\":%lu,\"stations\":[",
                               (unsigned long)millis());
    size_t sent = 0;
    for (size_t i = start; i < start + kPerFrame; i++) {
      Station s;
      portENTER_CRITICAL(&gMux);
      bool there = i < gCount;
      if (there) s = gStations[i];
      portEXIT_CRITICAL(&gMux);
      if (!there) break;
      if (millis() - s.seen > kForgetMs) continue;
      if (sent++) line[n++] = ',';
      n += (size_t)sprintf(line + n, "{\"mac\":");
      n += address(line + n, s.mac);
      n += (size_t)sprintf(line + n, ",\"ap\":%s,\"rssi\":%d,\"channel\":%u",
                           s.ap ? "true" : "false", (int)s.rssi, (unsigned)s.channel);
      if (s.ssid[0]) { n += (size_t)sprintf(line + n, ",\"ssid\":"); n += quoted(line + n, s.ssid); }
      if (s.hasBssid) { n += (size_t)sprintf(line + n, ",\"bssid\":"); n += address(line + n, s.bssid); }
      line[n++] = '}';
    }
    if (sent) {
      sprintf(line + n, "]}");
      Serial.println(line);                 // one call per line, so frames never interleave
    }
    if (start + kPerFrame >= gCount) break;
  }
}

// HOOK 2: once per loop(), in the task that prints the other JSON lines.
static void loop() {
  uint32_t now = millis();
  if (gHop && now - gHopAt >= kDwellMs) {
    gHopAt = now;
    gIndex = (gIndex + 1) % (sizeof(kChannels) / sizeof(kChannels[0]));
    esp_wifi_set_channel(kChannels[gIndex], WIFI_SECOND_CHAN_NONE);
  }
  if (now - gRosterAt >= kRosterMs) {
    gRosterAt = now;
    sendRoster();
  }
}

// HOOK 3: in the console dispatcher, before "unknown command". True = handled.
static bool command(const char *line) {
  if (strncmp(line, "wifich", 6) != 0 || (line[6] != 0 && line[6] != ' ')) return false;
  const char *arg = line + 6;
  while (*arg == ' ') arg++;
  char *end = NULL;
  long ch = strtol(arg, &end, 10);
  if (strcmp(arg, "auto") == 0) {
    gHop = true;
    gHopAt = millis();
    Serial.println("{\"t\":\"config_result\",\"cmd\":\"wifich\",\"ok\":true,\"auto\":true}");
  } else if (end != arg && *end == 0 && ch >= 1 && ch <= 13) {
    gHop = false;
    bool ok = esp_wifi_set_channel((uint8_t)ch, WIFI_SECOND_CHAN_NONE) == ESP_OK;
    char out[96];
    snprintf(out, sizeof(out),
             "{\"t\":\"config_result\",\"cmd\":\"wifich\",\"ok\":%s,\"auto\":false,\"channel\":%ld}",
             ok ? "true" : "false", ch);
    Serial.println(out);
  } else {
    Serial.println("{\"t\":\"cmd_error\",\"cmd\":\"wifich\",\"msg\":\"use wifich 1..13 or wifich auto\"}");
  }
  return true;
}

// HOOK 4: two more heartbeat fields. Returns text such as
//   ,"hop":true,"channels":[1,6,11]
// to print just before the heartbeat's closing brace. "channels" = where frames were
// received since the last heartbeat, i.e. what was really covered.
static const char *heartbeatFields() {
  static char out[80];
  uint16_t heard = gHeard;
  gHeard = 0;
  size_t n = (size_t)sprintf(out, ",\"hop\":%s,\"channels\":[", gHop ? "true" : "false");
  bool any = false;
  for (int ch = 1; ch <= 14; ch++) {
    if (!(heard & (1u << ch))) continue;
    n += (size_t)sprintf(out + n, any ? ",%d" : "%d", ch);
    any = true;
  }
  sprintf(out + n, "]");
  return out;
}

}  // namespace sentinel_ext
// sentinel_ext.h -- END ADDITION
```

The hooks:

| Hook | Where | Line to add |
|------|-------|-------------|
| 1 | first line of the promiscuous callback | `sentinel_ext::onFrame(buf, type);` |
| 2 | in `loop()` | `sentinel_ext::loop();` |
| 3 | in the console dispatcher, before the unknown-command reply | `if (sentinel_ext::command(line)) return;` |
| 4 | where the heartbeat is printed, before its `}` | print `sentinel_ext::heartbeatFields()` |
| 5 | where a detection is printed, before its `}` | print `,"rssi":` and `pkt->rx_ctrl.rssi` of the triggering frame |

Three things to check while adding them:

- **The detector's `channel` field must come from the packet** (`rx_ctrl.channel`), not from a
  constant, or every detection will claim channel 6 while hopping.
- **Clients need data frames.** If the promiscuous filter passes management frames only, the
  roster lists access points and probing clients. Adding `WIFI_PROMIS_FILTER_MASK_DATA`
  finds connected clients too, at the price of many more callbacks.
- **Hopping trades depth for breadth.** A full round takes about 20 s, so a short attack on
  one channel can be missed. `wifich 6` goes back to watching one channel all the time.

## What the Pi expects to receive

### 1. `wifich 1..13` and `wifich auto`

```json
{"t":"config_result","cmd":"wifich","ok":true,"auto":true}
{"t":"config_result","cmd":"wifich","ok":true,"auto":false,"channel":11}
{"t":"cmd_error","cmd":"wifich","msg":"use wifich 1..13 or wifich auto"}
```

and two more fields in every heartbeat:

```json
{"t":"heartbeat","mode":"sniffer","channel":6,"uptime_ms":20003,"frames_seen":859,"dropped":0,"wifi_connected":false,"detections_total":0,"hop":true,"channels":[1,6,11]}
```

The report then lists the channels that were covered and drops its note that only one
channel was watched.

### 2. `wifi_roster`, every 30 s

```json
{"t":"wifi_roster","uptime_ms":60012,"stations":[{"mac":"02:00:00:00:00:0B","ap":true,"rssi":-71,"channel":11,"ssid":"Example"},{"mac":"02:00:00:00:00:0C","ap":false,"rssi":-60,"channel":11,"bssid":"02:00:00:00:00:0B"}]}
```

Only `mac` is required. `ap` false or missing means client; `bssid` is the access point a
client talks to; `rssi` is in dBm. A long list may be split over several lines. The Pi keeps
up to 512 stations per run and lists them as Wi-Fi access points and clients. Phones change
their address while probing, so one phone can appear several times.

### 3. `rssi` on `detection`

```json
{"t":"detection","type":"deauth_flood_src","severity":"high","mac":"02:00:00:00:00:0A","ssid":"","channel":6,"rssi":-64,"uptime_ms":48213,"evidence":"142 deauth frames in 1s","detections_total":1}
```

Shown in the finding. It does not change the severity: a strong signal can come from the
flat next door.

### 4. `uptime_ms` on `scan_result`, `search_result`, `status_result`, `diag_result`, `selftest_result`

The same counter the heartbeat has. The Pi stamps every frame when it arrives, which is
accurate enough today, so it only stores this field for now.

### 5. `swept` on `scan_result` and `search_result`

The channels one pass listened to, as `[first, last]` pairs of nRF24 channel numbers
(0..125, frequency = 2400 + number). A single channel is a pair of twice the same number:

```json
{"t":"scan_result","ok":true,"mode":"b","mode_name":"ble advertising","passes":20,"channels_total":3,"swept":[[2,2],[26,26],[80,80]],"modules":[{"id":1,"name":"HSPI","ok":true,"active_channels":1,"hits":[{"ch":26,"freq":2426,"hits":7}]}]}
```

Today a result says how many channels it covered, not which. The Pi therefore trusts only
the modes whose channels form one unbroken row (`r`, `f` and `i`). In every other mode it
lists the channels that carried energy, calls the rest "not measured" and gives no figure
for the band. The channel numbers in the example are the standard BLE advertising channels,
not a statement about the firmware.

## Questions the frames do not answer

1. **What does `hits` count in `scan_result`?** The Pi reads it as "passes in which this
   channel carried energy", so `hits / passes` becomes the busy percentage. If one pass can
   add several hits, the percentages are too high (they are capped at 100).
2. **Does the Wi-Fi detector keep listening during `scan` and `search`?** If not, detections
   have a short gap there, and the report should say so.
3. **Do `scan` and `search` leave the radios as they found them?** They answer while `status`
   still says `standby` / `uninit`, so the Pi assumes they do.
4. **Does `start` transmit?** The boot frame says the sensor "never transmits", but `stop`
   answers "carriers stopped" and the control page speaks of toggling the carriers. To be
   safe, a scan does no sweep while the state is `running`. If `start` does send a carrier on
   Wi-Fi or Bluetooth channels, that is jamming: it is illegal nearly everywhere, also in
   one's own lab unless it is shielded, and the texts that say "never transmits" are wrong.
5. **Which channels do the modes `w`, `b`, `u`, `v` and `c` listen to?** Request 5 would
   answer it for good. A list is enough to teach the Pi, if the firmware stays as it is.
