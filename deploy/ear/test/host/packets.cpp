// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The board's side of the language, for tests/radio/test_ear_talk.py: a question in each line, an
// answer in each line. What is read is built again, so nothing of it can have been overlooked.
//   sha HEX | id KEY | open KEY WAY PACKET | settings SECTOR
#include "../../src/talk.h"
#include <iostream>
#include <sstream>
#include "../../../esp-guard/test/host/check.h"
using namespace ear;

static std::string hex(const uint8_t* b, size_t n) {
  std::string s;
  char two[3];
  for (size_t i = 0; i < n; i++) { snprintf(two, sizeof(two), "%02x", b[i]); s += two; }
  return "\"" + s + "\"";
}
static Bytes bytes(const std::string& s) {
  Bytes b;
  for (size_t i = 0; i + 1 < s.size(); i += 2)
    b.push_back(static_cast<uint8_t>(strtol(s.substr(i, 2).c_str(), nullptr, 16)));
  return b;
}
static std::string field(const char* name, long long v) {
  return "\"" + std::string(name) + "\":" + std::to_string(v) + ",";
}
static std::string field(const char* name, const std::string& v) {
  return "\"" + std::string(name) + "\":" + v + ",";
}

// What a body says, and the same written anew. "": it is refused.
static std::string says(uint8_t kind, const uint8_t* b, int n, Bytes& again) {
  uint8_t to[BODY_MAX];
  Out o(to);
  std::string s;
  int length = 0;
  switch (kind) {
    case HELLO: case STATE: {
      State v;
      if (!read(b, n, v)) return "";
      s = field("program", v.program) + field("reason", v.reason) + field("slot", v.slot) +
          field("mac", hex(v.mac, 6)) + field("point", hex(v.point, 6)) +
          field("channel", v.channel) + field("rssi", v.rssi) + field("up", v.up) +
          field("starts", v.starts) + field("heard", v.heard) + field("measured", v.measured) +
          field("sent", v.sent) + field("lost", v.lost) + field("free", v.free) +
          field("list", v.list) + field("busy", v.busy) + field("warm", v.warm);
      length = write(to, v);
      break;
    }
    case WAVES: {
      Waves v;
      int many;
      if (!read(b, n, v, many)) return "";
      s = field("list", v.list) + field("router", static_cast<long long>(v.router)) +
          field("router_at", v.router_at) + field("made", v.made) + field("lost", v.lost);
      length = write(to, v, many);
      std::string all;
      for (int i = 0; i < many; i++) {
        Wave w;
        if (!read(b + WAVES_HEAD + i * WAVE_BYTES, WAVE_BYTES, w)) return "";
        all += "{" + field("at", w.at) + field("number", w.number) + field("how", w.how) +
               field("rssi", w.rssi) + field("agc", w.agc) + field("fft", w.fft) +
               field("rate", w.rate) +
               field("iq", hex(reinterpret_cast<const uint8_t*>(w.iq), IQ_BYTES));
        all.back() = '}';
        all += ",";
        length += write(to + length, w);
      }
      if (many) all.pop_back();
      s += field("waves", "[" + all + "]");
      break;
    }
    case GIVE: {
      Give v;
      if (!read(b, n, v)) return "";
      s = field("program", v.program) + field("first", v.first) + field("many", v.many);
      length = write(to, v);
      break;
    }
    case LIST: {
      Part v;
      if (!read(b, n, v)) return "";
      s = field("version", v.version) + field("part", v.part) + field("parts", v.parts);
      o.u32(v.version); o.u8(v.part); o.u8(v.parts); o.u8(v.many);
      std::string all;
      for (int i = 0; i < v.many; i++) {
        const Entry e = entry(b, i);
        all += "[" + std::to_string(e.number) + "," + std::to_string(e.kind) + "," +
               hex(e.mac, 6) + "],";
        o.u16(e.number); o.u8(e.kind); o.bytes(e.mac, 6);
      }
      if (v.many) all.pop_back();
      s += field("entries", "[" + all + "]");
      length = o.length();
      break;
    }
    case RATE: {
      Rate v;
      if (!read(b, n, v)) return "";
      std::string all;
      o.u8(v.on); o.u16(v.most); o.u8(v.step); o.u8(v.many);
      for (int i = 0; i < v.many; i++) {
        all += std::to_string(v.beams[i]) + ",";
        o.u16(v.beams[i]);
      }
      if (v.many) all.pop_back();
      s = field("on", v.on ? "true" : "false") + field("most", v.most) + field("step", v.step) +
          field("beams", "[" + all + "]");
      length = o.length();
      break;
    }
    case UPDATE: {
      Update v;
      if (!read(b, n, v)) return "";
      s = field("program", v.program) + field("size", v.size) + field("piece", v.piece) +
          field("sha256", hex(v.sha256, 32));
      o.u16(v.program); o.u32(v.size); o.u16(v.piece); o.bytes(v.sha256, 32);
      length = o.length();
      break;
    }
    case PIECE: {
      Piece v;
      if (!read(b, n, v)) return "";
      s = field("program", v.program) + field("index", v.index) +
          field("data", hex(v.data, static_cast<size_t>(v.bytes)));
      o.u16(v.program); o.u16(v.index); o.bytes(v.data, static_cast<size_t>(v.bytes));
      length = o.length();
      break;
    }
    case WELCOME: case WHO: case FORGET:
      if (n) return "";
      again.clear();
      return "null";
    default: return "";
  }
  s.back() = '}';
  again.assign(to, to + length);
  return "{" + s;
}

static std::string open(const Bytes& key, Way way, const Bytes& packet) {
  const uint8_t* p = at_edge(packet);         // one byte too many stops the program
  const int n = static_cast<int>(packet.size());
  Head h;
  if (!head_of(p, n, h)) return "{\"why\":\"head\"}";
  if (!is_signed(p, n, key.data(), way)) return "{\"why\":\"signature\"}";
  Bytes body;
  const std::string text = says(h.kind, p + HEAD_BYTES, n - HEAD_BYTES - TAG_BYTES, body);
  if (text.empty()) return "{\"why\":\"body\"}";
  uint8_t again[PACKET_MAX];
  if (!body.empty()) memcpy(again + HEAD_BYTES, body.data(), body.size());
  const int m = seal(again, key.data(), way, h, static_cast<int>(body.size()));
  return "{" + field("kind", "\"" + std::string(1, static_cast<char>(h.kind)) + "\"") +
         field("ear", h.ear) + field("its", h.its) + field("ours", h.ours) +
         field("count", h.count) + field("says", text) + "\"packet\":" +
         hex(again, static_cast<size_t>(m)) + "}";
}
static std::string settings(const Bytes& sector) {
  Settings s;
  if (!read_settings(at_edge(sector), static_cast<int>(sector.size()), s)) return "null";
  return "{" + field("key", hex(s.key, KEY_BYTES)) + field("box", hex(s.box, 4)) +
         field("name", hex(s.name, s.name_bytes)) +
         field("password", hex(s.password, s.password_bytes)) +
         field("country", hex(reinterpret_cast<const uint8_t*>(s.country), 2)) +
         field("point", hex(s.point, 6)) + "\"port\":" + std::to_string(s.port) + "}";
}

int main() {
  std::string line, what, a, b, c;
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    a.clear(); b.clear(); c.clear();
    in >> what >> a >> b >> c;
    if (what == "sha") {
      const Bytes data = bytes(a);
      uint8_t sum[32];
      Sha256 h;
      for (size_t at = 0; at < data.size();) {                // in pieces of any size
        const size_t n = std::min<size_t>(1 + roll(100), data.size() - at);
        h.add(data.data() + at, n);
        at += n;
      }
      h.end(sum);
      std::cout << hex(sum, 32) << "\n";
    } else if (what == "id") {
      std::cout << ear_id(bytes(a).data()) << "\n";
    } else if (what == "open") {
      std::cout << open(bytes(a), b == "e" ? FROM_EAR : FROM_BOX, bytes(c)) << "\n";
    } else if (what == "settings") {
      std::cout << settings(bytes(a)) << "\n";
    }
  }
}
