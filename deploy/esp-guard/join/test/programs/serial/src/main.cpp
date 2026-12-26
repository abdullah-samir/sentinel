// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Everything through Serial and Arduino's own Wi-Fi library; reads in the event of the serial line.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>

static volatile uint32_t frames;
static String heard;
static void onFrame(void *, wifi_promiscuous_pkt_type_t) { frames = frames + 1; }

void setup() {
  Serial.setRxBufferSize(512);
  Serial.begin(115200);
  Serial0.begin(115200);
  Serial0.setTxBufferSize(512);
  Serial0.onReceive([]() { heard = Serial0.readStringUntil('\n'); });
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(onFrame);
}

void loop() {
  Print *both[] = {&Serial, &Serial0};
  for (Print *p : both) p->println(String("frames ") + frames + " heard " + heard);
  if (heard == "end") Serial0.end();
  delay(500);
}
