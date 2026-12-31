# The radar's ear for 5 GHz

The [movement radar](../RADIO.md#movement-radar) hears 2.4 GHz with the sensor board. The Pi has a Wi-Fi
chip of its own, and on this box nobody uses it: the connection runs over a USB adapter. With another
firmware that chip measures the shape of every frame it hears on a 5 GHz channel. Then the radar has a
second ear, more lines through the rooms, and shorter waves (5.6 cm instead of 12.3).

It only listens. Nothing is burnt into the chip, no file of the system is changed, and the box's own
connection is not touched. While the radar does not measure on 5 GHz, the chip runs with its usual
firmware and everybody may use it.

| File | What it is |
|---|---|
| `build-firmware.sh` | makes the firmware, in a folder of its own and without root |
| `try.sh`, `trial.py` | one minute of trial on the real chip, before anything is installed |
| [`../sentinel-measure`](../sentinel-measure) | root's helper: loads it, hands the measurements on, puts all back |
| [`../systemd/sentinel-measure.socket`](../systemd/sentinel-measure.socket), `sentinel-measure@.service` | start the helper when the radar knocks |
| [`../../core/radio/measure.py`](../../core/radio/measure.py) | the radar's side |

It works on a Pi 3B+, 4 or 400 (chip BCM43455, revision 6) with a 64 bit system. It was made and tested on
a Pi 4 with Debian 13.

## 1. Make the firmware
```
cd /home/sentinel/sentinel
deploy/measure/build-firmware.sh
```
Five minutes, most of them for the download; about 1 GB in `~/sentinel-measure-build` meanwhile. The
sources are [nexmon](https://github.com/seemoo-lab/nexmon) and
[nexmon_csi](https://github.com/seemoo-lab/nexmon_csi) of TU Darmstadt at fixed commits. The result is the
same file every time, byte by byte, and the script says so when it is.

The file holds the firmware of the chip's maker, so it may not be passed on. It is not in the repository
and not in a backup. **After a restore, make it again** and do step 3.

## 2. Try it for a minute
```
sudo deploy/measure/try.sh ~/sentinel-measure-build/result/cyfmac43455-7.45.189-csi.bin
```
It looks whether the chip is free, finds the own network's channel on 5 GHz, measures for a minute, puts
all back, and prints for each sender how many measurements came in a second and how long the gaps were. It
prints no address and no name. Name the channel after the file when the network has another name on 5 GHz.

## 3. Install it
```
sudo install -D -o root -g root -m 0644 -t /usr/local/lib/sentinel/measure \
     ~/sentinel-measure-build/result/cyfmac43455-7.45.189-csi.bin
sudo install -D -o root -g root -m 0755 -t /usr/local/libexec deploy/sentinel-measure
sudo install -o root -g root -m 0644 deploy/systemd/sentinel-measure.socket \
     deploy/systemd/sentinel-measure@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-measure.socket
```
Nothing else is needed. The radar finds the socket within a quarter of an hour, or at once when it is
switched off and on.

Take it away again:
```
sudo systemctl disable --now sentinel-measure.socket
sudo systemctl stop 'sentinel-measure@*'
sudo rm /etc/systemd/system/sentinel-measure.socket /etc/systemd/system/sentinel-measure@.service
sudo rm /usr/local/libexec/sentinel-measure
sudo rm -r /usr/local/lib/sentinel/measure
sudo systemctl daemon-reload
```

## What it does with the chip
- **It asks first.** No measuring while the chip carries a connection, the way to the internet or a
  hotspot, or while somebody listens with it. The adapter is found by its driver, not by its name.
- The driver is loaded twice, once with this firmware and once, at the end, with the usual one. That takes
  some seconds each time. The kernel is told where the firmware lies only while it loads.
- NetworkManager leaves the chip alone meanwhile: a file in `/run` says so, which is gone after a restart.
- **However it ends, the chip goes back**: when the radar is switched off, when the dashboard stops, when
  the helper is killed. systemd calls `sentinel-measure put-back` after every end. Should the chip not come
  back at all, a restart of the Pi brings it back.
- When nothing is measured for 20 seconds, or the chip falls, it is loaded again, three times. Then it
  says why it gives up, and the radar asks again later. The board's half of the radar goes on all the time.
- `journalctl -u 'sentinel-measure@*'` tells what happened.

## What it cannot do
- One channel at a time, that of the own network, up to 80 MHz wide. When the router goes to another
  channel the radar follows.
- The addresses that it reports are not checked by the chip. A sender counts after five frames.
- Of an access point only its calls count, ten a second. The quick frames it aims at one device, so their
  shape says whom it speaks to, and its receipts leave it in another way than its calls.
- Bluetooth shares the antenna with this chip. How much that disturbs has not been measured.
