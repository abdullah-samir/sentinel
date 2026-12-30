# 5 GHz: one stick, and everything listens there too

The sensor board and the USB Wi-Fi adapter of this box hear 2.4 GHz only. Most phones and computers use 5 GHz
at home, and nobody hears them there. One USB stick closes the gap. The software for it is there already: plug
the stick in, and it is used. Nothing has to be installed, set or restarted.

Without it nothing is missing on 2.4 GHz, and wherever 5 GHz matters one sentence says so: *No ear for 5 GHz.
To listen there, plug in a USB stick for 5 GHz.*

**Contents:** [Which stick](#which-stick) · [Plug it in](#plug-it-in) ·
[Is it the right one?](#is-it-the-right-one) · [What you see then](#what-you-see-then) ·
[What works on 5 GHz](#what-works-on-5-ghz) · [What stays on 2.4 GHz](#what-stays-on-24-ghz) ·
[Not proven](#not-proven) · [For developers](#for-developers)

## Which stick

One is enough. What counts is the chip inside, because the driver for it has to be in the Pi's kernel and has
to allow *listening* (monitor mode), not only surfing. These two chips fit, and the kernel of this box (6.18)
brings their drivers along:

| Chip | Driver | Sticks with it | What `lsusb` shows |
|---|---|---|---|
| RTL8811AU, RTL8821AU | `rtw88_8821au` | TP-Link Archer T2U Nano | `2357:011e` |
| | | TP-Link Archer T2U Plus (outside antenna) | `2357:0120` |
| | | D-Link DWA-172, version A1 (outside antenna) | `2001:3318` or `2001:3314` |
| RTL8812BU | `rtw88_8822bu` | Mercusys MA30H, version V2 (outside antenna) | `2c4e:0107` |
| | | Mercusys MA32H (two outside antennas) | `0bda:b812` or `2c4e:010a` |

An outside antenna hears farther than one inside the stick. Makers change the chip and keep the name, so look
at the version on the box, buy where you can return it, and compare the number of `lsusb` on the first day.

**Leave these alone.** Sticks with the chip MT7921 and the ALFA AWUS036ACM (MT7612U): since kernel 6.17 people
report that they hear nothing when they listen. Wi-Fi 6 sticks: most need a newer kernel. Every stick whose
seller does not name the chip.

## Plug it in

1. Use a **black** USB socket of the Pi (USB 2). A stick with the RTL8812BU was reported to hear nothing in a
   blue one (USB 3), and USB 3 also disturbs 2.4 GHz.
2. Give it some distance from the other sticks, with a short extension cable if you have one.
3. That is all. Within some seconds the box begins to listen.

It is found by what it can do, not by its name or its socket. Pull it out, put it in elsewhere, restart the
Pi: it goes on by itself, and the time in between is noted as a gap. If it vanishes now and then, it gets too
little power: a USB hub with its own power supply helps.

## Is it the right one?

- `sentinel wifi-check` says who listens on 2.4 and who on 5 GHz.
- The page **Interfaces** says in plain words what each adapter can do. The stick's line ends with *It is kept
  for that alone and never sends.*
- `lsusb` shows the number from the table. `lsusb -t` shows its driver and its speed: `480M` is right.

If it says `5000M`, the stick sits in a blue socket. Move it, or tell the driver to stay with USB 2:

```
echo "options rtw88_usb switch_usb_mode=N" | sudo tee /etc/modprobe.d/sentinel-5ghz.conf
sudo reboot
```

If *Interfaces* does not show the stick at all, no driver here knows its number. If it is shown but *cannot
listen*, the driver does not allow it. In both cases return it.

## What you see then

- **Page Radio.** The Radio guard names the second channel: *with the stick for 5 GHz*. For this the box has
  to know your network: it is the one the Pi is connected to. An access point that only has the same name is
  not taken for yours; the Wi-Fi alarms ask, and *It is mine* answers.
- **The first 24 hours it learns.** Who is on 5 GHz in this time is not reported as new, and nothing there is
  an alarm yet. What was learned on 2.4 GHz stays as it is. The Jamming alarm learns for 6 hours.
- **Live picture of the air.** Choose *5 GHz* above the picture and press *Show 5 GHz*: a column for each
  channel, as wide as it was used and as high as the share of the time in use.
- **Scans** take the stick when they begin and give it back at their end. The report says on which bands the
  scan has listened.
- **One switch.** Settings, *Radio*, *Listen on 5 GHz too*. Off: the stick rests until a scan or you need it.

## What works on 5 GHz

| Feature | With the stick | Without it |
|---|---|---|
| Radio guard, Roll call, Wi-Fi alarms | day and night, on the channel of your network | nothing is heard there |
| Wi-Fi scan, Kismet | networks and devices, all channels | networks only, and only if another adapter is free to look for them |
| Side doors | hotspots of your devices, all channels | those that a search finds |
| Find it | your devices and your access points | your access points, by searching |
| Ear check | how many calls of your router it hears | nothing |
| Live picture of the air | air time of each channel, recordings, one channel closely | nothing |
| Jamming alarm | a silence, not its cause | nothing |
| Reach test | a word for each band at every spot | the same, if another adapter can measure it |

The choice of the Wi-Fi network and the hotspots of the box use the other adapters: the stick never sends,
searches or connects. The Movement radar does not use it either.

It hears one channel at a time. While it stands on yours, it does not know what happens on the others; while
it draws the live picture or serves a scan, it does not watch yours. The guard counts that as a gap.

Channels 52 to 144 are shared with weather and other radars. A router may have to leave them within seconds.
The stick only listens there, and when your router moves, it looks for it and goes along.

## What stays on 2.4 GHz

Some things cannot be done with a Wi-Fi stick, whatever it costs:

- **The picture of energy.** The two small radios of the sensor board notice every strong signal, also what is
  not Wi-Fi. They are built for 2.4 GHz. A stick reads Wi-Fi frames and is deaf to all else.
- **Names such as Bluetooth or microwave oven.** Both live on 2.4 GHz, and only the small radios notice them.
- **The cause of a silence.** For the same reason the Jamming alarm says on 5 GHz that nobody was heard, and
  never that something disturbed.
- **Wireless mice and keyboards.** They send on 2.4 GHz.

## Not proven

No stick has been in this box yet. All of it was tested with an invented one: invented answers of the system,
and real Wi-Fi frames written by a program. That the drivers of both chips can listen was read in reports of
other people, not tried here, and those of the RTL8812BU do not name the band. Look at these on the first day:

- [ ] `sentinel wifi-check` names the stick for 5 GHz.
- [ ] After a minute the page Radio names the channel that your router uses on 5 GHz.
- [ ] The Ear check gives the stick a number, and it is not far below that of the board.
- [ ] A phone on 5 GHz is in the Roll call after an hour.
- [ ] *Show 5 GHz* shows a high column on your channel while a video runs.
- [ ] Pull the stick out and put it in again: it goes on, and the guard shows the gap.
- [ ] A scan with the Wi-Fi step names networks on 5 GHz, and afterwards the stick listens again.
- [ ] After a night the stick is still listening and only warm.

## For developers

- `core/bands.py` knows the channels, `core/adapters.py` what each adapter can do (asked of the kernel, never
  told by its name), `core/ears_words.py` the one sentence about what is missing.
- `core/radio/far_ear.py` is the ear that listens day and night; `far_lines.py` turns what it hears into the
  lines that the features know from the board. `five_ear.py` with `air_five.py` measures the air time,
  `jam_far.py` the silence.
- `tests/core/iw_world.py` is an invented Pi in which a stick can be plugged in and pulled out, and
  `tests/radio/far_world.py` lets this stick hear real frames.
