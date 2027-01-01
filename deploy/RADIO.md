# The ten radio features

Sentinel listens to the radio around it, day and night, and tells you about your own network: whether an
attack alarm came from your own router, who is there, where a device stands, where the Wi-Fi is weak. It hears
2.4 GHz with the ESP32-S3 board, the USB Wi-Fi adapter and the box's own Wi-Fi connection, and 5 GHz with a
USB stick for it: [`FIVE-GHZ.md`](FIVE-GHZ.md). The features run inside the dashboard's service, because it
owns the cable to the board; the front panel, the scans and the command line read what they show.

**They only listen.** There are two exceptions, both gentle and only in your own network. *Find it*
and the *Movement radar* send ordinary pings while they are used, the radar up to 200 a second. The
*Roll call* asks a silent device once more during a scan.

**Contents:** [The ten](#the-ten) · [What works today](#what-works-today) ·
[One by one](#one-by-one) · [How warm the board is](#how-warm-the-board-is) ·
[The ears](#the-ears) · [In scans](#in-scans) · [Settings and files](#settings-and-files) ·
[Privacy](#privacy) · [Not proven](#not-proven) · [For developers](#for-developers)

## The ten

| Name | It answers | It needs |
|---|---|---|
| Radio guard | How long did the box really listen? Which device is new? | the board; for devices the radio addition |
| Roll call | Who is on the Wi-Fi, but did not answer the scan? | something that hears Wi-Fi during a scan; between scans the radio addition |
| Wi-Fi alarms | Is somebody throwing devices off my Wi-Fi, or is it my own router? | the radio addition, or Kismet during a scan |
| Find it | Where in the house is this device? | the USB adapter or the radio addition |
| Ear check | What is "nothing heard" worth here? | the board, the USB adapter or Wi-Fi; a number for the big antenna needs the radio addition |
| Side doors | Did one of my devices open a hotspot of its own? | scans that listen to Wi-Fi; between scans the radio addition |
| Live picture of the air | What is sending right now? | the board; for 5 GHz the stick |
| Jamming alarm | Is something disturbing the Wi-Fi? | the board; with the radio addition it notices more |
| Reach test | In which room is my Wi-Fi weak? | the USB adapter or the box's own Wi-Fi |
| Movement radar | Does something move around the box, and on which side? An experiment | the radio addition; the newer one hears all devices |

With the stick for 5 GHz the first nine work there too; without it one sentence says what is missing. You find
all of them on the page **Radio** of the dashboard and of the front panel. An opened page starts nothing,
except the live picture on the panel, which listens while it is open.

## What works today

The board keeps its own program. Some features need a small addition beside it, the **radio
addition**. It is off until Sentinel switches it on, and it sends nothing into the air.

- **Without it** the board counts alarms and says how busy the band is. The Reach test, the live
  picture, *Find it* with the USB adapter, and everything that a scan does with Kismet or the USB
  adapter work fully. The guard counts its hours but names nobody. The Jamming alarm notices only an
  almost complete loss of Wi-Fi.
- **With it** alarms are checked by themselves, devices of your network are named, and the box knows
  how many of your router's calls it hears.

[`deploy/esp-guard/README.md`](esp-guard/README.md) says how to add it, how to go back, and what
has been tried. It has been on the real board since 26 December 2026.

## One by one

### Radio guard

It says since when the box listens, on which channel, and why it was deaf in the rest of the time.
With the addition it knows after 24 hours who belongs here. From then on it tells once of each device
that no scan and no earlier day has met, and asks whether you know it. It also tells when the board
falls silent and when your router moves to another channel.

It cannot stop anybody. Phones that hide their address are only counted, and whoever is there in the first 24
hours is not reported. On 5 GHz these 24 hours begin when the stick is plugged in.

### Roll call

It holds two lists beside each other: who answered the newest scan of the whole network, and who was
heard on your Wi-Fi. Who was heard but gave no answer is named, with a careful reason ("It may
sleep"). In a scan it asks these devices once more, at most 16 of them. Who answers then becomes an
ordinary host and is checked like the others.

A scan of a single address compares nothing. It hears no cable, and 5 GHz only with the stick.

### Wi-Fi alarms

The board raises an alarm from 10 disconnect messages a second on, and an ordinary router sends that
many by itself. So the box looks at the messages: do their numbers and their strength fit your
router? It says "attack" only when at least two signs do not fit, "normal" only where it has checked,
and otherwise "not proven". It also tells of a second access point with the name of your Wi-Fi, and
when your router is gone and back.

It cannot say who or where the sender is. A careful attacker can copy the numbers. Slow attacks go unnoticed,
and so do those on a channel where nobody listens.

### Find it

Choose a device of your network and carry the box through the rooms. One word leads you, from *Very
cold* to *Very hot*. At the device press OK and choose room and spot: this place then stands on the
device's page, on the map and in the reports. A search ends by itself after 10 minutes, and a minute
after the last person has stopped looking at it.

It says nearer or farther, never a direction or a distance: walls and your own body change what is heard. It
does not follow phones or strangers, and devices on 5 GHz only with the stick.

### Ear check

A router calls "I am here" about ten times a second. The box counts how many of these calls each ear
heard: from 80 of 100 on it hears well, under 50 it hears badly. This number says what "No alarm" is
worth. *Check all ears* lets all of them count in the same minute.

Calls are slow and easy to hear, so the number is the best case. Fast or distant devices are lost earlier.

### Side doors

Lamps, plugs and cameras that cannot reach the Wi-Fi often open a hotspot of their own, some without
a password. This feature compares the hotspots that scans heard with your known devices, names the
device and says how sure that is and what to do. When several of your devices use an access point that
it does not know, it asks whether that one is yours.

It tries no password. Hotspots on 5 GHz it hears only with an adapter for it, and one that nobody hears any
more is not proven to be closed.

### Live picture of the air

While you look, the two small radios sweep the band three to nine times a second, the oftener the calmer the
air is. With the radio addition the Wi-Fi that the big antenna hears is counted ten times a second as well;
without it there is a new number every five seconds. Beside the picture stands what is probably sending: Wi-Fi
on a channel, Bluetooth, a microwave oven, a steady signal or something unknown, each with *sure*, *likely* or
*maybe*. The names come after 15 to 40 seconds. You can save examples of a minute and train a model from them
on a computer: [`docs/command-line.md`](../docs/command-line.md#other-commands).

It is slower while an example is saved and when the whole band is full. *Looking closer:* for about eight
seconds the looks are longer, because something could be an oven. *Slower for ten minutes:* the board lost
Wi-Fi frames, was late, or is hot. A scan stops the picture at once, and it goes on afterwards.

*Show* enlarges one Wi-Fi channel, the places where Bluetooth devices call, or a range of your own; the board
always listens to the whole band. *Listen closer* lends the free USB Wi-Fi adapter to one channel, for five
minutes at most, with the stick also on 5 GHz: how much of the time is used, and by which of your devices. All
others are one number, and only the first bytes of each frame are read.

*Record* keeps every look for 1, 5 or 10 minutes, also when nobody has the page open. Then the box studies it:
how busy each channel was, what was there from when to when, what changed, what comes back in a steady beat
(every 0.3 to 30 seconds) and, with the USB adapter, who used the air. Two recordings can be held side by
side, before and after you move something. It rather says nothing than something wrong, and it holds no
signals, only a yes or a no for each place. A scan ends it, and 30 are kept.

Only strong senders close by show. Brighter means more often, not stronger. The names tell the kind of sender,
never which device, and a video over Wi-Fi can look like an oven. *5 GHz* is a picture of its own, made by the
stick: it goes from channel to channel and shows how much of the time each one was in use, as wide as it was
used, and by which of your devices. It knows only Wi-Fi frames, so nothing there is called Bluetooth or an
oven. While it runs, nobody watches your own channel there.

### Jamming alarm

It learns in 6 hours what is usual at this place. Later, when Wi-Fi falls silent, it looks for a cause
that can be measured at the same time. Only silence together with strong signals is an alarm. If the
cause is not clear, it says so.

It can tell that something disturbs the Wi-Fi, not what or who, and not whether it is on purpose. A microwave
oven can look the same. On 5 GHz it tells nothing on the first day, and later only of a silence: no radio here
can measure strong signals there, so the cause stays unknown and nothing is called an alarm.

### Reach test

Walk through your home with the box, press OK at each spot and turn round once. Each spot gets one word, from
*Very strong* to *Nothing heard*. *Outside* shows where your Wi-Fi can still be heard around the house. The
last 20 walks are kept. A planned scan waits while somebody walks, for 40 minutes at most.

It measures what this box hears, not what a phone gets, and strength, not speed. 5 GHz has a word of its own
at each spot if an adapter hears it. Only the measured spots count.

### Movement radar

An experiment. A moving body changes the radio waves from the devices around, and the board measures that for
everybody on its channel: every device is a line from the box, and where lines tremble, something moves.
Switch it on, on the page **Radar**, and walk about: within seconds it says *Movement now*. After one walk
through your rooms with a phone the [plan of your home](MOVEMENT-RADAR.md#the-plan-of-the-home) shows in which
one, likely. It stays on until you switch it off, also after a restart; a scan pauses it. With the newest
addition it also finds who keeps still, by their breath. With the [ear for 5 GHz](measure/README.md) the
built-in Wi-Fi measures, too, and with an [extra ear](MOVEMENT-RADAR.md#extra-ears) a board in another room.
The page looks back up to seven days and saves what you choose.

No alarm system: a pet counts, and who keeps still is rarely found. Tell people. [More](MOVEMENT-RADAR.md).

## How warm the board is

With the radio addition the board tells the temperature inside its chip, shown beside that of the Pi as
*Sensor board*. It is always higher than that of the air around. From 75 °C on it is warm, from 90 °C on hot:
that is told like an alarm until it is below 87 °C, and the live picture becomes slower. By its maker the chip
has to stay below 125 °C.

## The ears

These words mean the same everywhere in Sentinel:

| Word | What it is |
|---|---|
| the box | this appliance |
| the board | the ESP32-S3 with its antennas |
| its big antenna | hears Wi-Fi, on one channel of 2.4 GHz at a time |
| its two small radios | notice strong signals on the whole 2.4 GHz band, but cannot read them |
| the USB adapter | hears Wi-Fi on every 2.4 GHz channel, when no scan and no other feature uses it |
| the stick for 5 GHz | the same on 5 GHz; day and night it stays on the channel of your own network there |
| the built-in Wi-Fi | when it is free and the firmware for it is installed, it measures the waves on 5 GHz for the movement radar |
| the box's own connection | the Wi-Fi link of the Pi: one strength, that of its access point |
| calls (beacons) | what an access point sends about ten times a second |

"Heard" is what the box says, never "is here" or "online". **Not heard does not mean not there.**

An adapter that a feature has borrowed goes back as soon as a scan or a hotspot needs it.

## In scans

Seven modules bring the features into a scan: `blue.radio_guard`, `blue.reach_test`,
`blue.ear_check`, `ml.air_recogniser`, `blue.jam_check`, `blue.roll_call` and `blue.side_doors`. The
README lists [which workflow runs which](../README.md#workflows). Two workflows exist only for them:

- `roll_call` listens to your Wi-Fi, scans the network and compares the two lists.
- `radio_check` only listens, for about a minute, and needs no target.

A step that cannot run leaves one line with the reason. The report has a section *Radio*: what needs a
look comes first, calm parts are folded, and the limits of all checks stand at its end. *What was not
covered* also says when the radio was disturbed, when an ear heard badly, and when the box stood at a
weak place. Of devices that it cannot name the report holds only the number.

## Settings and files

The switches are on the dashboard's Settings page, *Radio*; *Listen on 5 GHz too* is the one of the stick.
`SENTINEL_RADIO=0` switches everything off: then no feature runs, and the scans leave these steps out.

**Messages are off at first.** Switched on, they tell of an attack, of a second access point with your name
that looks bad, and of an open hotspot of your own device, at most three times a day and not in the quiet
hours, by the ways that are set up for [alerts](../docs/settings.md#alerts). The Settings page counts how many
there would have been in the last seven days. Wait for a week without a false one before you switch them on.

Everything lasting is in `data/state/radio/`, readable only for the user of Sentinel:

| File | What is in it | Small backup |
|---|---|---|
| `settings.json` | the switches, which access points are yours, whom the radar never pings | yes |
| `places.json`, `outposts.json` | where your devices stand; the extra ears of the radar, and the key of each | yes |
| `rooms.json` | the rooms of every home that the box has been in, also the deleted ones | yes |
| `motion-stands.json`, `motion-more.json` | where the box stands and stood; which rooms you watch, whom the radar asks more often, and the questions that you put away | yes |
| `device_bonds.json` in `data/state/` | which entries are one device | yes |
| `floor-plan.json`, `walks/`, `motion-rooms.json` | the plan of your home; what the radar learned on your walks through the rooms; the same as an older program wrote it | no |
| `air/` | the examples you saved for the live picture: numbers only | yes |
| `air/recordings/` | recordings of the live picture and what they showed | no, nor in the full one |
| `guard.json`, `ear5.json` | devices it has met, new ones, gaps; how long the stick has listened, and its gaps | no |
| `proof.json`, `doors.json` | the cases of the last days; the hotspots that were told already | no |
| `ears.json`, `reach.json` | how strong each ear usually hears, the last checks; the last 20 walks of the Reach test | no |
| `jam.json`, `jam-five.json` | what is usual at each place, disturbances; the same on 5 GHz | no |
| `motion-teach.json`, `motion-watch.json`, `motion-place.json`, `motion-records.json` | the examples of the radar's *Teach*; which lines it watches; where the devices stand around the box; how long its days are kept | yes |
| `radar/`, `moving.json` | the radar's days, and in `saved/` the time spans that you saved; a note while days get the right time, after the clock was wrong | no |
| `learned/`, `motion-on.json` | what the radar has learned about the waves of your devices; whether it goes on after a restart | no |
| `points.json`, `notices.json`, `fault.json` | the access points of your own network; which messages wait or were sent; why the radio addition was switched off | no |
| `events.jsonl`, `diary.jsonl`, `diary-5.jsonl` | what happened, and when the box really listened on 2.4 and on 5 GHz | no |

The full backup holds all but the recordings. What the box noted by itself it learns again: the usual in 6
hours, who belongs here in a day. A model of your own is `data/models/air.json`.

## Privacy

- Only devices of your own network are listed by name. Of strangers there are only numbers.
- An unknown device on your Wi-Fi is shown with its address, so that you can compare it. No contents
  are recorded, and no password is tried.
- The movement radar notes each second whether something moved and which lines of your own devices were
  disturbed. That stays for 7 days, or as you choose on its page (nothing, 1, 7 or 30), and what you save
  until you delete it. Nothing of strangers and nobody's breath. A read-only dashboard shows only on or off,
  and the extra ears.
- Whoever can sign in to the dashboard sees who is on your Wi-Fi now and where your devices stand.

## Not proven

Everything that needs the radio addition runs on the real board since 26 December 2026, but no real attack and
no real disturbance has been heard yet, and on 5 GHz nothing at all: no stick was there. The times of the
steps in a scan are estimates. The quick picture ran for some minutes without a lost frame, with the chip at
45 °C, but not for an hour. The closer look and the study of recordings have only met invented air. The USB
adapter has not yet counted the air time of real frames: by the source of its driver, big downloads count up
to a sixth too much. Look at these on the first evenings:

- [ ] `radio_check` ends in about a minute, and nothing in its report sounds like an alarm.
- [ ] The guard counts its hours, and the board does not restart more often than before.
- [ ] A week passes without a false "attack". Then messages may be switched on.
- [ ] The router is switched off for 3 minutes: the box says that it is gone, not that it is jammed.
- [ ] A microwave oven, music by Bluetooth and a video call get a name that fits in the live picture.
- [ ] The live picture stays quick for half an hour: no *Slower*, no restart of the board, and the
  *Sensor board* stays below 75 °C.
- [ ] A recording names the oven that ran, and from when to when. One of a quiet evening says that
  nothing stood out.
- [ ] One lamp cannot reach the Wi-Fi for 5 minutes: a survey names its hotspot.
- [ ] *Find it* leads somebody to a device who does not know where it stands.
- [ ] The Movement radar stays quiet for an hour in empty rooms, and notices most of ten walks.

## For developers

- **A feature** is one file `core/radio/part_<key>.py`, found by itself. `core/radio/engine.py` runs all of
  them in one thread and lends them the radios. Everybody else goes through `core/radio/client.py`. The
  sentences are in the feature's own word file and are written nowhere a second time.
- **Two ears.** A part gets the lines of the ears that it names (`ears = ("2.4", "5")`); the stick's come from
  `far_ear.py`, in the form the board uses. `core/ears_words.py` says what is missing.
- **What moves quickly.** The answer to a sweep and the lines `guard_live` and `guard_track` wake the
  engine between its four turns a second. Rows that move are a *flow* (`core/radio/flow.py`), of which
  a page gets only the new ones. Single sweeps go only to the feature that asked; everybody else gets
  ten of them as one (`core/radio/singles.py`).
- **A recording** (`core/radio/air_record.py`) is studied by a program of its own with low priority
  (`air_study.py`), from pure functions: `air_names`, `air_changes`, `air_repeats`; words in `air_story`.
  `tests/radio/air_evening.py` invents the air for it.
- **Its places**, found by themselves too: `dashboard/templates/radio/<key>.html` with
  `static/js/radio/<key>.js` (Radar: `js/radar/`), `display/radio_<key>.py`, `reporting/radio/<key>.py`.
- **In a scan** a module writes `stats["radio"][<key>]` with `core/radio/record.py`.
- **Tests** are in `tests/radio/`. `simboard.py` is a simulated board with simulated air and `helpers.py` a
  whole engine around it, with a clock that the test moves. Nothing is sent, and no hardware is needed.
