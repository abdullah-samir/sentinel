# The ten radio features

Sentinel listens to the 2.4 GHz radio around it, day and night, and tells you about your own
network: whether an attack alarm came from your own router, who is there, where a device stands, where
the Wi-Fi is weak. It hears with the ESP32-S3 board, the USB Wi-Fi adapter and the box's own Wi-Fi
connection. The features run inside the dashboard's service, because it owns the cable to the board; the
front panel, the scans and the command line read what they show.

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
| Live picture of the air | What is sending on 2.4 GHz right now? | the board |
| Jamming alarm | Is something disturbing the Wi-Fi? | the board; with the radio addition it notices more |
| Reach test | In which room is my Wi-Fi weak? | the USB adapter or the box's own Wi-Fi |
| Movement radar | Does something move around the box, and on which side? An experiment | the radio addition; the newer one hears all devices |

You find all of them on the page **Radio** of the dashboard and of the front panel. An opened page
starts nothing, except the live picture on the panel, which listens while it is open.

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

It cannot stop anybody. Phones that hide their address are only counted, and whoever is there in the
first 24 hours is not reported.

### Roll call

It holds two lists beside each other: who answered the newest scan of the whole network, and who was
heard on your Wi-Fi. Who was heard but gave no answer is named, with a careful reason ("It may
sleep"). In a scan it asks these devices once more, at most 16 of them. Who answers then becomes an
ordinary host and is checked like the others.

A scan of a single address compares nothing. It hears no cable and no 5 GHz.

### Wi-Fi alarms

The board raises an alarm from 10 disconnect messages a second on, and an ordinary router sends that
many by itself. So the box looks at the messages: do their numbers and their strength fit your
router? It says "attack" only when at least two signs do not fit, "normal" only where it has checked,
and otherwise "not proven". It also tells of a second access point with the name of your Wi-Fi, and
when your router is gone and back.

It cannot say who or where the sender is. A careful attacker can copy the numbers. Slow attacks and
attacks on other channels go unnoticed.

### Find it

Choose a device of your network and carry the box through the rooms. One word leads you, from *Very
cold* to *Very hot*. At the device press OK and choose room and spot: this place then stands on the
device's page, on the map and in the reports. A search ends by itself after 10 minutes, and a minute
after the last person has stopped looking at it.

It says nearer or farther, never a direction or a distance: walls and your own body change what is
heard. It does not follow phones, strangers or devices on 5 GHz.

### Ear check

A router calls "I am here" about ten times a second. The box counts how many of these calls each ear
heard: from 80 of 100 on it hears well, under 50 it hears badly. This number says what "No alarm" is
worth. *Check all ears* lets all of them count in the same minute.

Calls are slow and easy to hear, so the number is the best case. Fast or distant devices are lost
earlier.

### Side doors

Lamps, plugs and cameras that cannot reach the Wi-Fi often open a hotspot of their own, some without
a password. This feature compares the hotspots that scans heard with your known devices, names the
device and says how sure that is and what to do. When several of your devices use an access point that
it does not know, it asks whether that one is yours.

It hears no hotspot on 5 GHz and tries no password. A hotspot that nobody hears any more is not proven
to be closed.

### Live picture of the air

While you look, the two small radios sweep the band three to nine times a second, the oftener the
calmer the air is, and the picture moves with them. With the radio addition the Wi-Fi that the big
antenna hears is counted ten times a second as well; without it there is a new number every five
seconds. Beside the picture stands what is probably sending: Wi-Fi on a channel, Bluetooth, a
microwave oven, a steady signal or something unknown, each with *sure*, *likely* or *maybe*. The names
come after 15 to 40 seconds. You can save examples of a minute and train a model from them on a
computer: [`docs/command-line.md`](../docs/command-line.md#other-commands).

It is slower while an example is saved and when the whole band is full. *Looking closer:* quick looks
do not show that an oven follows the mains, so when something could be one, longer looks follow for
about eight seconds. *Slower for ten minutes:* the board lost Wi-Fi frames, was late, or is hot. If
that does not help, the picture ends. A scan stops it at once, and it goes on afterwards.

*Show* enlarges one Wi-Fi channel, the places where Bluetooth devices call, or a range of your own. It
is the same picture larger: the board always listens to the whole band. *Listen closer* lends the free
USB Wi-Fi adapter to one channel, for five minutes at most: how much of the time is used, and by which
of your devices. All others are one number, and only the first bytes of each frame are read.

*Record* keeps every look for 1, 5 or 10 minutes, also when nobody has the page open. Then the box
studies it: how busy each channel was, what was there from when to when, what changed, what comes back
in a steady beat (every 0.3 to 30 seconds) and, with the USB adapter, who used the air. Two recordings
can be held side by side, before and after you move something. It rather says nothing than something
wrong. A recording is no recording of the signals: for each place it holds a yes or a no, about ten
times a second. A scan ends it, a power cut costs only the one that runs, and 30 are kept.

Only strong senders close by show. Brighter means more often, not stronger. The names tell the kind of
sender, never which device, and a video over Wi-Fi can look like an oven.

### Jamming alarm

It learns in 6 hours what is usual at this place. Later, when Wi-Fi falls silent, it looks for a cause
that can be measured at the same time. Only silence together with strong signals is an alarm. If the
cause is not clear, it says so.

It can tell that something disturbs the Wi-Fi, not what or who, and not whether it is done on purpose.
A microwave oven can look the same.

### Reach test

Walk through your home with the box, press OK at each spot and turn round once. Each spot gets one
word, from *Very strong* to *Nothing heard*. *Outside* shows where your Wi-Fi can still be heard
around the house. The last 20 walks are kept. A planned scan waits while somebody walks, for 40
minutes at most.

It measures what this box hears on 2.4 GHz, not what a phone gets, and strength, not speed. Only the
measured spots count.

### Movement radar

An experiment. A moving body changes the shape of the radio waves that arrive from the devices around.
The board measures that for everybody on its channel, so every device is a line from the box, and where
lines become restless, something moves. Switch it on and walk through the room: within some seconds it
says *Movement now*, how much, and over whose lines. It says *Quiet now* some seconds after the last
movement, and *Cannot tell now* when too little is heard.

**Nothing has to be prepared.** No scan, no list, no certain network. Whatever can be heard joins by
itself and leaves after ten silent minutes: devices of your network, its access points, and senders of
other networks, which are only lights without an address. It finds the usual restlessness of each line by itself.
Not on a Wi-Fi, by cable, on 5 GHz or on another channel than the board it still works with what it
hears, and one sentence says what would give more. It stays on until you switch it off. A scan, *Find
it* and the *Reach test* only pause it; a restart of the board ends it.

**What makes it better:**

- *Look round.* One antenna knows no direction, but your body does: hold the box at your chest and turn
  with the mark, 40 seconds round and 40 back. What faces you arrives strongest. A direction counts only
  when both turns say the same; all others stand on the outer edge. When the box is moved, this is
  forgotten. You can also drag a device to its place.
- *Phones.* A phone that is carried becomes a dot that moves, when just one is carried and something
  moves in just one place. With the page open it can tell its steps and compass.
- *The other radios.* The USB adapter, while somebody looks at the radar and nobody else needs it, hears
  the same devices and confirms or doubts a line. The two small radios tell a microwave oven from a movement.
- *Teach.* It never guesses how many people there are. "At least" is the larger of the places with
  movement and the phones that are carried. A number needs a lesson: a minute for each number of people,
  then all of it once more. The second round is the examination: each number must be right in 7 of 10
  pieces, else nothing is said. Rooms are taught the same way.

**The pings.** It sends small pings to the devices of the network that the box is on, 45 a second for
all together, and up to 200 while answers stay as quick as before and nothing is lost. At the first sign
that somebody suffers it halves them. Devices that must be left alone stand in
`data/state/radio/settings.json` under `leave_alone`, by address or hardware address; a smart-home hub
is always left alone. When it hears a device of your network that no scan has found, it asks once through
the 254 addresses around the router, two a second, to learn which one it has.

It is no alarm system. The cloud is where waves change, not a person. It misses who sits still, a fan or
a pet counts too, and near and far is only the strength. Tell the people there that it is on.

## How warm the board is

With the radio addition the board tells the temperature inside its chip. The dashboard and the panel
show it beside that of the Pi, as *Sensor board*. It is always higher than that of the air around.
From 75 °C on it is warm, from 90 °C on hot: that is told like an alarm until it is below 87 °C, and
the live picture becomes slower. By its maker the chip has to stay below 125 °C.

## The ears

These words mean the same everywhere in Sentinel:

| Word | What it is |
|---|---|
| the box | this appliance |
| the board | the ESP32-S3 with its antennas |
| its big antenna | hears Wi-Fi, on one channel of 2.4 GHz at a time |
| its two small radios | notice strong signals on the whole 2.4 GHz band, but cannot read them |
| the USB adapter | hears Wi-Fi on every 2.4 GHz channel, when no scan and no other feature uses it |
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

The switches are on the dashboard's Settings page, *Radio*. `SENTINEL_RADIO=0` switches everything
off: then no feature runs, and the scans leave these steps out.

**Messages are off at first.** Switched on, they tell of an attack, of a second access point with your
name that looks bad, and of an open hotspot of your own device, at most three times a day and not in
the quiet hours. They go through the ways that are set up for [alerts](../docs/settings.md#alerts).
The Settings page counts how many there would have been in the last seven days. Wait for a week
without a false one before you switch them on.

Everything lasting is in `data/state/radio/`, readable only for the user of Sentinel:

| File | What is in it | Small backup |
|---|---|---|
| `settings.json` | the switches, and which access points are yours | yes |
| `places.json` | where your devices stand | yes |
| `air/` | the examples you saved for the live picture: numbers only | yes |
| `air/recordings/` | recordings of the live picture and what they showed | no, nor in the full one |
| `guard.json` | devices it has met, new ones, gaps | no |
| `proof.json` | the cases of the last days | no |
| `doors.json` | the hotspots that were told already | no |
| `ears.json` | how strong each ear usually hears, the last checks | no |
| `jam.json` | what is usual at each place, disturbances | no |
| `reach.json` | the last 20 walks | no |
| `points.json` | the access points of your own network | no |
| `notices.json` | which messages wait or were sent | no |
| `events.jsonl`, `diary.jsonl` | what happened, and when the box really listened | no |
| `fault.json` | why the radio addition was switched off | no |

The full backup holds all but the recordings. What the box noted by itself it learns again: the usual
in 6 hours, who belongs here in a day. A model of your own is `data/models/air.json`.

## Privacy

- Only devices of your own network are listed by name. Of strangers there are only numbers.
- An unknown device on your Wi-Fi is shown with its address, so that you can compare it. No contents
  are recorded, and no password is tried.
- What the movement radar sees is written down nowhere: in no file, no report, no history. Only the
  examples of *Teach* are kept, as numbers without a time, until the box is moved or you delete them.
  A read-only dashboard shows only whether it is on.
- Whoever can sign in to the dashboard sees who is on your Wi-Fi now and where your devices stand.

## Not proven

Everything that needs the radio addition has met a simulated board and, since 26 December 2026, the
real one, but no whole day has passed yet. No real attack and no real disturbance has been heard by
these features. The times of the steps in a scan are estimates.

The quick picture ran on the real board for some minutes, ten looks a second, without a lost frame or
a late heartbeat; the chip said 45 °C. An hour of it has not been measured, nor how exact that number
is. The closer look has only met an invented oven, and the study of recordings only invented air:
there it found nothing false in some hundred ordinary evenings. The USB adapter has not yet counted
the air time of real frames; by the source of its driver, big downloads count up to a sixth too much.
Look at these on the first evenings:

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
- [ ] The Movement radar stays quiet for an hour in empty rooms, and notices most of ten walks. With the
  lines of all devices, directions, clouds, phones and *Teach* it has only met invented rooms so far.
- [ ] After *Look round* somebody walks about with his phone: the cloud is on his side in more than two of
  three seconds.

## For developers

- **A feature** is one file `core/radio/part_<key>.py`, found by itself. `core/radio/engine.py` runs
  all of them in one thread and lends them the radios. Everybody else goes through
  `core/radio/client.py`. The sentences are in the feature's own word file and are written nowhere a
  second time.
- **What moves quickly.** The answer to a sweep and the lines `guard_live` and `guard_track` wake the
  engine between its four turns a second. Rows that move are a *flow* (`core/radio/flow.py`), of which
  a page gets only the new ones. Single sweeps go only to the feature that asked; everybody else gets
  ten of them as one (`core/radio/singles.py`).
- **A recording** (`core/radio/air_record.py`) is studied by a program of its own with low priority
  (`air_study.py`), from pure functions: `air_names`, `air_changes`, `air_repeats`; words in `air_story`.
  `tests/radio/air_evening.py` invents the air for it.
- **Its places**, found by themselves too: `dashboard/templates/radio/<key>.html` with
  `static/js/radio/<key>.js`, `display/radio_<key>.py`, and `reporting/radio/<key>.py`.
- **In a scan** a module writes `stats["radio"][<key>]` with `core/radio/record.py`.
- **Tests** are in `tests/radio/`. `simboard.py` is a simulated board with simulated air and
  `helpers.py` a whole engine around it, with a clock that the test moves. Nothing is sent, and no
  hardware is needed.
