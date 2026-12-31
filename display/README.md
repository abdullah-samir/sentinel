# The front panel

A 1.8 inch ST7735R screen (128 x 160) and five push buttons, as a service of its own:
`python -m display`. It starts and stops scans, shows what they found, and looks after the
appliance itself. It runs beside the dashboard; neither can take the other one down.

```bash
cd ~/sentinel
venv/bin/python -m display                      # run it here; Ctrl-C ends it
venv/bin/python -m display --preview /tmp/panel # pictures of every page, without hardware
```

## Using it

| Key | What it does |
|---|---|
| LEFT, RIGHT | the page before, the next page |
| UP, DOWN | move the highlight (cyan edge), or scroll |
| OK | act on the highlighted row; the first one on System is *All pages*, a menu of them, and Overview has it too |
| LEFT on a sheet | back by one (a sheet has an arrow in its title) |
| LEFT held for 1 s | go to System; when System is already open: start the screen up again |

The line at the bottom of every page says what the keys do there. An arrow that is dim does
nothing just now.

The pages, in this order:

* **System**, where the panel starts: *All pages*, the power supply and the internet (both are
  described below), small graphs that lead to the page Live, health, stuck buttons, addresses,
  and the rows *Services* (above the graphs while one is down), *Screen* (when it goes dark, and
  whether the end of a scan or an alarm lights it up), *Tripwire*, *Set up buttons*, *About* and
  *Restart or off*. An alarm of the Tripwire or of the radio features stands above all of it, and OK
  opens the feature (see below).
* **Network**: the internet with *Restart* and *Dropouts*, another *Wi-Fi* network (both are
  described below), the *Reach test*, the Wi-Fi's signal, the addresses and every interface. The dead
  spots of a walk with the box are no dropouts.
* **Scan**: the five goals of the dashboard's scan page, *More scans* with every other workflow,
  and the last scan. OK opens the sheet of a scan; its first row starts it: OK, then hold OK. The
  other rows change one thing each, and only those are there that do something for this scan:

  | Row | What it sets |
  |---|---|
  | Depth | how far the checks go that follow up on what was found |
  | Where | a network the Pi is in, or one device that a scan has found. Watch only listens unless a network is chosen |
  | Ports | as set, by depth, 100, 1000 or all 65535 |
  | Speed | as set, gentle, normal or fast |
  | Listen | how long each step that listens does so |
  | If silent | for one device: scan it although it does not answer |

  "As set" is what the dashboard's settings and `deploy/sentinel.env` say, and the row shows what
  that comes to. A choice made here wins over both, for the scans the panel starts, and is kept
  until the panel restarts. *What it does* lists the steps and those that will be skipped, and why.
  While a scan runs, whoever started it, the page shows its step, what was found so far, *Steps*,
  *Log* and *Stop scan*. A scan that ended early, or in which nothing could be scanned, is marked
  "cut short" or "failed", and the page says why. When the scan witness is installed, one line counts
  along how many packets the scan has sent; it turns amber when one of them went where the scan was not allowed to send. Before a scan the sheet also says when the Wi-Fi is
  weak at this place, and when a radio feature is at work that the scan stops or makes wait.
* **Hotspot** and **Provisioning**: the master switch, what it amounts to in words, the
  network's data, and a *Join code* that brings a phone onto it.
* **Live**: graphs that move every second: how busy the processor is, its temperature, the memory in
  use, what is received and sent, and what goes to and from the disk. When there is a sensor board,
  also how warm it is inside and how much Wi-Fi it hears (see below).
* **Radio**: the ten radio features, one row each: what it is, the one thing to know, its colour. OK
  opens the sheet. What needs a look is named at the top, and *Radio check* at the end leads to a
  scan that only listens. An opened sheet never starts anything, except the live picture, which
  listens while it is open. What each one means: [deploy/RADIO.md](../deploy/RADIO.md).
* **Overview**: the last scan's grade, or how far the running one is; the Pi's address; one mark
  for each switch. The title is the name you gave the Pi in the dashboard's list of devices,
  or "Overview" without one.
* **Results**: what the last ended scan found: its grade in words, the counts, and the problems,
  worst first. A target marks several findings that together make a way in, a bolt what is known
  to be used in attacks. OK opens a problem: what it means, what to do, and which devices have it,
  and for one about Wi-Fi the radio feature that knows more. The row *Radio* has what the radio
  features noted during that scan. *Scan receipt* says whether a packet of the scan left the network;
  OK opens the numbers, and the devices that fell silent while they were asked.
* **Devices**: what the last scan of a network found, devices with problems first; a grey stripe
  means not, or not fully, checked. The first row chooses all, those that need attention, or the
  new ones. OK opens a device: with its place, whether it is heard on the Wi-Fi now, its own hotspot
  if it has opened one, *Scan this device* and *Find this device*. *New on Wi-Fi* and *No answer*
  lead to devices that are not in the list although they were heard.
* **Changes**: what is different from the scan before, as recorded at the end of each scan. Good
  news is green. What was not checked again is said, because it is not known to be gone. A device
  that did not answer has the reason below it when the radio knows one.
* **Wi-Fi**: what the newest scan that listened to Wi-Fi heard: alarms, your networks, those that only
  have your network's name, hotspots of your devices, the others. "No alarms" is green only when the
  sensor board heard well enough to say so; "Heard too little" means that it did not. An attack or a
  disturbance of this moment stands above that, whatever the scan has heard.
* **History**: the last 15 scans. OK opens one, with *Findings* and *Scan again*.
* **Planned**: the scans of the dashboard's schedule, the next one first, and *Start it now*. Plans
  are made and changed in the dashboard.
* **Data**: how old the data is that scans compare with, *Update now*, and which tools can run.

**The idle screen.** After three minutes without a press (*System*, *Screen* changes that) the
screen goes dark and shows, as far as it is known: the time; the last scan's grade with its age, how
many devices there are and how many of them to check, or how far the running scan is; and in small
the address with the Wi-Fi's strength, the internet (globe) or how often it was lost today, the
temperature, the supply (bolt), the free disk space, both hotspots with the number of devices in
them (the phone is the one of Provisioning), and the next planned scan. When a line is free, the
temperature of the sensor board ("ESP") stands beside the Pi's.
What needs somebody is large and in colour: low voltage, heat, no internet, a full disk or memory, a
service that is down, and the alarms of the radio features. Two of them fit; the most urgent come
first: supply, heat, Tripwire, attack, disturbed Wi-Fi, internet, open hotspot, second Wi-Fi with your name,
hot sensor board, disk, memory, services, silent sensor. "radar on" says that the movement radar runs, never what it
notices. The picture moves a little every
minute, so that nothing burns in. It is drawn once a minute, and at once when something begins or
ends. The press that wakes the panel does nothing else.

**Tripwire.** *Break-in tried* (red) and *Search noticed* (amber) name the device. A new one lights
up a dark screen and opens the sheet *Tripwire* with the whole sentence, unless *Screen* says that it
stays dark; somebody who is using the panel is not interrupted. On the sheet, *I have seen it* ends
the alarm everywhere, and the false doors are switched on or off. The rest is on the dashboard's page
Tripwire. See [deploy/TRIPWIRE.md](../deploy/TRIPWIRE.md).

**Alarms of the radio features.** Red are only three things: *Wi-Fi attack* (disconnect
messages that carry the signs of a forgery), *Wi-Fi disturbed*, and *Open hotspot* of one of your devices. Amber are *Second Wi-Fi*,
*Sensor is hot* (90 °C inside the chip; OK opens its graph, which says what to do) and *Sensor
silent*, ten minutes after the sensor board has gone quiet. "since 14:02" means that it
goes on; "at 14:02" that it is over, and a quarter of an hour later it is gone from here. A dark
screen shows an alarm but does not light up for it. Without the dashboard's service, or with
`SENTINEL_RADIO=0`, none of this is there.

**The internet.** The page Network, the row *Internet* on System, which leads there, and the idle
screen say the same about it: that it works and how often it was lost today, or what is missing and
since when. That is one of these: no network, no address from the router, a router that does not
answer, no internet behind it, names (DNS) that are not found, or a sign-in on a web page. Whether
it works is known only while the provisioning service runs.
**Restart** on the page Network (hold OK) brings the connection back without a restart of the Pi. It
has to be installed once ([deploy/README.md](../deploy/README.md#restart-network-on-the-panel)).
Meanwhile System and the idle screen say "Reconnecting". That takes four minutes at most, and longer
only when the Wi-Fi driver hangs. At the end the screen lights up and says what has helped, or what
to do. *Dropouts* counts the times without internet: the number today, the last three, and with OK
the last twenty with what was missing.

**Another Wi-Fi network.** The row *Wi-Fi* on the page Network says which one the Pi is connected to.
OK opens the saved networks that are in reach, the strongest first, with a tick on the present one;
each time it is opened, the Pi listens anew. OK on another one asks once more, and holding OK there
connects the Pi to it. The list then shows how it goes: the network, whether there is internet behind
it, or the way back. When the new network does not work (a wrong password, no address, no internet),
the Pi goes back to the one before by itself. At the end the screen lights up, and the list says how
it went, or a message when the list is not open any more. A change that was begun in the dashboard is
shown in the same way, without the message. A network that is not saved needs its password: that is on
the dashboard's page Interfaces. While a scan runs nothing can be changed, and the list says so. It all
needs the provisioning service, but not its switch: *Provisioning* may be off.

**The graphs.** On the page Live each graph shows the last two minutes. OK opens one large, with the
highest, average and lowest value, and for the processor with each core. There OK changes the length
of time: 2 minutes, 10 minutes, 1 hour, 6 hours, 24 hours. The line is the average of each column,
and a faint area behind it goes up to the highest value, so that a short peak is not lost in a long
time. The dashed line is 80 °C, from where on the Pi slows down. The scale of the three rates changes
with what there is to show; its upper end is written above the large graph. The small graphs on
System show about the last three minutes.
*Sensor board* is the temperature inside the chip of the ESP32; its dashed line is 90 °C. It needs
the radio addition on the board. *Wi-Fi heard* counts the Wi-Fi frames a second on the board's
channel and works without it. Both cards are only there once the board has said a number, and with
the first one System has four small graphs, the two temperatures ("Pi" and "ESP") side by side.

**The live picture** (page Radio) runs while the board looks at the band about ten times a second:
each row of pixels is a tenth of a second, the newest on top, four seconds in all. The bright bars
are the last second, the faint ones behind them the last minute. While the board goes slower, a row
is a second; the line below the names then says so, and what OK opens says why. The sheet draws up
to ten pictures a second then, and as soon as it is closed the panel is as quiet as before.
The panel measures every two seconds, also while the screen is dark, and every second while a graph
is on it. It keeps this in its memory only, so the graphs begin anew when the panel is started.
"Received" and "Sent" count the interface that leads to the internet; while there is none, the first
one that has an address, for example that of the Pi's own hotspot.

**The power supply.** The Pi's firmware tells of four things, whether they are so now and whether
they have been since the start: low voltage, a throttled processor, a limit on its speed, and too
much heat. The row on System names those that there were, or says "fine"; "unknown" means that the
firmware did not answer. The firmware forgets them when the Pi starts again, so what the panel had
noticed until then stays in the row for a day, with its time. OK opens what each one means, what to
do, and how often and when it was noticed, also before the last restart. Why it happened, nobody can
tell from this.

**The first start.** The software cannot know which button sits where. Press any button, then
the five it asks for, try them, and hold OK to save. The answer is kept in
`data/state/front_panel.json`; delete that file, or use *Set up buttons* on the System page,
to do it again.

**A dead or stuck button.** Then the set-up cannot be finished. It names a stuck button by its
pin, and gives up after a minute without a press. From then on every button shows the next
page, and holding one for a second starts the set-up again. To use the other four before the
fifth is repaired, write the file by hand (the pins are BCM numbers) and restart the panel:
`{"version": 1, "keys": {"left": 5, "right": 6, "up": 13, "down": 19, "ok": 21}}`

**A white screen** means that the ST7735 lost its settings, usually because its supply dipped.
The bus cannot tell the panel that. Hold LEFT for a second (that goes to System), then once more:
the second time starts the screen up again.

## What it can change, and how

Only `display/actions.py` and `display/actions_pi.py` change anything outside the panel:

* **The two switches.** OK opens a question that says what will happen. Holding OK for 1.5 s
  answers it; LEFT, or 20 s without a press, cancels. Letting go early or pressing any other
  key ends the hold. Only a press that began after the question was completely on the screen
  counts, and the button's real level is read again and again until the end. When the facts
  behind the question change while it is open, it is asked anew. The change goes through the
  checks of the dashboard's settings page, with only the switch in it. Afterwards the page
  shows what is on disk and what the service reports, not what was asked for.
* **A scan** is `python -m core.cli run WORKFLOW` with `--target`, `--profile`, `--top-ports`,
  `--timing` and `--pn` as chosen, in a process of its own; the listening time goes along as the
  engine's own variables. So the one run slot, the scope and the safety rules apply to it as to
  every other scan. What the sheet says beforehand is worked out by the engine from the same
  settings (`actions.plan`). The hold agrees to the whole request: when anything in it changes
  while OK is down, nothing starts. The scan goes on when the panel is stopped. The dashboard
  shows it as started outside the dashboard.
* **Update now** is `python -m core.cli feeds --update`, also a process of its own. The panel stays
  usable meanwhile, but no scan starts beside it.
* **Restart or off**: restart the dashboard, restart the Pi, shut down. The panel runs without root,
  so the system has to allow this first; until then the sheet offers nothing. The rule is
  `deploy/polkit/50-sentinel-panel.rules`; its first lines say how to install and remove it. It
  allows the unit `sentinel-panel.service` these three things. A scan started from the panel runs in
  the same unit, so it has the same permission. After *Shut down*, unplug the Pi only when its green
  light has gone out.
* **Restart** on the page Network starts `sentinel-network-restart.service`, a part of its own that
  works as root and takes nothing from the panel. It goes up in steps and stops at the first that
  helps: the uplink connects again; the network services restart (not when only the internet behind
  the router is gone); the driver of the built-in Wi-Fi is loaded again. The page shows the step, the
  time and the result, also after a restart of the panel. While a scan or an update of the data runs,
  a question comes first, because both use the network. The rule is
  `deploy/polkit/52-sentinel-panel-network.rules`: only this unit, only its start, and only while it
  is installed. A network that is saved is never changed by it.
* **Another Wi-Fi network.** The provisioning service is asked over its local socket to connect to one
  saved network, and it does the rest, also the way back. The panel never hears a password and changes
  no saved network. The hold agrees to this one network: when the Pi joins another one meanwhile, or a
  scan or an update of the data begins, nothing happens. Meanwhile no scan starts from the panel, and
  *Restart* waits.
* **The end of a scan.** While one runs, whoever started it, holding OK for 1.5 s asks it to
  stop, as the dashboard's Stop button and `sentinel stop` do. The panel says "Stopping" until
  the tool that is running lets go; what the scan has found by then is kept.

What the panel did, and what went wrong, is in its log: `journalctl -u sentinel-panel`.

A button that is down when the panel starts, or for more than ten seconds, counts as stuck: it
is ignored until it has been up for a second, and the System page names it.

While one change is being saved, the other switch and the scan say that the panel is busy and
take no press.

A hotspot's password is never written on the screen, in a log or in an error. The join code
contains it, as every Wi-Fi code does: whoever can photograph the screen can join.

## What it writes down

The panel keeps two records in `data/state`, whatever page is open, also while the screen is dark
and on a read-only panel: the times without internet in `panel_dropouts.json`, and what the firmware
has told of the power supply in `panel_supply.json`. (The radio features write their files in the
dashboard's service, not here; nothing about movement is written down anywhere.) The two records
hold when, how long or how often, and what it was, and no name or address of a network. Both are
written in the same way, to spare the SD card: only when there is something new, once a minute at
most, and always as a whole. What cannot be written is tried again. The Pi has no clock of its own,
so when the time comes late from the internet, the times that were noted before are put right. To
begin a record anew, stop the panel, delete the file and start the panel again.

* **Dropouts.** What is over within 20 seconds is none, nor is a *Restart* or a change to another Wi-Fi
  network, nor the first two minutes after the start of the Pi. While one lasts, its length is noted
  every five minutes. All of this comes from what the panel reads anyway, with one exception: while the
  router answers but the internet does not, the panel opens a connection to two public addresses and
  looks up two names, once a minute at most. Nothing else can tell "no internet" from "no names".
* **Power supply.** Low voltage is looked for every two seconds, as often as the kernel does, and
  the other three once a minute or so. Only what happens while the panel runs is counted, and what
  the firmware noticed before counts once.

## Settings

In `deploy/sentinel.env`:

| Name | Meaning |
|---|---|
| `SENTINEL_PANEL_READONLY=1` | show everything, change nothing. The button set-up still works: it only concerns the panel. Anything but an empty value, 0, no, off or false counts as yes. |
| `SENTINEL_TFT_SPEED_HZ` | the screen's bus clock, 100000 to 32000000. The default is the 4000000 that was proven on the bench. |

The dashboard's own read-only mode does not apply here: it protects a page on the network, this
is a button on the device.

## The service

`deploy/systemd/sentinel-panel.service` is not installed by anything. To install it:

```bash
sudo cp ~/sentinel/deploy/systemd/sentinel-panel.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-panel
journalctl -u sentinel-panel -f
```

It ends with 69 when the screen, its bus or a library is missing, and is then not started
again; with 75 when another program holds the pins of the screen or the buttons (a test script,
for example), and then it is. When the buttons cannot be used for any other reason, the pages
are shown without them, with "Buttons not available" at the bottom. Pillow, spidev, gpiozero
and lgpio come from the virtual environment or, when that does not have them, from Debian
(`python3-pil python3-spidev python3-gpiozero python3-lgpio`). Without segno only the join code
is missing.

## Adding a page

Put a file `page_<name>.py` into this folder. It is found by its name, like a plugin:

```python
from display.pages import Block, Page, page
from display.words import duration


@page
class Uptime(Page):
    name, title, order = "uptime", "Uptime", 900     # LEFT and RIGHT follow the order

    def blocks(self, m, clock):
        """What the page shows, from top to bottom. ``m`` is a display.model.Model."""
        def paint(c, box, look):
            c.text(box[0] + 6, box[1] + 14, duration(m.system.uptime), width=100)
        return [Block("uptime", 20, paint)]
```

A block has a name, a height and a function that draws it on a `Canvas` (`display/gfx.py`;
cards, switches and icons are in `display/widgets.py`). With `on_ok` it can be highlighted and
OK calls that; `hold=True` asks for 1.5 s, and `about` names what that agrees to when it can
change meanwhile. `rows` says between which lines a tall block may be cut, so that the screen
never ends in half a line. The layout, scrolling, highlight, page dots and key hint are done
for you. A file that cannot be loaded, or a page that raises an exception, costs only that page.

New data comes from a `Source` in a file `facts_<name>.py`, which runs in the background: a page
must never read a file or start a program itself. Work that somebody asked for goes through
`App.do(...)`; with `look=True` it only reads, and also runs on a read-only panel. Add a scene to a
file `preview_<name>.py` and look at it.

| File | What is in it |
|---|---|
| `app.py` | the keys, the loop, jobs, which sheet lies over which |
| `keys.py` | which pin is which key; stuck buttons |
| `pages.py`, `page_*.py`, `switch_page.py` | the pages |
| `parts.py` | ready-made rows and cards, for pages and sheets |
| `sheets.py` | what a row opens: the menu, a choice, details; LEFT goes back |
| `idle.py` | the idle screen |
| `graphs.py` | the graphs: their cards, and one of them large |
| `sonar.py` | the small sonar of the movement radar: lines, dots, the cloud, and the mark of Look round |
| `net_sheets.py` | the internet: its row and its words, Restart network, the list of dropouts |
| `wifi_sheets.py` | another Wi-Fi network: its row, the saved ones in reach, the question, how it goes |
| `supply.py` | the power supply: its row, its sheet and its words |
| `scan_setup.py` | putting a scan together |
| `pi_sheets.py` | links, data, tools, services, the screen, about, restart or off |
| `report_sheets.py` | a finding, a device, a whole scan |
| `alarms.py` | an alarm of the radio features on the idle screen, System and Overview |
| `tripwire.py` | the Tripwire: its alarm, its row, its sheet, and what lights up the dark screen |
| `receipt.py` | what a scan has sent: the line of the running one, the row and the sheet with the results |
| `radio_parts.py` | what the sheets of all radio features have in common, and their cards on other pages |
| `radio_guard.py` | Radio guard: its state and the last 24 hours, who is heard now, new devices, gaps, on and off |
| `radio_rollcall.py` | Roll call: who was heard on the Wi-Fi, but gave no answer to the last scan |
| `radio_proof.py` | Wi-Fi alarms: each with what was seen, so that it can be checked |
| `radio_find.py` | Find it: the list of devices, the meter for walking, the places |
| `radio_ears.py` | Ear check: how many of the router's calls each ear hears, what "No alarm" is worth here, and the check of a minute |
| `radio_doors.py` | Side doors: the hotspots of your own devices, each with what it means and what to do |
| `radio_air.py` | Live picture: how busy the 2.4 GHz band is, ten times a second, what that probably is, and how to read it |
| `radio_air_five.py` | the same for 5 GHz, behind the row 5 GHz: how much of the time each channel is in use. It begins only when somebody presses Show 5 GHz |
| `radio_jam.py` | the sheet of the jamming alarm, its numbers, and what the stick for 5 GHz has noticed |
| `radio_reach.py` | Reach test: the walk from room to room, and the weak spots it found |
| `radio_motion.py` | Movement radar: on, off, and whether something moves |
| `overlays.py` | the question, messages, join code, set-up |
| `facts.py`, `facts_*.py`, `model.py` | where the data comes from, and what a page gets |
| `dropouts.py`, `facts_supply.py` | what the two records hold: dropouts, the power supply |
| `records.py` | how both are written and read again |
| `actions.py`, `actions_pi.py` | everything that changes something |
| `prefs.py` | the panel's own settings, in `data/state/panel_prefs.json` |
| `gfx.py`, `widgets.py`, `words.py` | drawing and wording |
| `preview.py`, `preview_*.py` | pictures of every page and state |

The drivers are `core/hardware/st7735.py` and `core/hardware/gpio_buttons.py`. Plugins do not
get them: `build_hardware()` still returns the mocks, so a scan can never take the panel's pins.

Tests: `python -m pytest tests/display`. They need no hardware, and refuse to touch it.
