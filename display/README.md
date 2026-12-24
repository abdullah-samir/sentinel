# The front panel

A 1.8 inch ST7735R screen (128 x 160) and five push buttons, as a service of its own:
`python -m display`. It shows the state of the appliance and moves the two hotspot master
switches. It runs beside the dashboard; neither can take the other one down.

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
| OK | act on the highlighted row |
| LEFT held for 1 s | go to Home; when Home is already open: start the screen up again |

The line at the bottom of every page says what the keys do there. An arrow that is dim does
nothing just now.

* **Home**: the last scan's grade, or the scan that is running; the Pi's address; one mark
  for each switch. The title is the name you gave the Pi in the dashboard's list of devices,
  or "Sentinel" without one.
* **Provisioning** and **Hotspot**: the master switch, what it amounts to in words, the
  network's data, and a *Join code* that brings a phone onto it.
* **Scan**: the last scan or the running one, whoever started it. A scan that ended early, or
  in which nothing could be scanned, is marked "cut short" or "failed", here and on Home, and
  the page says why. Holding OK starts a quick scan of the network named under it. When none is
  named, it is not clear which one is meant; the panel then says why no scan was started.
* **System**: health, addresses, low voltage, stuck buttons, and *Set up buttons*.

After three minutes without a press only a dim clock is left. The press that wakes the panel
does nothing else.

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
The bus cannot tell the panel that. Hold LEFT for a second (that goes to Home), then once more:
the second time starts the screen up again.

## What it can change, and how

Only `display/actions.py` changes anything:

* **The two switches.** OK opens a question that says what will happen. Holding OK for 1.5 s
  answers it; LEFT, or 20 s without a press, cancels. Letting go early or pressing any other
  key ends the hold. Only a press that began after the question was completely on the screen
  counts, and the button's real level is read again and again until the end. When the facts
  behind the question change while it is open, it is asked anew. The change goes through the
  checks of the dashboard's settings page, with only the switch in it. Afterwards the page
  shows what is on disk and what the service reports, not what was asked for.
* **A quick scan** is `python -m core.cli run quick_recon --target=...` in a process of its
  own, for the network that the page named. So the one run slot, the scope and the safety
  rules apply to it as to every other scan. It goes on when the panel is stopped. The dashboard
  shows it as started outside the dashboard.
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

New data comes from a `Source` in `display/facts.py`, which runs in the background: a page must
never read a file or start a program itself. Add a scene to `display/preview.py` and look at it.

| File | What is in it |
|---|---|
| `app.py` | the keys, the loop, jobs, which sheet lies over which |
| `keys.py` | which pin is which key; stuck buttons |
| `pages.py`, `page_*.py`, `switch_page.py` | the pages |
| `parts.py` | ready-made rows and cards, for pages and sheets |
| `sheets.py` | what a row opens: the menu, a choice, details; LEFT goes back |
| `scan_setup.py` | putting a scan together |
| `pi_sheets.py` | links, data, tools, services, the screen, about, power |
| `report_sheets.py` | a finding, a device, a whole scan |
| `overlays.py` | the question, messages, join code, set-up, ambient page |
| `facts.py`, `facts_*.py`, `model.py` | where the data comes from, and what a page gets |
| `actions.py`, `actions_pi.py` | everything that changes something |
| `prefs.py` | the panel's own settings, in `data/state/panel_prefs.json` |
| `gfx.py`, `widgets.py`, `words.py` | drawing and wording |
| `preview.py`, `preview_*.py` | pictures of every page and state |

The drivers are `core/hardware/st7735.py` and `core/hardware/gpio_buttons.py`. Plugins do not
get them: `build_hardware()` still returns the mocks, so a scan can never take the panel's pins.

Tests: `python -m pytest tests/display`. They need no hardware, and refuse to touch it.
