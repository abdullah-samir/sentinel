# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The panel at work: what each press does, when the picture changes, and the loop that
sleeps in between.

Only this module knows about time and threads. Everything it reacts to comes through one
queue: button events (from the GPIO library's thread), new data (from display/facts.py)
and the end of a job (from a worker thread). So presses, pages and overlays run one after
the other, in the main thread, and need no locks.

The times are ``time.monotonic()``: the Pi has no clock of its own, and the wall clock
can jump by months when it first reaches the internet.
"""
from __future__ import annotations

import logging
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Callable, Dict, List, Optional

from core.hardware.base import ButtonEvent
from display import actions, idle, overlays, prefs, sheets, tripwire
from display.facts import Facts
from display.keys import Keys, load_mapping, save_mapping
from display.model import Job, Model, Outcome, Plan, Prefs, Request, Scan
from display.pages import HOLD_S, Clock, Frame, Layout, Page, View, compose, discover
from display.switch_page import SLIDE_S

log = logging.getLogger("sentinel.panel")

HOME_S = 1.0                                # LEFT held for so long goes to the first page
SETUP_S = 1.0                               # any button, while nobody knows which is which
SPLASH_S = 10.0                             # the longest the first picture waits for data
OUTCOME_S = 1800.0                          # how long the Scan page tells how a scan ended
HOLD_FPS = 20.0
RETRY_S = 2.0                               # after the screen did not take a picture
NEWS_S = .1                                 # new data alone brings no more than ten pictures a
                                            # second; a key does not wait for that
STOP, NEWS = object(), object()


AWAKE_S = 20.0                              # between two looks whether a sheet keeps the light on


@dataclass
class Hold:
    """A button that does something once it has been down for ``need`` seconds."""
    pin: int
    since: float
    need: float
    act: Callable[["App"], None]
    shown: bool                             # does a bar on the screen fill meanwhile?


def _thread(work: Callable[[], None]) -> None:
    threading.Thread(target=work, name="panel-job", daemon=True).start()


class App:
    """``panel``: a DisplayBackend with show_image. ``buttons``: a ButtonBackend with
    is_down, or None when there is none. The other arguments are for the tests."""

    def __init__(self, config, panel, buttons, facts: Facts, *, readonly: bool = False,
                 clock: Callable[[], float] = time.monotonic,
                 now: Callable[[], datetime] = lambda: datetime.now().astimezone(),
                 spawn: Callable[[Callable[[], None]], None] = _thread,
                 pages: Optional[List[Page]] = None) -> None:
        self.config, self.panel, self.buttons, self.facts = config, panel, buttons, facts
        self.readonly, self.clock, self._now, self._spawn = readonly, clock, now, spawn
        self.pages = pages if pages is not None else discover()
        if not self.pages:
            raise RuntimeError("no page could be loaded")
        self.queue: "queue.SimpleQueue" = queue.SimpleQueue()
        self.keys = Keys()
        self.mapping = load_mapping(config) if buttons is not None else None
        self.setup_left = False             # it was started, and left without a result
        self.at = 0
        self.views: Dict[str, View] = {}
        self.overlay: Optional[overlays.Overlay] = None
        self.under: List[sheets.Sheet] = []  # the sheets below it, where LEFT goes back to
        self.job: Optional[Job] = None
        self.background: Dict[str, Job] = {}            # see do()
        self.outcome: Optional[Outcome] = None
        self.plan: Optional[Plan] = None    # of the scan that is being put together
        self.requests: Dict[str, Request] = {}          # ... as it was left, for each preset
        self.prefs: Prefs = prefs.load(config)
        self.asleep = False
        self.stopping = False
        self.started = self.last_press = clock()
        self._overlay_since = 0.0
        self._waiting: deque = deque()      # messages for when the present overlay closes
        self._seen: Optional[float] = None  # see fresh()
        self._asks: Optional[tuple] = None  # what holding OK agrees to, as last drawn
        self._hold: Optional[Hold] = None
        self._press = (0, 0.0)              # the pin and time of the press being handled
        self._slide: Optional[tuple] = None
        self._outcome_until = 0.0
        self._outcome_scan: Optional[Scan] = None      # the last scan when it was new
        self._known: Dict[str, Optional[bool]] = {}     # the switches as last seen
        self._ran = ""                      # the scan that was running when last looked at
        self.trips = None                   # the alarms of the Tripwire then (display/tripwire.py)
        self._asked: Optional[Request] = None           # what the plan is being made for
        self._logged: set = set()
        self._dirty = True                  # something else must be on the screen, at once ...
        self._new = False                   # ... or there is new data, which can wait a moment
        self._signs: Optional[tuple] = None             # what the idle screen shows, see rests()
        self._next_frame = 0.0
        self._shown_at = -NEWS_S            # when the last picture was begun

    # ----------------------------------------------------------------------- #
    # the loop
    # ----------------------------------------------------------------------- #
    def run(self) -> None:
        """Until :data:`STOP` arrives in the queue."""
        self.begin()
        while not self.stopping:
            wait = self.step()
            if self.stopping:
                break
            try:
                self.handle(self.queue.get(timeout=wait))
            except queue.Empty:
                pass

    def step(self) -> float:
        """One turn of the loop: what has arrived, what is due, a picture if it changed.
        Returns how long nothing else will be due."""
        while not self.queue.empty():
            self.handle(self.queue.get())
        t = self.clock()
        self.tick(t)
        new = self._dirty or self._new and t >= self._shown_at + NEWS_S
        if t >= self._next_frame or new and not self.rests():
            self.show(t)
        return self.idle_time(self.clock())

    def begin(self) -> None:
        if self.buttons is not None:
            self.keys.begin(self.buttons.is_down)

    def handle(self, item) -> None:
        """One thing from the queue."""
        if item is NEWS:
            self._guarded(self._news)
            if not self.asleep:
                self._new = True
                return
        elif item is STOP:
            self.stopping = True
        elif isinstance(item, ButtonEvent):
            self._button(item)
        elif callable(item):
            self._guarded(item)
        self._dirty = True

    def news(self) -> None:
        """For :class:`Facts`: there is new data. Called on its thread."""
        self.queue.put(NEWS)

    def _news(self) -> None:
        m = self.facts.model()
        for which in ("provisioning", "mgmt"):
            on, before = m.hotspot(which).on, self._known.get(which)
            if on is not None and before is not None and on != before:
                self._slide = (which, self.clock())
            self._known[which] = on
        if self.job is not None and self.job.what == "scan" and m.running:
            self.job = None                 # it has begun, and shows itself from now on
        if self.outcome is not None and m.scan != self._outcome_scan:
            self.outcome = None             # another scan has ended since
        ran, self._ran = self._ran, m.running.began if m.running else ""
        if ran and not self._ran and self.asleep and self.prefs.wake:
            self.light_up()
            self.show_page("results")
        tripwire.look_up(self, m)
        if self.overlay is not None:
            self.overlay.news(self)

    def tick(self, t: float) -> None:
        """What happens without a press: holds that are done, and time running out."""
        if self.buttons is not None and self.keys.tick(t, self.buttons.is_down):
            self._dirty = True
        hold = self._hold
        if hold is not None:
            # The button itself is asked every time: an event can get lost, a level cannot.
            down = hold.pin in self.keys.down and self.buttons.is_down(hold.pin)
            if not down or t - hold.since >= hold.need:
                self._hold, self._dirty = None, True
                if down:
                    self._guarded(lambda: hold.act(self))
        if self.overlay is not None and self.overlay.quiet_s is not None \
                and t - self._quiet_since() >= self.overlay.quiet_s:
            self._dirty = True
            self._guarded(lambda: self.overlay.quiet(self))
        if not self.asleep and self.prefs.sleep_s and t - self.last_press >= self.prefs.sleep_s:
            if self.sheet is not None and self.sheet.awake(self.model()):
                self.last_press = t - self.prefs.sleep_s + AWAKE_S      # look again then
            else:
                self.asleep = self._dirty = True
        if self.outcome is not None and t >= self._outcome_until:
            self.outcome, self._dirty = None, True

    def _quiet_since(self) -> float:
        return max(self.last_press, self._overlay_since)

    def idle_time(self, t: float) -> float:
        """How long the loop may sleep. Whatever is due wakes it, and so does the queue."""
        due = [self._next_frame]
        if self._new:
            due.append(self._shown_at + NEWS_S)
        if self._hold is not None:
            due.append(self._hold.since + self._hold.need)
        if self.overlay is not None and self.overlay.quiet_s is not None:
            due.append(self._quiet_since() + self.overlay.quiet_s)
        if not self.asleep and self.prefs.sleep_s:
            due.append(self.last_press + self.prefs.sleep_s)
        if self.outcome is not None:
            due.append(self._outcome_until)
        check = self.keys.next_check()
        if check is not None:
            due.append(check)
        return max(0.005, min(due) - t)

    # ----------------------------------------------------------------------- #
    # the picture
    # ----------------------------------------------------------------------- #
    @property
    def page(self) -> Page:
        return self.pages[self.at]

    def view(self) -> View:
        """Of the page, also while something lies over it."""
        return self.views.setdefault(self.page.name, View())

    @property
    def sheet(self) -> Optional[sheets.Sheet]:
        """The sheet that is on the screen, if one is."""
        return self.overlay if isinstance(self.overlay, sheets.Sheet) else None

    def model(self) -> Model:
        """What the facts say, and what the panel itself is doing."""
        return replace(self.facts.model(), job=self.job, slide=self._slide,
                       outcome=self.outcome, readonly=self.readonly, stuck=self.keys.stuck,
                       buttons=self.buttons is not None, keys=self.mapping or {},
                       needs_setup=self.buttons is not None and self.mapping is None,
                       setup_left=self.setup_left, plan=self.plan, prefs=self.prefs,
                       background=tuple(self.background))

    def show(self, t: float) -> None:
        """Draw, send what changed, and plan the next picture."""
        self._dirty = self._new = False
        self._shown_at = t
        shown = self.sheet.shows if self.sheet else ""
        self.facts.look_at("" if self.asleep else shown or self.page.name, self.asleep)
        if self._slide is not None and t - self._slide[1] > SLIDE_S:
            self._slide = None
        m, overlay = self.model(), self.overlay
        self._signs = None
        frame = self.frame(m, t)
        sent = self.panel.show_image(frame.img)
        now = self.clock()
        other, self._asks = frame.asks != self._asks, frame.asks
        if (other or not sent) and self._hold is not None and self._hold.shown:
            self._hold = None               # it was a yes to something else, or unseen
        if not sent:                        # nobody can see what a key would do
            self._seen = None
            self._next_frame = now + RETRY_S
            return
        if self.asleep or self._starting(m, t) or overlay is not self.overlay:
            self._seen = None               # ... or an overlay broke while it was drawn
        elif self._seen is None or other:
            self._seen = now
        rate = self._rate(m, t)
        wall = self._now()
        self._next_frame = t + 1 / rate if rate else \
            now + 60 - wall.second - wall.microsecond / 1e6 + .02

    def rests(self) -> bool:
        """Is the idle screen up, and nothing new that could not wait for the next minute?"""
        try:
            return self.asleep and self._signs == idle.signs(self.model())
        except Exception:  # noqa: BLE001 - frame() will say so
            return False

    def fresh(self, at: float) -> bool:
        """Did a press at ``at`` begin after what the screen shows now had been completely on
        it, with the same meaning? If not, it was meant for what was there before."""
        return self._seen is not None and at > self._seen

    def ask_anew(self) -> None:
        """What is on the screen now asks something else: that needs a press of its own."""
        self._seen, self._hold, self._dirty = None, None, True

    def _starting(self, m: Model, t: float) -> bool:
        return not m.ready and t - self.started < SPLASH_S

    def _rate(self, m: Model, t: float) -> float:
        """Pictures per second that are needed now, 0 = one a minute, for the clock."""
        if self.asleep:
            return 0.0
        if self._starting(m, t):
            return 4.0
        if self._hold is not None and self._hold.shown or self._slide is not None:
            return HOLD_FPS
        if self.overlay is not None:
            return self.overlay.moving
        try:
            return self.page.moving(m)
        except Exception:  # noqa: BLE001 - frame() has said so
            return 0.0

    def frame(self, m: Model, t: float) -> Frame:
        """The picture for this moment. An error in a page costs that page only."""
        clock, place = Clock(self._now(), t), (self.at, len(self.pages))
        if self.asleep:
            try:
                picture, self._signs = idle.picture(m, clock), idle.signs(m)
                return picture
            except Exception as e:  # noqa: BLE001
                self._report("the idle screen", e)
                self.asleep = False
        if self._starting(m, t):
            return overlays.splash(clock)
        held = 0.0
        if self._hold is not None and self._hold.shown:
            held = min(1.0, max(0.01, (t - self._hold.since) / self._hold.need))
        if self.overlay is not None:
            try:
                return self.overlay.draw(m, clock, held)
            except Exception as e:  # noqa: BLE001
                self._report(f"the {type(self.overlay).__name__} overlay", e)
                self.close()
        if self.page.source in m.failed:    # facts.py has logged why
            return overlays.broken(self.page.title, place, m)
        try:
            return compose(self.page, m, clock, self.view(), place=place, held=held)
        except Exception as e:  # noqa: BLE001
            self._report(f"the page {self.page.name}", e)
            return overlays.broken(self.page.title, place, m)

    def _report(self, what: str, e: Exception) -> None:
        """Log an error once, not twenty times a second."""
        key = (what, type(e).__name__)
        if key not in self._logged:
            self._logged.add(key)
            log.error("%s failed: %s (logged once)", what, type(e).__name__, exc_info=e)

    def _guarded(self, act: Callable[[], None]) -> None:
        """An error in what a key or a job asks for is reported and changes nothing else."""
        try:
            act()
        except Exception as e:  # noqa: BLE001
            self._report("an action", e)

    # ----------------------------------------------------------------------- #
    # the buttons
    # ----------------------------------------------------------------------- #
    def _button(self, ev: ButtonEvent) -> None:
        what = self.keys.event(ev)
        if what == "press" or (self._hold is not None and self._hold.pin == ev.pin):
            self._hold = None               # let go early, or another key: neither is a yes
        if what != "press":
            return
        self.last_press = ev.at
        self._press = (ev.pin, ev.at)
        if self.asleep:                     # this press only wakes the panel
            self.asleep = False
            return
        if self._starting(self.facts.model(), ev.at):
            return                          # nothing to press on yet
        if self.overlay is not None and self.overlay.raw:
            self._guarded(lambda: self.overlay.press_pin(self, ev.pin, ev.at))
            return
        if self.mapping is None:
            self._guarded(self._any_button)
            return
        key = next((k for k, pin in self.mapping.items() if pin == ev.pin), "")
        if key:
            self._guarded(lambda: self._key(key, ev.at))

    def _any_button(self) -> None:
        """Nobody knows yet which key this is. The first press starts the set-up. When that
        was left (one dead button and it cannot be finished), every button turns the pages,
        so that the panel is still of use, and starts the set-up again when it is held."""
        if not self.setup_left:
            self.start_setup()
            return
        if self.overlay is not None:
            self.close()
        else:
            self._turn_to(self.at + 1)
        self.hold_for(SETUP_S, App.start_setup)

    def _key(self, key: str, at: float) -> None:
        home = self.at == 0 and self.overlay is None
        if self.overlay is not None:
            self.overlay.press(self, key, at)
        elif key in ("left", "right"):
            self._turn_to(self.at + (1 if key == "right" else -1))
        else:
            self.act(key)
        if key == "left" and self._hold is None:
            self.hold_for(HOME_S, App._refresh if home else App.go_home)

    def _turn_to(self, at: int) -> None:
        self.at = at % len(self.pages)
        self.ask_anew()

    def _layout(self) -> Optional[Layout]:
        """What the sheet, or without one the page, consists of now. None when its data cannot
        be read, or when something else lies over it."""
        m, clock = self.model(), Clock(self._now(), self.clock())
        if self.overlay is None and self.page.source not in m.failed:
            layout = Layout(self.page.blocks(m, clock))
        elif self.sheet is not None:
            layout = Layout(self.sheet.blocks(m, clock))
        else:
            return None
        layout.settle(self._shown())
        return layout

    def _shown(self) -> View:
        return self.sheet.view if self.sheet else self.view()

    def act(self, key: str) -> None:
        """UP, DOWN and OK on the rows of the sheet or page. On a sheet, RIGHT goes further
        in, like OK, but never does what has to be held."""
        layout, view = self._layout(), self._shown()
        if layout is None:
            return
        if key in ("up", "down"):
            layout.move(view, -1 if key == "up" else 1)
            return
        block = layout.focused(view)
        if block is None:
            if self.overlay is None and self.page.on_ok is not None:
                self.page.on_ok(self)
        elif not block.hold:
            block.on_ok(self)
        elif key == "right":
            return
        elif block.asks == self._asks and self.fresh(self._press[1]):
            # Compared with the picture: on a busy Pi the hold can be over before the next one.
            self.hold_for(HOLD_S, lambda app: app._held(block.asks), shown=True)

    def _held(self, asked: tuple) -> None:
        """OK was held on a row. That counts if the row is still there and means the same."""
        layout = self._layout()
        block = layout and layout.focused(self._shown())
        if block is not None and block.asks == asked:
            block.on_ok(self)

    def hold_for(self, seconds: float, act: Callable[["App"], None], *,
                 shown: bool = False) -> None:
        """Do ``act`` when the button that is being pressed now stays down for so long."""
        pin, at = self._press
        self._hold = Hold(pin, at, seconds, act, shown)

    # ----------------------------------------------------------------------- #
    # what pages and overlays can ask for
    # ----------------------------------------------------------------------- #
    def open(self, overlay: overlays.Overlay) -> None:
        """Put something over the page. A sheet stays below it and comes back afterwards."""
        if self.sheet is not None:
            self.under.append(self.sheet)
        self.overlay, self._overlay_since = overlay, self.clock()
        self.ask_anew()

    def close(self) -> None:
        self.overlay = self.under.pop() if self.under else None
        self._overlay_since = self.clock()
        self.ask_anew()
        if self._waiting and (self.overlay is None or self.sheet):
            self.open(self._waiting.popleft())

    def tell(self, message: overlays.Message) -> None:
        """Show a message, over a sheet as well, but once nothing else is in the way."""
        if self.overlay is None or self.sheet:
            self.open(message)
        else:
            self._waiting.append(message)

    def light_up(self) -> None:
        """Somebody has waited for what is shown now: the screen goes on, as after a press."""
        self.asleep, self.last_press = False, self.clock()

    def go_home(self) -> None:
        """Leave everything and turn to the first page, which is System."""
        self._turn_to(0)
        self.under.clear()
        if not isinstance(self.overlay, overlays.Message):      # nobody has read that yet
            self.close()

    def show_page(self, name: str) -> None:
        """Leave every sheet and turn to that page."""
        at = next((i for i, p in enumerate(self.pages) if p.name == name), None)
        if at is not None:
            self.go_home()
            self._turn_to(at)

    def open_menu(self) -> None:
        self.open(sheets.Menu(self.pages, self.page.name))

    def do(self, what: str, work: Callable[[], object], done: Callable[[object], None], *,
           background: bool = False, look: bool = False) -> bool:
        """Run ``work()`` in a thread, then ``done(its result)`` here; None as the result when it
        broke. Only one job at a time, except for the ones in the ``background``: they take
        long and get in nobody's way, and the model names them. ``look``: it only reads for a
        moment, so it keeps nothing waiting and also runs on a read-only panel. False: not
        started."""
        jobs = self.background
        if not look and (self.readonly or (
                what in jobs if background else self.job is not None)):
            return False
        if background:
            jobs[what] = Job(what, self.clock())
        elif not look:
            self.job = Job(what, self.clock())

        def ended(result: object) -> None:
            if background:
                jobs.pop(what, None)
            elif not look:
                self.job = None
            done(result)

        def run() -> None:
            result = None
            try:
                result = work()
            finally:
                self.queue.put(lambda: ended(result))
        self._spawn(run)
        return True

    def set_prefs(self, **changes) -> None:
        self.prefs = replace(self.prefs, **changes)
        if not prefs.save(self.config, self.prefs):
            self.tell(overlays.Message("Not saved", (
                "The choice holds until the panel is started again. It could not be saved: the "
                "disk may be full.",)))

    def _refresh(self) -> None:
        """LEFT held on the first page: start the screen up again. It goes white and stays white
        when its supply dips; nothing on the bus tells, but the user can see it."""
        self.go_home()
        self.panel.restart()

    def ask_switch(self, which: str) -> None:
        if self.job is None:
            self.open(overlays.Dialog(actions.question(which, self.model())))

    def do_switch(self, which: str, turn_on: bool) -> None:
        """The user has confirmed. The checks take seconds, so a worker thread does it."""
        self.close()
        if self.job is not None or self.readonly:
            return
        self.job = Job(which, self.clock())

        def work() -> None:
            answer = actions.Answer(False, ("The change failed.",))
            try:
                answer = actions.switch(self.config, which, turn_on, readonly=self.readonly)
                # what is on disk now, and what the service makes of it
                self.facts.refresh("switches", "status", "clients")
            finally:
                self.queue.put(lambda: self._switched(which, answer))
        self._spawn(work)

    def _switched(self, which: str, answer: actions.Answer) -> None:
        self.job = None
        if not answer.ok:
            self.tell(overlays.Message("Not changed", answer.lines))
        elif answer.lines:
            self.tell(overlays.Message("Saved, but", answer.lines))

    def show_code(self, which: str) -> None:
        try:
            self.open(overlays.Code(actions.join_code(self.config, which), which))
        except actions.NoCode as e:
            self.open(overlays.Message("No join code", e.args))

    def prepare(self, request: Request, *, anew: bool = False) -> None:
        """Have the engine work out what this scan would do; the model has the plan once it is
        known. Asking twice for the same one costs nothing, unless ``anew``."""
        if request == self._asked and not anew:
            return
        self._asked, self.plan = request, None

        def work() -> None:
            plan = Plan(request, problem="")
            try:
                plan = actions.plan(self.config, request)
            finally:
                self.queue.put(lambda: self._planned(plan))
        self._spawn(work)

    def _planned(self, plan: Plan) -> None:
        if plan.request == self._asked:     # and not one that was asked for before that
            self.plan = plan

    def start(self, request: Request) -> None:
        """Start the scan that the screen named when it was asked for."""
        if self.readonly or self.job is not None or self.background \
                or self.facts.model().running:
            return
        self.job, self.outcome = Job("scan", self.clock()), None
        before = self.facts.model().scan

        def work() -> None:
            outcome = Outcome(False, "The scan could not be started.")
            try:
                outcome = actions.scan(self.config, request)
                self.facts.refresh("scan")
            finally:
                self.queue.put(lambda: self._scanned(outcome, before))
        self._spawn(work)

    def stop_scan(self, began: str) -> None:
        """Ask the scan that began then to end. The page says "Stopping" until it has."""
        if self.readonly or self.job is not None:
            return
        self.job = Job("stop", self.clock())

        def work() -> None:
            asked = False
            try:
                asked = actions.stop_scan(self.config, began)
                self.facts.refresh("scan")
            finally:
                self.queue.put(lambda: self._asked_to_stop(began, asked))
        self._spawn(work)

    def _asked_to_stop(self, began: str, asked: bool) -> None:
        self.job = None
        running = self.facts.model().running
        if not asked and running is not None and running.began == began:
            self.tell(overlays.Message("Not stopped", (
                "The scan could not be asked to stop.", "Stop it in the dashboard.")))

    def _scanned(self, outcome: Outcome, before: Optional[Scan]) -> None:
        """The scan is over. When there is a new record, the page shows it: how it went, or
        what went wrong. Then the panel has nothing to add."""
        if self.job is not None and self.job.what == "scan":
            self.job = None
        scan = self.facts.model().scan
        if scan is not None and scan != before and (scan.reason or outcome.ok):
            return
        self.outcome, self._outcome_until = outcome, self.clock() + OUTCOME_S
        self._outcome_scan = scan

    def start_setup(self) -> None:
        if self.buttons is not None:
            self.open(overlays.Setup())

    def leave_setup(self) -> None:
        """Nobody goes on with it. What was stored before, if anything, still holds."""
        self.setup_left = True
        self.go_home()

    def set_mapping(self, mapping: Dict[str, int]) -> bool:
        if not save_mapping(self.config, mapping):
            return False
        self.mapping = dict(mapping)
        return True
