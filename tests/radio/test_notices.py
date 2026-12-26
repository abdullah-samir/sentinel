# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which events of the radio features become a message, how few, and when. Nothing is sent."""
import time
from datetime import datetime

import pytest

from core.config import Config
from core.radio import client, files, history, notices, settings
from core.radio.notices import A_DAY, LATE, Sender, would_have_sent

NOON = datetime(2027, 1, 15, 12, 0).timestamp()
MINUTE, HOUR, DAY = 60.0, 3600.0, 86400.0


def attack(at: float = NOON) -> dict:
    return {"at": at, "part": "proof", "kind": "attack", "level": "bad",
            "title": "Probably an attack on your Wi-Fi",
            "detail": "Messages in the name of 02:00:00:00:00:01 do not fit it.", "data": {}}


def door(at: float = NOON, name: str = "hall lamp", level: str = "bad") -> dict:
    return {"at": at, "part": "doors", "kind": "door_open", "level": level,
            "title": f"{name} opened its own hotspot, without a password", "detail": "",
            "data": {"devices": [name], "ids": []}}


class Post:
    """The channels, and a clock that the test turns."""

    def __init__(self, tmp_path, *, switch: bool = True, **config) -> None:
        self.config = Config(root=tmp_path, **{
            "alert_enabled": True, "alert_webhook_url": "https://hook.invalid/secret", **config})
        settings.save(self.config, notify=switch)
        self.now, self.out, self.fails = NOON, [], {}
        self.sender = self.new()

    def new(self) -> Sender:
        self.sender = Sender(self.config, clock=lambda: self.now, send=self.send)
        return self.sender

    def send(self, cfg, title, detail, items, only) -> dict:
        way, = only
        if not self.fails.get(way):
            self.out.append((way, title, detail))
        return {way: self.fails.get(way, "")}

    def tell(self, event: dict, at: float) -> None:
        self.now = at
        self.sender.told({**event, "at": at})
        self.sender.turn()

    def wait(self, seconds: float, step: float = MINUTE) -> None:
        end = self.now + seconds
        while self.now < end:
            self.now += step
            self.sender.turn()

    def stored(self) -> dict:
        return files.read_json(notices.path(self.config), {})


@pytest.fixture
def post(tmp_path):
    return Post(tmp_path)


def test_an_attack_is_told_at_once_with_its_time_and_without_an_address(post):
    post.tell(attack(), NOON)
    (way, title, detail), = post.out
    assert way == "webhook" and title == \
        "Forged disconnect messages in the name of your router, 12:00"
    assert "02:00" not in title + detail and "secret" not in title + detail


def test_forty_attacks_in_an_hour_are_one_message(post):
    for i in range(40):
        post.tell(attack(), NOON + i * 90)
    assert len(post.out) == 1


def test_after_a_pause_it_is_a_new_story(post):
    post.tell(attack(), NOON)
    post.tell(attack(), NOON + 11 * MINUTE)
    assert len(post.out) == 2


@pytest.mark.parametrize("event", [
    door(level="warn"), {**attack(), "kind": "twin", "level": "warn"},
    {**attack(), "level": "note"}, {**attack(), "kind": "router_gone"},
    {**attack(), "part": "jam", "kind": "jam"},
    {**attack(), "part": "motion"}, {**attack(), "part": "guard", "kind": "new_device"},
    {**attack(), "at": "noon"}, {**attack(), "part": ["proof"]}, {}, None, 7])
def test_everything_else_is_told_to_nobody(post, event):
    post.sender.told(event)
    post.sender.turn()
    assert not post.out and not notices.path(post.config).exists()


def test_hotspots_of_several_devices_come_together(post):
    post.tell(door(name="hall lamp"), NOON)
    post.tell(door(name="plug"), NOON + 2 * MINUTE)
    post.tell(door(name="camera"), NOON + 4 * MINUTE)
    assert len(post.out) == 1
    post.wait(10 * MINUTE)
    assert len(post.out) == 2
    assert post.out[1][1] == "2 alarms about your Wi-Fi"
    assert "plug opened" in post.out[1][2] and "camera opened" in post.out[1][2]


def test_no_more_than_three_a_day_and_the_third_says_so(post):
    for i in range(8):
        post.tell(attack(), NOON + i * HOUR)
    assert len(post.out) == A_DAY == 3
    assert [notices.LAST in detail for _w, _t, detail in post.out] == [False, False, True]
    post.tell(attack(), NOON + DAY + HOUR)
    assert len(post.out) == 4


def test_the_quiet_hours_over_midnight_give_one_message_at_their_end(post):
    settings.save(post.config, quiet_hours="22:00-07:00")
    night = NOON + 11 * HOUR                              # 23:00
    post.tell(attack(), night)
    post.tell(door(), night + 3 * HOUR)                   # 02:00
    post.new()                                            # a restart in the night
    post.wait(4 * HOUR + 58 * MINUTE)
    assert not post.out
    post.wait(4 * MINUTE)
    (_way, title, detail), = post.out
    assert title == "2 alarms about your Wi-Fi" and "15 Jan, 23:00" in detail


def test_without_a_connection_it_waits_and_then_says_that_it_is_late(post):
    post.fails["webhook"] = "ConnectError"
    post.tell(attack(), NOON)
    post.wait(HOUR)
    assert not post.out and post.stored()["waiting"]
    post.fails.clear()
    post.new()
    post.wait(HOUR + MINUTE)
    (_way, _title, detail), = post.out
    assert LATE in detail and not post.stored()["waiting"]


def test_the_pauses_between_tries_grow(post):
    tries = []
    post.sender._send = lambda *a, **k: tries.append(post.now) or {"webhook": "TimeoutException"}
    post.tell(attack(), NOON)
    post.wait(4 * HOUR)
    gaps = [round((b - a) / MINUTE) for a, b in zip(tries, tries[1:])]
    assert gaps[:5] == [1, 5, 15, 60, 60]


def test_after_two_days_it_is_no_news(post):
    post.fails["webhook"] = "ConnectError"
    post.tell(attack(), NOON)
    post.wait(2 * DAY + HOUR, step=30 * MINUTE)
    post.fails.clear()
    post.wait(2 * HOUR)
    assert not post.out


def test_one_channel_that_fails_does_not_bring_it_twice_on_the_other(tmp_path):
    post = Post(tmp_path, alert_smtp_host="mail.invalid", alert_smtp_to="owner@example.invalid")
    post.fails["email"] = "the mail server rejected it (SMTP 550)"
    post.tell(attack(), NOON)
    post.wait(10 * MINUTE)
    post.fails.clear()
    post.wait(HOUR)
    assert sorted(way for way, *_ in post.out) == ["email", "webhook"]


@pytest.mark.parametrize("moved", [-7 * MINUTE, 9 * MINUTE, -400 * DAY, 400 * DAY])
def test_a_clock_that_is_set_neither_blocks_nor_floods(post, moved):
    for i in range(4):
        post.tell(attack(), NOON + i * HOUR)
    post.tell(attack(), NOON + 4 * HOUR + moved)
    assert len(post.out) == (3 if abs(moved) < DAY else 4)


@pytest.mark.parametrize("how", [{"switch": False}, {"alert_enabled": False},
                                 {"alert_webhook_url": ""}])
def test_switched_off_or_no_channel_stores_and_sends_nothing(tmp_path, how):
    post = Post(tmp_path, **how)
    post.tell(attack(), NOON)
    assert not post.out and not notices.path(post.config).exists()


def test_switching_off_forgets_what_waits(post):
    settings.save(post.config, quiet_hours="11:00-13:00")
    post.tell(attack(), NOON)
    settings.save(post.config, notify=False)
    post.wait(2 * MINUTE)
    settings.save(post.config, notify=True, quiet_hours="")
    post.wait(HOUR)
    assert not post.out


def test_a_walk_with_the_box_tells_nothing(post, monkeypatch):
    monkeypatch.setattr(client, "live", lambda *a: client.Live(True, "", carried=True))
    post.tell(attack(), NOON)
    assert not post.out


def test_it_is_stored_before_it_is_sent(post):
    seen = []
    post.sender._send = lambda *a, **k: seen.append(post.stored()["waiting"]) or {"webhook": ""}
    post.tell(attack(), NOON)
    assert len(seen[0]) == 1 and not post.stored()["waiting"]


@pytest.mark.parametrize("junk", [
    b"", b"[]", b"{\"waiting\": 7, \"sent\": [], \"stories\": 3, \"tries\": \"x\", \"next\": null}",
    b"{\"waiting\": [null, {\"at\": 1}], \"sent\": {\"webhook\": [null, [1], [1, 2]]}}"])
def test_a_damaged_file_costs_nothing(post, junk):
    file = notices.path(post.config)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(junk)
    post.tell(attack(), NOON)
    assert len(post.out) == 1


def test_hostile_words_are_cleaned(post):
    post.tell(door(name="lamp\r\nBcc: x@example.invalid\x1b[31m"), NOON)
    assert not any(c < " " for c in post.out[0][1])


def test_the_thread_sends_by_itself_and_ends(post):
    post.sender._clock = time.time
    post.sender.start()
    post.sender.told(attack(time.time()))
    for _ in range(200):
        if post.out:
            break
        time.sleep(.01)
    post.sender.stop()
    assert len(post.out) == 1 and post.sender._thread is None


# --------------------------------------------------------------------------- #
# the count beside the switch
# --------------------------------------------------------------------------- #
def _history(config, *events: dict) -> None:
    for e in events:
        history.add_event(config, e["at"], e["part"], e["kind"], e["level"], e["title"],
                          e["detail"], e["data"])


def test_the_count_follows_the_same_rules_also_while_it_is_off(tmp_path):
    config = Config(root=tmp_path)
    assert would_have_sent(config, NOON) == 0
    _history(config, attack(NOON - 8 * DAY), *(attack(NOON - 5 * DAY + i * 90) for i in range(40)),
             door(NOON - 3 * DAY), door(NOON - 3 * DAY + MINUTE, "plug"),
             *(attack(NOON - DAY + i * HOUR) for i in range(6)), door(NOON - HOUR, level="warn"))
    assert would_have_sent(config, NOON) == 1 + 2 + 3


def test_the_count_knows_the_quiet_hours(tmp_path):
    config = Config(root=tmp_path)
    _history(config, *(attack(NOON - 13 * HOUR + i * HOUR) for i in range(5)))    # from 23:00
    settings.save(config, quiet_hours="22:00-07:00")
    assert would_have_sent(config, NOON) == 1
