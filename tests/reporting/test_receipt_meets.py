# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""From the lines of the witness to what people read: the real book, the report, the text, the
panel and the live page, together. Each of them has the same numbers."""
from core.config import Config
from core.receipt.book import Book
from core.receipt.places import Places
from dashboard.live import LiveRun
from display.facts_report import build
from reporting.receipt import read, shell
from tests.reporting.test_receipt_report import both, run

LAN, A, B, FAR = "192.0.2.0/24", "192.0.2.10", "192.0.2.11", "198.51.100.23"


def book() -> Book:
    b = Book(Places([LAN], [LAN]), 7, 1000.2, routers=lambda: [], modules=[
        (1000.2, "red.recon_nmap"), (1060.0, "red.nse_enum")],
        sender=lambda n: ("tunnel", "The tunnel to the internet"))
    for s in range(1000, 1090):
        sent = [[A, "knock", 80, 5, 300, "wlan0", 7, "nmap", 0, 0],
                [B, "ping", 0, 1, 60, "wlan0", 7, "ping", 0, 0],
                ["203.0.113.1", "tcp", 443, 2, 200, "wlan0", 3, "", 0, 0]]
        if s == 1070:
            sent += [[FAR, "knock", port, 1, 60, "wlan0", 7, "nmap", 0, 0] for port in (80, 443)]
            sent += [["192.0.2.255", "udp", 137, 4, 300, "wlan0", 7, "nmap", 0, 0],
                     ["192.0.2.77", "who_has", 0, 3, 126, "wlan0", 0, "", 1, 0],
                     ["203.0.113.53", "udp", 53, 6, 400, "wlan0", 7, "nmap", 0, 1]]
        b.add({"second": s, "sent": sent, "heard": {A: 5, **({B: 1} if s < 1030 else {})},
               "cards": {"wlan0": 8 * (s - 999) + (15 if s >= 1070 else 0)}, "blind": []})
    return b


def test_everybody_shows_the_same_numbers(tmp_path):
    config, counted = Config(root=tmp_path), book()
    rec = counted.record(1_796_115_600 - 1000, 1090.0)
    r = read(run(rec))
    assert (r.packets, r.to_devices, r.to_empty, r.to_all, r.lookups, r.outside) == (
        555, 540, 3, 4, 6, 2)
    assert r.asked == 2 and r.empty == 1 and [d.ip for d in r.silent] == [B]
    assert sum(n for _, n in r.steps) == sum(n for _, n in r.kinds) == r.packets
    lead = ("This scan sent 555 packets, nearly all of them to 2 devices. 2 packets left the "
            "network it was allowed in, to 1 address")
    text = shell.show(run(rec))
    config.baseline_enabled = False
    panel = build(run(rec), config, {}).receipt
    for said in (*both(rec), "\n".join(text.lines), panel.lead):
        assert lead in said
    assert text.status == shell.LOOK and panel.line[0] == "2 left the network"
    assert "wlan0 counts for itself: 735 packets, the witness 735. That is the same." in \
        "\n".join(text.lines)
    live = LiveRun("r", "full_audit", LAN)
    live.on_event("receipt", {"run_id": "r", "at": "", "state": "ok", **counted.now()})
    now = live.progress()["receipt"]
    assert (now["packets"], now["devices"], now["outside"], now["lookups"], now["busiest"],
            now["now"]) == (555, 2, 2, 6, r.busiest, 6)
