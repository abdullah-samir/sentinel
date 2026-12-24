# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Hosts and findings are folded: a report opens as a list of hosts, and each host has its
findings behind one line per severity."""
from __future__ import annotations

from html.parser import HTMLParser

import pytest

import reporting.report_engine as eng

VOID = {"meta", "link", "img", "input", "br", "hr", "col", "wbr"}


class Tree(HTMLParser):
    """Which <details> each finding lies in, and what the lines that open them say."""

    def __init__(self, html):
        super().__init__()
        self.stack, self.folds, self.findings, self.unclosed = [], [], {}, []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "details":
            self.folds.append({"class": a.get("class", ""), "open": "open" in a, "text": ""})
        if a.get("class") == "finding":
            self.findings[a["data-fid"]] = [f for t, f in self.stack if t == "details"]
        if tag not in VOID:
            self.stack.append((tag, self.folds[-1] if tag == "details" else None))

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack or self.stack[-1][0] != tag:
            self.unclosed.append(tag)
        else:
            self.stack.pop()

    def handle_data(self, data):
        if any(t == "summary" for t, _ in self.stack):
            fold = [f for t, f in self.stack if t == "details"][-1]
            fold["text"] = " ".join((fold["text"] + " " + data).split())


def finding(n, severity, target="192.0.2.8", module="red.recon_nmap", **more):
    return {"finding_id": f"f-{n:04d}", "module": module, "type": "weak_service",
            "severity": severity, "target": target, "title": f"Finding {n}",
            "detail": f"Words about {n}", "evidence": f"proof {n}", "timestamp": "", "tags": [],
            **more}


def report(findings, assets=("192.0.2.8", "192.0.2.9")):
    return eng.render_html(eng.build_context({
        "schema_version": 1, "run_id": "20260314T140700_full_audit_a1b2c3",
        "workflow": "full_audit", "started_at": "2026-03-14T14:07:00+00:00",
        "finished_at": "2026-03-14T14:27:00+00:00", "target": "192.0.2.0/24",
        "findings": findings, "stats": {},
        "assets": [{"ip": ip, "alive": True, "open_ports": [23]} for ip in assets]}))


MIXED = [finding(1, "critical"), finding(2, "high"), finding(3, "high"), finding(4, "low"),
         finding(5, "info"), finding(6, "info")]


def test_every_host_is_closed_at_first_also_one_without_findings():
    page = Tree(report(MIXED))
    cards = [f for f in page.folds if f["class"] == "card"]
    assert len(cards) == 2 and not any(f["open"] for f in cards)
    assert not page.unclosed and not page.stack


def test_the_findings_are_folded_by_severity_like_the_informational_ones():
    page = Tree(report(MIXED))
    folds = [f for f in page.folds if "finds" in f["class"]]
    assert [f["text"] for f in folds] == ["1 critical finding", "2 high findings",
                                          "1 low finding", "2 informational findings"]
    assert not any(f["open"] for f in folds)
    inside = {fid: at[-1]["text"] for fid, at in page.findings.items()}
    assert inside["f-0001"] == "1 critical finding" and inside["f-0003"] == "2 high findings"
    assert inside["f-0006"] == "2 informational findings" and len(inside) == len(MIXED)


def test_the_closed_line_of_a_host_says_what_is_inside():
    line, quiet = [f["text"] for f in Tree(report(MIXED)).folds if f["class"] == "card"]
    assert "192.0.2.8" in line and "1 port" in line
    assert line.endswith("1 critical 2 high 1 low")
    assert "192.0.2.9" in quiet and not any(s in quiet for s in ("critical", "high", "low"))


@pytest.mark.parametrize("odd", ["urgent", None, "", 3])
def test_a_severity_that_nobody_knows_loses_no_finding(odd):
    page = Tree(report([finding(1, "high"), finding(2, odd)]))
    assert set(page.findings) == {"f-0001", "f-0002"}
    assert page.findings["f-0002"][-1]["text"] == "1 unrated finding"


def test_findings_that_belong_to_no_host_are_in_closed_cards_too():
    page = Tree(report([finding(n, "medium", target="198.51.100.7", module="blue.ids_monitor")
                        for n in range(1, 10)]))
    assert len(page.findings) == 9
    assert all(at[0]["class"] == "card" and not at[0]["open"] for at in page.findings.values())


def test_a_name_from_the_network_cannot_open_or_break_a_card():
    page = Tree(report([finding(1, "high", title="</summary></details><b>x")]))
    assert not page.unclosed and page.findings["f-0001"][-1]["text"] == "1 high finding"


def test_paper_shows_what_the_screen_folds():
    """Nobody can press a line on paper: the PDF has the text of every finding."""
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as e:                 # its system libraries are optional
        pytest.skip(f"WeasyPrint: {e}")
    pages = HTML(string=report(MIXED)).render().pages
    text = " ".join(str(getattr(box, "text", "")) for page in pages
                    for box in page._page_box.descendants())
    assert all(f"proof {n}" in text for n in range(1, 7))
