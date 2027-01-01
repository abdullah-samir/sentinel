# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scripts and styles go out packed (dashboard/packed.py): the same bytes for whoever unpacks them, a quarter of the way
over the air, and never an old version of a file."""
from __future__ import annotations

import os
import re

import pytest
from fastapi.testclient import TestClient
from starlette.applications import Starlette

from dashboard.packed import PackedFiles
from tests.radio.test_base_shown import site  # noqa: F401 - a fixture

SCRIPT = "function first() { return 'ä'; }\n" * 200
PLAIN = {"Accept-Encoding": "identity"}


@pytest.fixture
def web(tmp_path):
    for name, body in {"page.js": SCRIPT.encode(), "page.css": b"p{margin:0}" * 300, "sign.svg": b"<svg/>" * 90, "photo.png": b"\x89PNG" * 90}.items():
        (tmp_path / name).write_bytes(body)
    app = Starlette()
    app.mount("/static", PackedFiles(directory=str(tmp_path)))
    client = TestClient(app)
    client.folder = tmp_path
    return client


@pytest.mark.parametrize("name, kind", [("page.js", "javascript"), ("page.css", "text/css"), ("sign.svg", "image/svg+xml")])
def test_the_same_bytes_arrive_and_far_fewer_are_sent(web, name, kind):
    whole = (web.folder / name).read_bytes()
    with web.stream("GET", "/static/" + name) as r:
        sent = b"".join(r.iter_raw())
        assert r.headers["content-encoding"] == "gzip" and kind in r.headers["content-type"] and r.headers["vary"] == "Accept-Encoding"
        assert int(r.headers["content-length"]) == len(sent) < len(whole) / 4
    assert web.get("/static/" + name).content == whole
    plain = web.get("/static/" + name, headers=PLAIN)
    assert plain.content == whole and "content-encoding" not in plain.headers and plain.headers["vary"] == "Accept-Encoding"


def test_a_picture_is_packed_already_and_a_part_is_a_part(web):
    assert "content-encoding" not in web.get("/static/photo.png").headers
    part = web.get("/static/page.js", headers={"Range": "bytes=0-7"})
    assert part.status_code == 206 and part.content == b"function"
    assert web.get("/static/none.js").status_code == 404


def test_who_has_it_already_gets_nothing_and_a_new_version_comes_at_once(web):
    first = web.get("/static/page.js")
    assert web.get("/static/page.js", headers={"If-None-Match": first.headers["etag"]}).status_code == 304
    assert web.get("/static/page.js", headers={**PLAIN, "If-None-Match": first.headers["etag"]}).status_code == 304, "whichever form he has"
    path = web.folder / "page.js"
    path.write_text(SCRIPT.replace("first", "other"), encoding="utf-8")            # as long as before
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 10 ** 9))
    again = web.get("/static/page.js", headers={"If-None-Match": first.headers["etag"]})
    assert again.status_code == 200 and "other" in again.text
    assert web.head("/static/page.js").headers["content-encoding"] == "gzip"


def test_the_first_opening_of_the_page_radar_after_an_update_stays_light(site):  # noqa: F811
    """A page for a phone in the next room, and for somebody who looks from elsewhere."""
    page, sent = site.get("/radar"), 0
    for path in sorted(set(re.findall(r'(?:src|href)="(/static/[^"]+\.(?:js|css)[^"]*)"', page.text))):
        with site.stream("GET", path) as r:
            assert r.status_code == 200, path
            sent += len(b"".join(r.iter_raw()))
    assert 100_000 < sent < 260_000, sent
