# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How much a posted form may hold. Sign-in, sign-out and the hotspot's setup page read one
from somebody nobody has checked yet, on the loop that serves everybody else."""
from __future__ import annotations

import asyncio
import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.exceptions import HTTPException
from starlette.requests import Request

from core.config import Config
from dashboard import forms
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from dashboard.portal import create_portal_app

PASSWORD = "a-long-test-pass"
PART = b"a" * 4096
PARTS = 640                             # 2.5 MB: far too much, and it does come to an end


def dashboard(root):
    return create_app(Config(root=root), DashConfig(
        user="admin", password_hash=hash_password(PASSWORD), secret="s" * 32, readonly=False,
        path=root / "data" / "dashboard.json"))


def portal(root):
    def send(request):
        raise AssertionError("the root service was asked")
    return create_portal_app(Config(root=root), send_fn=send)


for_strangers = pytest.mark.parametrize("make, path", [
    (dashboard, "/login"), (dashboard, "/logout"), (portal, "/join")])


def post(app, path, *headers):
    """``(status, parts of the body that were read)``, with the body handed over as a server
    does it: one part each time the application asks."""
    asked, answer = [], []

    async def receive():
        asked.append(1)
        return {"type": "http.request", "body": PART, "more_body": len(asked) < PARTS}

    async def send(message):
        answer.append(message)
    asyncio.run(app({
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
        "scheme": "http", "path": path, "raw_path": path.encode(), "root_path": "",
        "query_string": b"", "headers": [(b"host", b"testserver"), *headers],
        "client": ("127.0.0.1", 50000), "server": ("testserver", 80)}, receive, send))
    return answer[0]["status"], len(asked)


@for_strangers
def test_a_stranger_cannot_hand_over_more_than_a_form(tmp_path, make, path):
    app = make(tmp_path)
    size = str(PARTS * len(PART)).encode()
    assert post(app, path, (b"content-length", size)) == (413, 0)      # it says so itself
    assert post(app, path) == (413, 5)              # it does not say so: four parts fit


@for_strangers
def test_a_form_of_the_size_allowed_is_read(tmp_path, make, path):
    client = TestClient(make(tmp_path))
    fits = b"a=" + b"x" * (forms.STRANGER_BYTES - 2)
    assert client.post(path, content=fits, follow_redirects=False).status_code != 413
    assert client.post(path, content=fits + b"x").status_code == 413


@for_strangers
def test_thousands_of_fields_are_not_taken_apart(tmp_path, make, path):
    answer = TestClient(make(tmp_path)).post(path, content=b"a&" * forms.MAX_FIELDS)
    assert answer.status_code == 413 and "nothing of it was used" in answer.text


def test_all_other_forms_are_read_only_after_the_sign_in(tmp_path):
    app = dashboard(tmp_path)
    paths = [re.sub("{.*?}", "x", route.path) for route in app.routes
             if "POST" in (getattr(route, "methods", None) or ())]
    assert len(paths) > 20
    assert {path for path in paths if post(app, path)[1]} == {"/login", "/logout"}


def test_a_long_selection_of_runs_is_read(tmp_path):
    client = TestClient(dashboard(tmp_path))
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": PASSWORD, "csrf": csrf})
    runs = ",".join(["x" * 2000] * 100)     # too long for names, so nothing is looked for
    answer = client.post("/runs/delete", follow_redirects=False, data={
        "csrf": client.cookies["sentinel_csrf"], "run_ids": runs})
    assert answer.headers["location"] == "/runs?deleted=0&failed=100"


def test_stray_bytes_between_the_escapes_are_no_extra_work():
    """One full form of them kept everybody else waiting for a second."""
    def work(unit):
        body, took = b"a=" + unit * (60_000 // len(unit)), []
        for _ in range(5):
            start = time.process_time()
            read(body)
            took.append(time.process_time() - start)
        return min(took)
    assert work(b"\xff%") < 2 * work(b"%")


def read(body, headers=()):
    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}
    return asyncio.run(forms.read_form(Request(
        {"type": "http", "method": "POST", "path": "/", "headers": list(headers)}, receive)))


def test_the_fields_of_a_form():
    assert read(b"") == {}
    assert read("name=K%C3%BCche+1&note=&name=second&raw=Küche&bad=%ff".encode()) == {
        "name": "Küche 1", "note": "", "raw": "Küche", "bad": "\ufffd"}
    assert read(b"a=" + b"x" * (forms.MAX_BYTES - 2))["a"][-1] == "x"
    assert len(read(b"&".join(b"f%d=1" % i for i in range(forms.MAX_FIELDS)))) == forms.MAX_FIELDS
    for body in (b"a=" + b"x" * (forms.MAX_BYTES - 1),
                 b"&".join(b"f%d=1" % i for i in range(forms.MAX_FIELDS + 1))):
        with pytest.raises(HTTPException) as refused:
            read(body)
        assert refused.value.status_code == 413


@pytest.mark.parametrize("length", [b"", b"soon", b"-1", b"\xb2", b"9" * 5000])
def test_a_length_that_is_no_number_leaves_the_count_to_us(length):
    header = [(b"content-length", length)]
    assert read(b"a=1", header) == {"a": "1"}
    with pytest.raises(HTTPException):
        read(b"x" * (forms.MAX_BYTES + 1), header)


def test_no_other_place_reads_a_body():
    """A second reader would have no limit."""
    folder = Path(forms.__file__).parent
    assert [p.name for p in sorted(folder.glob("*.py")) if re.search(
        r"\brequest\s*\.\s*(body|form|json|stream)\(|\bparse_qsl?\(", p.read_text())] == ["forms.py"]
