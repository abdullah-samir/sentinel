# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The one reader of a posted form, for the dashboard and for the hotspot's setup page.

The size is limited: what is larger is refused, and never held or parsed as a whole. No form of
the dashboard has a hundred fields, and the longest one, which deletes many runs at once, takes
about 50 bytes for each of them. Signing in, signing out and joining a network have to read
theirs before anybody knows who sent it. They need a few hundred bytes, so their limit is much
smaller.
"""
from __future__ import annotations

from urllib.parse import unquote_to_bytes

from starlette.exceptions import HTTPException
from starlette.requests import Request

MAX_BYTES = 256 * 1024
STRANGER_BYTES = 16 * 1024              # for whoever is not signed in
MAX_FIELDS = 1000


def _text(raw: bytes) -> str:
    """Decoded last: with stray bytes between the escapes, unquoting a text is ten times the
    work."""
    return unquote_to_bytes(raw.replace(b"+", b" ")).decode("utf-8", "replace")


async def read_form(request: Request, limit: int = MAX_BYTES) -> dict:
    """The first value of every field of an urlencoded body (which needs no
    python-multipart). Raises a 413 for one that is too large."""
    too_large = HTTPException(413, "That is more than a form may hold, so nothing of it was used: "
                                   f"{limit // 1024} KB and {MAX_FIELDS} fields at most.")
    try:
        announced = int(request.headers.get("content-length", 0))
    except ValueError:
        announced = 0                       # then what arrives is counted, as without one
    if announced > limit:
        raise too_large
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise too_large
    if body.count(b"&") >= MAX_FIELDS:
        raise too_large
    fields: dict = {}
    for pair in bytes(body).split(b"&"):
        if pair:
            name, _, value = pair.partition(b"=")
            fields.setdefault(_text(name), _text(value))
    return fields


def ticked(form: dict, name: str) -> bool:
    """A checkbox. One without a tick is not sent at all."""
    return form.get(name) in ("1", "on", "true")


def moved_switch(form: dict, name: str) -> dict:
    """``{name: state}`` when somebody moved this switch on the page, else ``{}``. A hidden
    ``<name>_was`` tells how it stood when the page was loaded; since then the front panel or
    another browser may have moved it, and an old page must not move it back."""
    on = ticked(form, name)
    return {} if form.get(f"{name}_was") == str(int(on)) else {name: on}
