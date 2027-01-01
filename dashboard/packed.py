# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The dashboard's own scripts, styles and signs, packed for a browser that takes that (all of them do). The page Radar
alone loads 650 kB of them the first time after an update, and a quarter of that when they are packed: over a weak Wi-Fi
or from elsewhere that is the difference between one second and several.

A file is packed when somebody wants it for the first time, and kept in memory until it changes; all of them together are
some hundred kB. Pictures and fonts are packed already. Who asks for a part of a file gets it as it is."""
from __future__ import annotations

import gzip
import os
from pathlib import Path
from typing import Any, Dict, Tuple

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import Response
from starlette.staticfiles import StaticFiles

KINDS = (".css", ".js", ".svg")


class PackedFiles(StaticFiles):
    def __init__(self, **how: Any) -> None:
        super().__init__(**how)
        self._kept: Dict[str, Tuple[int, int, bytes]] = {}             # path -> when it was changed, how long it is, packed

    def file_response(self, full_path, stat_result: os.stat_result, scope, status_code: int = 200) -> Response:
        plain = super().file_response(full_path, stat_result, scope, status_code)
        asks = Headers(scope=scope)
        if Path(full_path).suffix not in KINDS:
            return plain
        plain.headers["Vary"] = "Accept-Encoding"
        if plain.status_code != 200 or "gzip" not in asks.get("accept-encoding", "") or "range" in asks:
            return plain
        headers = MutableHeaders(raw=[(k, v) for k, v in plain.headers.raw if k not in (b"content-length", b"accept-ranges")])
        headers["Content-Encoding"], headers["ETag"] = "gzip", f"W/{headers['etag']}"                # the same file, other bytes
        return Response(self._packed(str(full_path), stat_result), headers=dict(headers))

    def _packed(self, path: str, stat: os.stat_result) -> bytes:
        when, long, body = self._kept.get(path, (0, 0, b""))
        if (when, long) != (stat.st_mtime_ns, stat.st_size):
            body = gzip.compress(Path(path).read_bytes(), 6, mtime=0)
            self._kept[path] = (stat.st_mtime_ns, stat.st_size, body)
        return body


__all__ = ["KINDS", "PackedFiles"]
