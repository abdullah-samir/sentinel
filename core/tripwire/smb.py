# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The false file share: the first three messages of SMB 2, up to "wrong name or password".

A computer that opens ``\\\\box`` asks which version we speak, begins to sign in, gets a random
number, and sends a name and a proof that it knows the password. That proof could be used to
guess the password, so nothing of it is kept: only that there was a name, and a proof.
"""
from __future__ import annotations

import secrets
import struct
import time
from typing import Optional

_HEAD = struct.Struct("<4sHHIHHIIQIIQ16s")          # of every message, 64 bytes
_VERSIONS = (0x0302, 0x0300, 0x0210, 0x0202)        # the newest that needs no more than this
_MORE, _WRONG, _DENIED = 0xC0000016, 0xC000006D, 0xC0000022
_NTLM = b"NTLMSSP\0"
_KIND = bytes.fromhex("060a2b06010401823702020a")   # "sign in with NTLM", as an OID
_SPNEGO = bytes.fromhex("06062b0601050502")
_FLAGS = 0xE28A8215
_NAME = "CAMERA"


def _der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else b"\x82" + len(body).to_bytes(2, "big")
    return bytes([tag]) + size + body


_HELLO = _der(0x60, _SPNEGO, _der(0xa0, _der(0x30, _der(0xa0, _der(0x30, _KIND)))))


def _filetime() -> int:
    return int((time.time() + 11644473600) * 10_000_000)


def _challenge() -> bytes:
    """"Prove that you know the password for this number"."""
    name = _NAME.encode("utf-16-le")
    info = b"".join(struct.pack("<HH", kind, len(v)) + v for kind, v in (
        (2, name), (1, name), (4, name.lower()), (3, name.lower()),
        (7, struct.pack("<Q", _filetime())), (0, b"")))
    return _NTLM + struct.pack("<IHHII8s8sHHI", 2, len(name), len(name), 56, _FLAGS,
                               secrets.token_bytes(8), b"", len(info), len(info),
                               56 + len(name)) + bytes.fromhex("0a0061580000000f") + name + info


class Server:
    """One connection. ``name`` and ``password``: were they sent with the last message?"""

    def __init__(self) -> None:
        self.name = self.password = self.over = False
        self._session = secrets.randbits(48) | 1

    def answer(self, message: bytes) -> Optional[bytes]:
        """What to say to it; None: nothing, the door closes."""
        self.name = self.password = False
        if message[:5] == b"\xffSMB\x72":           # the first question of a careful computer
            if b"SMB 2.???" in message or b"SMB 2.002" in message:
                return self._hello(0, 0x02FF if b"SMB 2.???" in message else 0x0202)
            return None                             # one of the last century; new ones refuse too
        if message[:4] != b"\xfeSMB" or len(message) < 72:
            return None
        command, id_ = struct.unpack_from("<H", message, 12)[0], \
            struct.unpack_from("<Q", message, 24)[0]
        if command == 0:
            count = struct.unpack_from("<H", message, 66)[0]
            offered = {struct.unpack_from("<H", message, at)[0]
                       for at in range(100, min(len(message) - 1, 100 + 2 * count), 2)}
            chosen = next((v for v in _VERSIONS if v in offered), None)
            return None if chosen is None else self._hello(id_, chosen)
        return self._sign_in(id_, message) if command == 1 else None

    def _message(self, command: int, id_: int, status: int, body: bytes, session: int) -> bytes:
        return _HEAD.pack(b"\xfeSMB", 64, 1, status, command, 1, 1, 0, id_, 0, 0, session, b"") \
            + body

    def _hello(self, id_: int, version: int) -> bytes:
        return self._message(0, id_, 0, struct.pack(
            "<HHHH16sIIIIQQHHI", 65, 1, version, 0, _NAME.encode().ljust(16, b"\0"), 0, 65536,
            65536, 65536, _filetime(), 0, 128, len(_HELLO), 0) + _HELLO, 0)

    def _sign_in(self, id_: int, message: bytes) -> Optional[bytes]:
        at = message.find(_NTLM, 64)
        if at < 0 or len(message) < at + 12:
            return None
        step = struct.unpack_from("<I", message, at + 8)[0]
        if step == 1:
            token = _challenge()
            if message.find(b"\x60", 64, at) >= 0:  # wrapped, so our answer is as well
                token = _der(0xa1, _der(0x30, _der(0xa0, b"\x0a\x01\x01"), _der(0xa1, _KIND),
                                        _der(0xa2, _der(0x04, token))))
            return self._message(1, id_, _MORE, struct.pack("<HHHH", 9, 0, 72, len(token))
                                 + token, self._session)
        if step != 3 or len(message) < at + 44:
            return None
        self.name = struct.unpack_from("<H", message, at + 36)[0] > 0
        self.password = self.name and struct.unpack_from("<H", message, at + 20)[0] > 0
        self.over = True
        # Without a name it only asks whether strangers may come in.
        return self._message(1, id_, _WRONG if self.name else _DENIED,
                             struct.pack("<HHHHB", 9, 0, 0, 0, 0), self._session)
