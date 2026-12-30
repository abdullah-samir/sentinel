"""Every false door with a real client: what somebody sees who opens it, that a login always
fails, and that nothing of what was typed is kept anywhere."""
import asyncio
import base64
import logging
import struct

import pytest

from core.tripwire import faces, limits, settings, shelf
from core.tripwire.table import DOORS

from .conftest import LAPTOP, PHONE

NAME, WORD = "invented-name", "invented-word"


def run(coroutine):
    return asyncio.run(asyncio.wait_for(coroutine, 60))


async def _camera(c):
    body = f"user={NAME}&pass={WORD}".encode()
    await c.say(b"POST /login HTTP/1.1\r\nHost: box\r\nUser-Agent: Mozilla/5.0 (Phone)\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body) + body)
    said = await c.rest()
    assert said.startswith(b"HTTP/1.1 401") and b"Wrong user name or password" in said


async def _telnet(c):
    await c.until(b"login: ")
    await c.say(b"\xff\xfd\x01" + NAME.encode() + b"\r\n")      # with an answer to its commands
    assert NAME.encode() in await c.until(b"Password: ")        # it echoes the name ...
    await c.say(WORD.encode() + b"\r\0")
    said = await c.until(b"login: ")
    assert b"Login incorrect" in said and WORD.encode() not in said     # ... never the password


async def _ftp(c):
    assert (await c.until(b"\n")).startswith(b"220 ")
    await c.say(b"USER " + NAME.encode() + b"\r\n")
    assert (await c.until(b"\n")).startswith(b"331 ")
    await c.say(b"PASS " + WORD.encode() + b"\r\n")
    assert (await c.until(b"\n")).startswith(b"530 ")
    await c.say(b"LIST\r\nQUIT\r\n")
    assert (await c.rest()).splitlines()[-1].startswith(b"221 ")


async def _stream(c):
    await c.say(b"OPTIONS rtsp://box/ RTSP/1.0\r\nCSeq: 1\r\n\r\n")
    assert b"200 OK\r\nCSeq: 1" in await c.until(b"\r\n\r\n")
    login = base64.b64encode(f"{NAME}:{WORD}".encode())
    await c.say(b"DESCRIBE rtsp://box/ RTSP/1.0\r\nCSeq: 2\r\nAuthorization: Basic " + login
                + b"\r\n\r\n")
    assert b"401 Unauthorized\r\nCSeq: 2" in await c.until(b"\r\n\r\n")


async def _screen(c):
    assert await c.until(b"\n") == b"RFB 003.008\n"
    await c.say(b"RFB 003.008\n")
    assert await c.reader.readexactly(2) == b"\x01\x02"
    await c.say(b"\x02")
    await c.reader.readexactly(16)
    await c.say(b"0123456789abcdef")
    said = await c.rest()
    assert said[:4] == b"\0\0\0\x01" and b"Authentication failure" in said


def _smb(command, id_, body):
    head = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, 0, command, 1, 0, 0, id_, 0, 0, 0,
                       b"")
    return len(head + body).to_bytes(4, "big") + head + body


async def _smb_answer(c):
    size = int.from_bytes(await c.reader.readexactly(4), "big")
    return await c.reader.readexactly(size)


async def _files(c):
    await c.say(_smb(0, 0, struct.pack("<HHHHI16sQ5H", 36, 5, 1, 0, 0, b"", 0,
                                       0x202, 0x210, 0x300, 0x302, 0x311)))
    hello = await _smb_answer(c)
    assert hello[:4] == b"\xfeSMB" and struct.unpack_from("<H", hello, 68)[0] == 0x302
    first = b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + bytes(24)
    await c.say(_smb(1, 1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(first), 0) + first))
    question = await _smb_answer(c)
    assert struct.unpack_from("<I", question, 8)[0] == 0xC0000016
    assert struct.unpack_from("<I", question, question.index(b"NTLMSSP\0") + 8)[0] == 2
    user, proof = NAME.encode("utf-16-le"), WORD.encode() * 4
    proven = b"NTLMSSP\0" + struct.pack("<I", 3) + struct.pack("<HHI", 0, 0, 0) \
        + struct.pack("<HHI", len(proof), len(proof), 64 + len(user)) \
        + struct.pack("<HHI", 0, 0, 0) + struct.pack("<HHI", len(user), len(user), 64) \
        + bytes(20) + user + proof
    await c.say(_smb(1, 2, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(proven), 0) + proven))
    assert struct.unpack_from("<I", await _smb_answer(c), 8)[0] == 0xC000006D
    assert await c.rest() == b""


async def _desktop(c):
    asked = b"\x00\xe0\0\0\0\0\0Cookie: mstshash=" + NAME.encode() + b"\r\n\x01\0\x08\0\x03\0\0\0"
    await c.say(b"\x03\0" + (len(asked) + 4).to_bytes(2, "big") + asked)
    assert (await c.reader.readexactly(19))[5] == 0xd0


async def _shell(c):
    assert (await c.until(b"\n")).startswith(b"SSH-2.0-")
    await c.say(b"SSH-2.0-Nmap-SSH2-Hostkey\r\n" + bytes(20))
    assert await c.rest() == b""


LOGIN = {"camera": (True, True), "telnet": (True, True), "ftp": (True, True),
         "files": (True, True), "stream": (True, True), "screen": (False, True),
         "desktop": (True, False), "shell": (False, False)}


@pytest.mark.parametrize("door", DOORS)
def test_a_login_always_fails_and_only_that_it_was_tried_is_kept(door, running, config, caplog):
    caplog.set_level(logging.DEBUG)

    async def go():
        async with running() as box:
            c = await box.visit(door)
            await globals()["_" + door](c)
            c.close()
            name, password = LOGIN[door]
            await box.until(lambda: box.cases and (box.cases[0]["doors"][door]["name"],
                                                   box.cases[0]["doors"][door]["password"])
                            == (name, password))
            case = box.cases[0]
            assert case["ip"] == LAPTOP and case["doors"][door]["spoke"]
            assert case["level"] == (3 if name or password else 1)
            assert [s["do"] for s in case["steps"]][:2] == ["open", "spoke"]
            live = (shelf.live_dir(config) / "live.json")
            await box.until(lambda: door in live.read_text())
            return live.read_bytes()
    kept = run(go())
    kept += b"".join(p.read_bytes() for p in settings.folder(config).rglob("*") if p.is_file())
    assert door.encode() in kept
    for secret in (NAME, WORD):
        for form in (secret.encode(), secret.encode("utf-16-le"), base64.b64encode(
                f"{NAME}:{WORD}".encode())):
            assert form not in kept
        assert secret not in caplog.text


def test_the_camera_page_looks_like_one_and_knows_nothing_else(running):
    async def get(box, what):
        c = await box.visit("camera", PHONE)
        await c.say(what + b" HTTP/1.1\r\nHost: box\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
        return await c.rest()

    async def go():
        async with running(("camera",)) as box:
            page = await get(box, b"GET /")
            assert b"200 OK" in page and b"Network camera" in page and b'type="password"' in page
            assert (await get(box, b"HEAD /")).endswith(b"\r\n\r\n")
            assert b"404" in await get(box, b"GET /../../etc/passwd")
            assert b"400" in await get(box, b"DELETE /")
            await box.until(lambda: box.cases and box.cases[0]["doors"]["camera"]["n"] == 4)
            case = box.cases[0]
            assert case["level"] == 1
            assert case["doors"]["camera"]["with"] == "browser"
    run(go())


GARBAGE = [b"", b"\0", b"\xff" * 3000, bytes(range(256)) * 20, b"\r\n" * 2000, b"A" * 5000,
           b"\x00\x00\x0b\xb8" + b"\xfeSMB" + b"\xff" * 2996, b"\0\0\0\x48\xfeSMB" + bytes(68),
           b"\0\0\0\x60\xffSMB\x72" + b"SMB 2.???" * 9 + bytes(10),
           b"\x03\0\0\x0b\x06\xe0\0\0\0\0\0", b"\x03\0\0\x04", b"RFB 003.003\n" + bytes(16),
           b"POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n",
           b"POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n", b"GET\r\n\r\n", b" \r\n\r\n",
           b"OPTIONS * RTSP/1.0\r\nCSeq: \x00\x1b[31m\r\n\r\n", b"USER\r\nPASS\r\n\xff\xfa",
           b"\xff\xfa" + b"\xff" * 50]


@pytest.mark.parametrize("door", DOORS)
def test_whatever_somebody_sends_the_door_goes_on(door, running, caplog):
    async def go():
        async with running((door,)) as box:
            for said in GARBAGE:
                c = await box.visit(door)
                try:
                    await c.say(said)
                    c.writer.write_eof()
                    await asyncio.wait_for(c.reader.read(20_000), 5)
                except ConnectionError:
                    pass
                c.close()
            await box.until(lambda: not box.service.doors.visits)
            assert box.service.doors.state[door] == "open"
            c = await box.visit(door)
            c.close()
            await box.until(lambda: box.cases
                            and box.cases[0]["doors"][door]["n"] == len(GARBAGE) + 1)
            assert len(box.cases) == 1                  # all of it is one story
    run(go())
    assert "failed" not in caplog.text


def test_a_visit_ends_when_nothing_comes_when_it_lasts_too_long_and_when_it_is_too_much(
        running, monkeypatch):
    monkeypatch.setattr(limits, "QUIET_SECONDS", .2)
    monkeypatch.setattr(limits, "TALK_SECONDS", .6)

    async def go():
        async with running(("telnet", "ftp")) as box:
            silent = await box.visit("telnet")
            assert b"login" in await silent.rest()      # it is closed, although nobody spoke
            slow = await box.visit("telnet", PHONE)
            began = asyncio.get_running_loop().time()
            with pytest.raises(ConnectionError):
                while True:                             # one letter at a time, for ever
                    await slow.say(b"a")
                    await asyncio.sleep(.05)
            assert .4 < asyncio.get_running_loop().time() - began < 3
            much = await box.visit("ftp")
            with pytest.raises((ConnectionError, asyncio.IncompleteReadError)):
                while True:
                    await much.say(b"NOOP\r\n" * 100)
                    await much.until(b"\n")
            await box.until(lambda: not box.service.doors.visits)
    run(go())


def test_who_reads_nothing_does_not_keep_the_door_busy(running, monkeypatch):
    monkeypatch.setattr(limits, "TALK_SECONDS", .5)
    monkeypatch.setattr(limits, "TALK_BYTES", 400_000)

    async def go():
        async with running(("ftp",)) as box:
            c = await box.visit("ftp")
            c.writer.transport.pause_reading()
            c.writer.write(b"X\r\n" * 100_000)
            await box.until(lambda: box.service.doors.visits)
            await box.until(lambda: not box.service.doors.visits)
            c.writer.transport.abort()
    run(go())


def test_so_many_at_once_and_no_more(running):
    async def go():
        async with running(("telnet", "ftp")) as box:
            mine = [await box.visit("telnet") for _ in range(limits.TALKS_EACH + 5)]
            await box.until(lambda: any(s["do"] == "refused" and s["n"] == 5
                                        for c in box.cases for s in c["steps"]))
            assert box.service.doors.visits == limits.TALKS_EACH
            others = [await box.visit("ftp", f"127.0.1.{n}") for n in range(limits.TALKS + 10)]
            await box.until(lambda: box.service.doors.visits == limits.TALKS)
            for c in mine + others:
                c.close()
            await box.until(lambda: not box.service.doors.visits)
            c = await box.visit("telnet")               # and then it is there again
            assert b"login" in await c.until(b"login: ")
            c.close()
    run(go())


def test_the_name_of_a_program_comes_from_our_list_only():
    assert faces.program(b"GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (compatible; Nmap ...") == "nmap"
    assert faces.program(b"User-Agent: curl/8") == "curl"
    assert faces.program(b"User-Agent: <script>alert(1)</script>") == ""
