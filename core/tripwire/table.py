# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The false doors: which there are, on which port, and what each pretends to be.

Together the first five look like one believable thing: an old network camera with a recorder.
The other three are off at first, because a box that offers everything looks like what it is.
Never on 22, 53, 80 or 8000: those belong to the box's own services.
"""
from __future__ import annotations

from typing import Dict, NamedTuple


class Door(NamedTuple):
    key: str
    port: int
    title: str                              # as a heading
    called: str                             # in the middle of a sentence
    looks: str                              # what it pretends to be
    draws: str                              # who usually comes here
    first: bool                             # on, until the owner says otherwise


DOORS: Dict[str, Door] = {d.key: d for d in (
    Door("camera", 8080, "Camera page", "the false camera page",
         "The sign-in page of a network camera.",
         "People who look around with a browser, and programs that try known passwords.", True),
    Door("telnet", 23, "Telnet", "the false Telnet login",
         "The text login of an old camera or router.",
         "Programs that take over cameras and routers try this door first.", True),
    Door("ftp", 21, "File transfer (FTP)", "the false FTP login",
         "The file server of a camera's recorder.",
         "Programs that look for files without a good password.", True),
    Door("files", 445, "File sharing (SMB)", "the false file share",
         "A shared folder of a Windows computer.",
         "Programs that spread from computer to computer, and people who look for files.", True),
    Door("stream", 554, "Camera stream (RTSP)", "the false camera stream",
         "The live picture of a camera.",
         "People and programs that look for cameras to watch.", True),
    Door("desktop", 3389, "Remote desktop (RDP)", "the false remote desktop",
         "The remote desktop of a Windows computer.",
         "People who want to work on somebody else's computer.", False),
    Door("screen", 5900, "Screen sharing (VNC)", "the false screen sharing",
         "The shared screen of a computer.",
         "People who want to see somebody else's screen.", False),
    Door("shell", 2222, "Remote login (SSH)", "the false SSH login",
         "The remote login of a small server. It only greets: nobody can type a password here.",
         "Programs that try passwords for remote logins.", False),
)}
BY_PORT: Dict[int, Door] = {d.port: d for d in DOORS.values()}
