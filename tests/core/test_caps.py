"""core.caps (v3 S1): precise cap_net_raw bit decode on a crafted VFS cap xattr,
the ENODATA/ENOTSUP branches + getcap fallback, and NoNewPrivs parsing. No real
binary or capability is required — os.getxattr and the status file are mocked."""
from __future__ import annotations

import errno
import os

import core.caps as caps


def _vfs_cap(permitted0: int) -> bytes:
    """A 20-byte VFS_CAP_REVISION_2 value: 4-byte magic + (perm0,inh0,perm1,inh1)
    u32 LE. Only bytes [4:8] (permitted[0]) are decoded."""
    return (b"\x00\x00\x00\x02"
            + permitted0.to_bytes(4, "little")
            + b"\x00\x00\x00\x00"          # inheritable[0]
            + b"\x00\x00\x00\x00"          # permitted[1]
            + b"\x00\x00\x00\x00")         # inheritable[1]


def test_decode_cap_net_raw_present(monkeypatch):
    monkeypatch.setattr(os, "getxattr", lambda *_a, **_k: _vfs_cap(1 << 13))
    assert caps.has_cap_net_raw("/usr/bin/suricata") is True


def test_decode_cap_net_raw_absent(monkeypatch):
    # cap_net_admin (bit 12) set but NOT cap_net_raw (bit 13).
    monkeypatch.setattr(os, "getxattr", lambda *_a, **_k: _vfs_cap(1 << 12))
    assert caps.has_cap_net_raw("/usr/bin/suricata") is False


def test_decode_both_caps_present(monkeypatch):
    monkeypatch.setattr(os, "getxattr", lambda *_a, **_k: _vfs_cap((1 << 12) | (1 << 13)))
    assert caps.has_cap_net_raw("/usr/bin/zeek") is True


def test_short_value_is_false(monkeypatch):
    monkeypatch.setattr(os, "getxattr", lambda *_a, **_k: b"\x00\x00\x00")
    assert caps.has_cap_net_raw("/x") is False


def test_no_path_is_false():
    assert caps.has_cap_net_raw("") is False
    assert caps.has_cap_net_raw(None) is False


def test_enodata_is_false(monkeypatch):
    def boom(*_a, **_k):
        raise OSError(errno.ENODATA, "no data")
    monkeypatch.setattr(os, "getxattr", boom)
    # ENODATA means no capability set -> False, never the getcap fallback.
    monkeypatch.setattr(caps, "_getcap_fallback", lambda _p: True)
    assert caps.has_cap_net_raw("/usr/bin/suricata") is False


def test_enotsup_uses_getcap_fallback(monkeypatch):
    def boom(*_a, **_k):
        raise OSError(errno.ENOTSUP, "not supported")
    monkeypatch.setattr(os, "getxattr", boom)
    called = {}
    def fake_fallback(path):
        called["path"] = path
        return True
    monkeypatch.setattr(caps, "_getcap_fallback", fake_fallback)
    assert caps.has_cap_net_raw("/usr/bin/suricata") is True
    assert called["path"].endswith("suricata")


def test_getcap_fallback_parses_output(monkeypatch):
    monkeypatch.setattr(caps.shutil, "which", lambda _n: "/sbin/getcap")

    class _R:
        stdout = "/usr/bin/suricata cap_net_admin,cap_net_raw=eip\n"
    monkeypatch.setattr(caps.subprocess, "run", lambda *_a, **_k: _R())
    assert caps._getcap_fallback("/usr/bin/suricata") is True


def test_getcap_fallback_absent_is_false(monkeypatch):
    monkeypatch.setattr(caps.shutil, "which", lambda _n: None)
    assert caps._getcap_fallback("/usr/bin/suricata") is False


class _FakeStatus:
    def __init__(self, lines):
        self._lines = lines
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False
    def __iter__(self):
        return iter(self._lines)


def test_no_new_privs_true(monkeypatch):
    monkeypatch.setattr("builtins.open",
                        lambda *_a, **_k: _FakeStatus(["Name:\tx\n", "NoNewPrivs:\t1\n"]))
    assert caps.no_new_privs() is True


def test_no_new_privs_false(monkeypatch):
    monkeypatch.setattr("builtins.open",
                        lambda *_a, **_k: _FakeStatus(["NoNewPrivs:\t0\n"]))
    assert caps.no_new_privs() is False


def test_no_new_privs_unreadable_is_false(monkeypatch):
    def boom(*_a, **_k):
        raise OSError("nope")
    monkeypatch.setattr("builtins.open", boom)
    assert caps.no_new_privs() is False
