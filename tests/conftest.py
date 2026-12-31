"""Suite-wide safety net: no test may touch the real network or the real sensor.

No test may probe the real network. The host-discovery campaign
(``core.hostdisc``) reaches the system through one seam, ``default_backend()``;
here it is replaced by the inert ``NullBackend`` for every test, so a module
under test that starts a campaign gets "no local networks, no side effects" and
falls back to the single caller-supplied nmap pass (which tests already fake).
Tests of the campaign itself inject their own simulated backend explicitly.

Starting the app starts its sensor bridge, which would open the real serial port, so
opening any port fails here. Tests of the bridge hand it a fake port.

And no test starts a program that reaches other machines, the air or this machine's set-up:
that is refused in the whole test process, also in a thread that outlives its test, and the
test that was running fails. Stand-ins that a test puts into its own folder are welcome.
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

_NEVER = {"sudo", "nmap", "nuclei", "httpx", "tlsx", "ping", "arping", "zeek", "suricata",
          "suricata-update", "kismet", "dumpcap", "tcpdump", "airodump-ng", "airmon-ng",
          "aireplay-ng", "hostapd", "dnsmasq", "nft", "apt", "apt-get", "modprobe", "rmmod"}
_NOT_WITH = {                                     # looking is fine, changing is not
    "tshark": {"-i"},
    "ip": {"add", "del", "delete", "set", "flush", "replace", "change"},
    "iw": {"set", "add", "del", "scan", "connect", "disconnect"},
    "nmcli": {"up", "down", "add", "modify", "delete", "connect", "disconnect", "hotspot",
              "rescan", "reload", "reapply", "on", "off"},
    "systemctl": {"start", "stop", "restart", "reload", "enable", "disable", "daemon-reload"},
}
_ONLY_ASKS = {"-V", "-version", "--version", "-h", "--help"}
_OURS = (Path(tempfile.gettempdir()).resolve(), Path(__file__).resolve().parent)
_refused = []


def _guard_programs(event, args):
    if event != "subprocess.Popen":
        return
    _executable, argv, _cwd, env = args
    words = [argv] if isinstance(argv, (str, bytes, os.PathLike)) else list(argv)
    words = [os.fsdecode(w) for w in words]
    for i, word in enumerate(words[:6]):          # also behind timeout, nice and the like
        name, rest = os.path.basename(word), set(words[i + 1:])
        if not (name in _NEVER and not (rest and rest <= _ONLY_ASKS)
                or rest & _NOT_WITH.get(name, set())):
            continue
        found = shutil.which(word, path=(env or os.environ).get("PATH"))
        if found and not any(Path(found).absolute().is_relative_to(d) for d in _OURS):
            _refused.append(f"{' '.join(words)[:300]}  (during {os.environ.get('PYTEST_CURRENT_TEST', 'no test')})")
            raise PermissionError(f"blocked: tests do not start {name}")


sys.addaudithook(_guard_programs)


def _said() -> str:
    text = "a test started a real program: " + "; ".join(_refused)
    _refused.clear()
    return text


@pytest.fixture(autouse=True)
def _no_program_that_leaves_this_machine():
    yield
    if _refused:
        pytest.fail(_said(), pytrace=False)


def pytest_sessionfinish(session):
    if _refused:                                  # from a thread that outlived the last test
        session.exitstatus = 1
        print("\n" + _said(), file=sys.stderr)


@pytest.fixture(autouse=True)
def _no_live_host_discovery(monkeypatch):
    import core.hostdisc as hostdisc
    monkeypatch.setattr(hostdisc, "default_backend", lambda: hostdisc.NullBackend())
    # Simulated LANs subclass the real backend; whatever one of them forgets to override
    # must not reach the machine (``ip``, ``sudo``) either.
    monkeypatch.setattr(hostdisc.SystemBackend, "_run", staticmethod(
        lambda argv, timeout=6.0, stdin=None: (127, "", "blocked: tests run no commands")))


@pytest.fixture(autouse=True)
def _no_installed_list_of_makers(monkeypatch):
    """What nmap knows about a hardware address differs from machine to machine, and its
    list takes a second to read."""
    monkeypatch.setattr("core.oui._NMAP_LIST", "")


@pytest.fixture(autouse=True)
def _no_processes_of_the_machine(monkeypatch):
    """No scan starts while the nmap of a dead one still runs. Whether this machine has one
    just now is not for a test to depend on."""
    monkeypatch.setattr("core.readiness._PROC", Path("/proc/none"))


@pytest.fixture(autouse=True)
def _no_wifi_adapters_of_this_machine(monkeypatch):
    """Which ones are plugged in here, and what they can do, is not for a test to depend on.
    ``tests/core/iw_world.py`` has invented ones."""
    monkeypatch.setattr("core.adapters.SYS_NET", Path("/proc/none"))


@pytest.fixture(autouse=True)
def _no_witness_of_this_machine(monkeypatch):
    """A scan of a test must not be counted by the witness of the machine it runs on. (In the
    environment, so that it also holds for programs that a test starts.)"""
    monkeypatch.setenv("SENTINEL_WITNESS_SOCKET", "/proc/none/witness.sock")


@pytest.fixture(autouse=True)
def _no_update_of_this_machine(monkeypatch):
    """Whether this machine can update its tools as root, or does so just now, is not for a
    test to depend on either."""
    for name in ("ROOT_RUN", "ROOT_STATE", "ROOT_PROGRAM", "ROOT_UNIT"):
        monkeypatch.setattr(f"core.updates.{name}", Path("/proc/none") / name)
    monkeypatch.setattr("core.updates._asked", {})


@pytest.fixture(autouse=True)
def _no_real_serial_port(monkeypatch):
    try:
        import serial
    except ImportError:
        return

    def blocked(*args, **kwargs):
        raise serial.SerialException("blocked: tests open no real port")

    monkeypatch.setattr(serial, "Serial", blocked)
