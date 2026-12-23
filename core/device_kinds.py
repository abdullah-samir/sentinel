# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What KIND of thing a device is, in the words and pictures of the UI.

Scans describe a device in many ways ("Router / IoT gateway", "Computer /
general-purpose host", "IoT device (ESPHome)", nothing at all). The asset page, the
topology page and the front panel all sort devices into the same few groups, so the
mapping lives here once: ``kind_of`` for the kind (``judge`` also says why), ``KINDS`` for
its label, group and icon (a name in ``dashboard/templates/_icons.html``).

A kind is a way to SORT devices, never a finding: when nothing says what a device is,
it is "unknown" and stays that way. What to CALL a device follows the same rule on every
page too: ``short_name`` for the name it has, ``called`` for one without a name, ``wording``
for the line that says what it is. Pure, no I/O, never raises.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from core.oui import is_private_mac


@dataclass(frozen=True)
class Kind:
    key: str
    label: str            # one device: "Smart-home device"
    plural: str
    group: str            # key in GROUPS
    icon: str
    about: str            # one plain sentence for a reader who does not know the term


@dataclass(frozen=True)
class Group:
    key: str
    label: str
    order: int
    color: str            # the same on every page; checked for colour-blind readers in this
    about: str            # order, and far from the colours of the severities


GROUPS: Dict[str, Group] = {g.key: g for g in (
    Group("network", "Network equipment", 0, "#1AA9D1",
          "Routers, access points and switches: everything else depends on them."),
    Group("computers", "Computers and servers", 1, "#9474F0",
          "Machines people work on, and the ones that serve files, media or automation."),
    Group("smart_home", "Smart home and IoT", 2, "#4FA83A",
          "Switches, sensors, cameras and other small devices with firmware of their own."),
    Group("personal", "Phones and tablets", 3, "#4C86F0",
          "Handheld devices. They sleep, move about and often hide their hardware address."),
    Group("media", "Media and printers", 4, "#DB5AA3", "TVs, speakers, players and printers."),
    Group("unknown", "Not identified", 5, "#7F8FA9",
          "They are on the network, but nothing they said shows what they are."),
)}

KINDS: Dict[str, Kind] = {k.key: k for k in (
    Kind("appliance", "This appliance", "This appliance", "network", "shield",
         "The Sentinel device that runs the scans."),
    Kind("router", "Router", "Routers", "network", "router",
         "Connects this network to the internet and hands out its addresses."),
    Kind("access_point", "Access point", "Access points", "network", "wifi",
         "Provides or extends the Wi-Fi."),
    Kind("switch", "Network switch", "Network switches", "network", "layers",
         "Connects wired devices with each other."),
    Kind("hub", "Smart-home hub", "Smart-home hubs", "computers", "home",
         "Controls the smart-home devices; whoever controls it controls them."),
    Kind("server", "Server", "Servers", "computers", "server",
         "Offers services such as files, web pages or remote access."),
    Kind("computer", "Computer", "Computers", "computers", "monitor",
         "A desktop or laptop computer."),
    Kind("camera", "Camera", "Cameras", "smart_home", "camera",
         "A network camera: it sees the room, so its access matters."),
    Kind("smart_device", "Smart-home device", "Smart-home devices", "smart_home", "bulb",
         "A smart switch, light or sensor, or a household appliance."),
    Kind("phone", "Phone or tablet", "Phones and tablets", "personal", "phone",
         "A handheld device. Few open ports are normal."),
    Kind("media", "Media device", "Media devices", "media", "tv",
         "A TV, speaker or streaming player."),
    Kind("printer", "Printer", "Printers", "media", "printer",
         "A network printer; it may keep copies of what it printed."),
    Kind("unknown", "Unidentified device", "Unidentified devices", "unknown", "question",
         "Nothing it said shows what it is."),
)}

# device_type wording -> kind. First match wins, so the specific comes first.
_TYPE_WORDS: Tuple[Tuple[str, str], ...] = (
    ("home-automation", "hub"), ("home assistant", "hub"), ("smart-home hub", "hub"),
    ("camera", "camera"), ("webcam", "camera"),
    ("shares a printer", "computer"), ("printer", "printer"), ("scanner", "printer"),
    ("iot device", "smart_device"), ("smart-home", "smart_device"), ("esphome", "smart_device"),
    ("power device", "smart_device"), ("specialized device", "smart_device"),
    ("wireless access point", "access_point"), ("router", "router"), ("gateway", "router"),
    ("firewall", "router"), ("access point", "access_point"),
    ("network switch", "switch"), ("bridge", "switch"), ("load balancer", "switch"),
    ("nas", "server"), ("file server", "server"), ("storage", "server"), ("media server", "server"),
    ("web server", "server"), ("server", "server"),
    ("mobile", "phone"), ("phone", "phone"), ("tablet", "phone"),
    ("media device", "media"), ("speaker", "media"), ("game console", "media"), ("tv", "media"),
    ("windows", "computer"), ("apple computer", "computer"), ("raspberry", "computer"),
    ("computer", "computer"),
)
# Vendors that make mostly one kind of thing (used only when nothing else says what a device
# is), by whole words of the name they are registered with.
_VENDOR_KINDS: Dict[str, str] = {name: kind for kind, names in (
    ("smart_device", "espressif, tuya, shelly, allterco, sonoff, itead, philips lighting, signify, "
                     "broadlink, lumi united, meross, tado gmbh, netatmo, nest labs, ecobee, "
                     "haier, midea, gree electric, bsh, whirlpool, miele, electrolux, daikin, "
                     "dyson, irobot, roborock, withings"),
    ("router", "tp-link, mikrotik, routerboard, netgear, zyxel, d-link, huawei technologies, avm, "
               "tenda, mercusys, keenetic, arcadyan, sagemcom, technicolor, vantiva, arris, "
               "commscope"),
    ("access_point", "ubiquiti, ruckus, ruijie"),
    ("camera", "hikvision, dahua, reolink, ezviz, amcrest, ring llc, arlo, blink by amazon, "
               "axis communications, uniview, vivotek"),
    ("media", "sonos, roku, bose corporation, vizio, hisense visual, tcl king, nintendo, "
              "sony interactive, harman"),
    ("printer", "seiko epson, brother industries, lexmark, canon, kyocera"),
    ("server", "synology, qnap"),
    ("computer", "intel corporate, intel corporation, dell inc, dell emc, micro-star, giga-byte, "
                 "raspberry pi"),
    ("phone", "oneplus, oppo, vivo mobile, realme, xiaomi communications, motorola mobility, "
              "honor device, huawei device, nothing technology, tecno mobile, itel mobile, "
              "tct mobile, infinix, fairphone, hmd global"),
) for name in names.split(", ")}
_VENDOR_RE = re.compile(r"(?<![a-z0-9])(?:" + "|".join(map(re.escape, _VENDOR_KINDS))
                        + r")(?![a-z0-9])")
_GLUED = re.compile(r"(?<=[a-z])(?=(?:Technolog|Electronic|Communicat|Network|Digital)[a-z]*\b)")
# Ports only one kind of device has open, and what happens there.
_PORT_KINDS: Tuple[Tuple[int, str, str], ...] = (
    (8123, "hub", "Home Assistant is used there"),
    (6053, "smart_device", "ESPHome devices are controlled there"),
    (6668, "smart_device", "Tuya smart-home devices are controlled there"),
    (56800, "smart_device", "Haier appliances are controlled there"),
    (62078, "phone", "iPhones and iPads sync there"),
    (9100, "printer", "printers take their print jobs there"),
    (554, "camera", "cameras send their video there"),
    (3389, "computer", "Windows offers its remote desktop there"),
    (445, "computer", "computers share files there"),
)
# Types that only mean "it is there".
_EMPTY_TYPES = ("", "-", "host", "networked host")
# Types drawn from a general impression (an operating-system family, one common port).
# They hold until something specific is known: a chip maker's board is no "computer".
_VAGUE_TYPES = ("computer / general-purpose host", "specialized device",
                "web server / appliance", "server / host (ssh)", "nas / file server")


# Systems that only small devices run; nmap files them under "general purpose" too.
_SMALL_SYSTEMS = ("lwip", "freertos", "contiki", "threadx", "zephyr")


def is_small_system(os_guess) -> bool:
    return any(name in str(os_guess or "").lower() for name in _SMALL_SYSTEMS)


_GADGET = re.compile(r"(\S.*?) \((lwIP[^()]*)\)")


def system_name(os_guess, vendor="") -> str:
    """What nmap's guess really says about a device. It calls everything that runs lwIP by
    the first gadget in its list with the same version, "Philips Hue Bridge (lwIP 1.4.1)":
    only the software is known, unless the maker is the one it names."""
    text = str(os_guess or "")
    found = _GADGET.fullmatch(text)
    if found is None:
        return text
    brand, product = (re.sub(r"[^a-z0-9]", "", s.lower())
                      for s in (maker(vendor).split(" ")[0], found[1]))
    return text if len(brand) > 1 and product.startswith(brand) else found[2]


def _first(text: str, table) -> str:
    return next((kind for word, kind in table if word in text), "")


def _by_maker(vendor) -> str:
    found = _VENDOR_RE.search(_GLUED.sub(" ", str(vendor or "")).lower())   # "HaierTechnology"
    return _VENDOR_KINDS[found.group(0)] if found else ""


def is_specific(device_type) -> bool:
    """Does this wording say more than "a device"? ("Windows computer" does, "Host" and
    "Specialized device" do not.)"""
    typ = str(device_type or "").strip().lower()
    return typ not in _EMPTY_TYPES and typ not in _VAGUE_TYPES


def certainty(device_type, reasoning="") -> int:
    """What a scan's wording is worth: 0 says nothing ("Host"), 1 is an impression, 2 is
    something the device showed. nmap's guess from the way the network stack behaves is an
    impression, however sure it sounds: it takes ESP modules for webcams."""
    if str(device_type or "").strip().lower() in _EMPTY_TYPES:
        return 0
    guessed = "fingerprint" in str(reasoning or "").lower()
    return 2 if is_specific(device_type) and not guessed else 1


def _scan_said(device_type, reasoning, confidence) -> str:
    """The scan's own reason, as sentences."""
    why = str(reasoning or "").replace("(heuristic)", "").strip(" .")
    why = why.replace("1 open port(s)", "1 open port").replace("(s)", "s")
    if not why:
        return f"The scan described it as \u201c{str(device_type).strip()}\u201d."
    sure = str(confidence or "").strip().lower()
    return f"{why[0].upper()}{why[1:]}." + (f" Confidence: {sure}." if sure else "")


def judge(device_type="", vendor="", open_ports: Iterable = (), *, mac="", reasoning="",
          confidence="", os_guess="", is_self: bool = False,
          is_gateway: bool = False) -> Tuple[str, str]:
    """(kind, why) for one device: the key in :data:`KINDS`, from the best evidence there
    is, and a plain sentence naming that evidence. In this order: what the scan concluded
    (`reasoning` and `confidence` as it recorded them), a port only one kind of device
    has, the maker, a system only small devices run, a general impression."""
    if is_self:
        return "appliance", "It is the device that runs the scans."
    typ = str(device_type or "").strip().lower()
    kind = "" if typ in _EMPTY_TYPES else _first(typ, _TYPE_WORDS)
    if is_gateway and kind != "access_point":
        return "router", "Traffic from this network to the outside goes through it."
    specific = kind and typ not in _VAGUE_TYPES
    said = _scan_said(device_type, reasoning, confidence) if kind else ""
    if specific and certainty(typ, reasoning) == 2:
        return kind, said
    ports = set()
    for p in open_ports or ():
        try:
            ports.add(int(p))
        except (TypeError, ValueError):
            continue
    for port, by_port, use in _PORT_KINDS:
        if port in ports:
            return by_port, f"Port {port} is open: {use}."
    if specific:                       # a guess: a telling port outranks it, a maker does not
        return kind, said
    by_maker = _by_maker(vendor)
    if by_maker:
        return by_maker, f"Judged by its maker, {str(vendor).strip(' .')}."
    if is_small_system(os_guess):
        return "smart_device", (f"It answers like {system_name(os_guess, vendor).strip(' .')}, "
                                "which small devices run.")
    if kind:
        return kind, said
    # A made-up address without a single known open port: in practice always somebody's phone.
    if not ports and is_private_mac(mac):
        return "phone", "It uses a made-up hardware address, as phones do, and no open port is known."
    return "unknown", KINDS["unknown"].about


def kind_of(device_type="", vendor="", open_ports: Iterable = (), **more) -> str:
    """The key in :data:`KINDS` for one device; see :func:`judge`."""
    return judge(device_type, vendor, open_ports, **more)[0]


def describe(kind: str) -> Kind:
    return KINDS.get(str(kind or ""), KINDS["unknown"])


def group_of(kind: str) -> Group:
    return GROUPS[describe(kind).group]


# --------------------------------------------------------------------------- #
# what to call a device
# --------------------------------------------------------------------------- #
_NAME_SUFFIXES = (".local", ".lan", ".home", ".localdomain", ".home.arpa", ".fritz.box")
_MAKER_NOISE = set(
    "shenzhen shen zhen hangzhou guangdong gd beijing shanghai zhejiang chongqing hefei xiamen "
    "qingdao wuhan chengdu sichuan nanjing suzhou dongguan ningbo fujian the".split())
_MAKER_END = set(
    # what a firm calls itself, and its legal form in many countries
    "technologies technology technoly tech corporate corporation corp company co cie inc "
    "incorporated ltd limited llc gmbh kg ag ab a/s sa s.a sas srl s.r.l spa s.p.a bv b.v nv n.v "
    "oy oyj plc pte pty kk trading electronics electronic electrical appliances international intl "
    "int'l mobile mobility communications communication telecommunications telecommunication "
    "telecom systems networks network industries industrial ind holdings group digital information "
    "intelligent smart device devices labs solutions usa chongqing".split())
# Alone they name nobody: "China Mobile", "Cloud Network Technology".
_NO_NAME = {"china", "cloud", "integrated", "power", "general", "global", "advanced", "universal",
            "american", "new", "first", "data"}
# How well-known makers are called, whatever they registered as.
_BRANDS = {
    "avm": "AVM", "asustek": "ASUS", "epson": "Epson", "fiberhome": "FiberHome",
    "giga-byte": "Gigabyte", "haier": "Haier", "hisense": "Hisense", "hewlett": "HP",
    "huawei": "Huawei", "micro-star": "MSI", "midea": "Midea", "sagemcom": "Sagemcom",
    "skyworth": "Skyworth", "sony": "Sony", "tcl": "TCL", "tp-link": "TP-Link", "zte": "ZTE"}


def maker(vendor) -> str:
    """The short name of a maker: "Realme Chongqing Mobile Telecommunications" -> "Realme"."""
    text = re.sub(r"\s*[(\uff08][^)\uff09]*[)\uff09]?", " ", str(vendor or ""))
    words = _GLUED.sub(" ", text.split(" - ")[0].replace(",", " ")).split()
    brand = next((_BRANDS[w] for w in (w.lower().strip(".") for w in words[:3])
                  if w in _BRANDS), "")
    if brand:
        return brand
    while len(words) > 1 and words[0].lower().strip(".") in _MAKER_NOISE:
        words = words[1:]
    kept: List[str] = []
    for w in words:
        if kept and w.lower().strip(".()") in _MAKER_END \
                and not (len(kept) == 1 and kept[0].lower() in _NO_NAME):
            break
        kept.append(w)
    return " ".join(kept).strip(" .&") or str(vendor or "").strip()


def short_name(name) -> str:
    """The part of a name that tells devices apart: "nas.local" and "nas.example.org" are
    both "nas"."""
    name = str(name or "").strip()
    for suffix in _NAME_SUFFIXES:
        if name.lower().endswith(suffix) and len(name) > len(suffix):
            return name[:-len(suffix)]
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", name):
        return name.split(".")[0]
    return name


def in_sentence(label: str) -> str:
    """"Smart-home device" in the middle of a sentence. "TV" stays what it is."""
    return label if label[1:2].isupper() else label[:1].lower() + label[1:]


def called(kind: str, vendor="") -> str:
    """What to call a device that has no name: what it is and who made it."""
    if kind == "appliance":
        return "This appliance"
    if kind == "hub":
        return "Home Assistant"               # the only hub a scan can tell apart
    who, label = maker(vendor), describe(kind).label
    if not who:
        return label
    return f"{who} {'device' if describe(kind).key == 'unknown' else in_sentence(label)}"


def wording(kind: str, device_type="") -> str:
    """What a device is, in words: the scan's own when they say more than the kind does
    ("Router / IoT gateway"), else the kind's. "" when nobody knows."""
    if is_specific(device_type) and kind_of(device_type) == kind:
        return str(device_type).strip()
    return "" if describe(kind).key == "unknown" else describe(kind).label


ROUTERS = ("router", "access_point")      # the kinds that have several radios of their own
_RADIO_STEP = 8          # a router's radios have addresses this close together


def _octets(mac) -> Optional[List[int]]:
    parts = str(mac or "").lower().replace("-", ":").split(":")
    try:
        nums = [int(p, 16) for p in parts]
    except ValueError:
        return None
    return nums if len(nums) == 6 and all(0 <= n < 256 for n in nums) else None


def _step(radio, mac, router: bool) -> Optional[int]:
    """How far a radio's address is from a device's, None when they are unrelated. Makers
    number a device's radios in sequence and mark extra networks with the "local" bit."""
    a, b = _octets(radio), _octets(mac)
    if not a or not b or a[1:5] != b[1:5]:
        return None
    step = a[5] - b[5]
    if router:                    # its guest networks change more of the first number
        related = a[0] == b[0] or bool(a[0] & 0x02)
        return step if related and abs(step) <= _RADIO_STEP else None
    # A chip comes with a block of four addresses and counts upwards from its own. The
    # neighbouring blocks belong to other boards of the batch.
    same = (a[0] | 2) == (b[0] | 2) and step >= 0 and a[5] // 4 == b[5] // 4
    return step if same else None


def same_device(radio, mac, router: bool = False) -> bool:
    """Is this radio address one of the device with that hardware address?"""
    return _step(radio, mac, router) is not None


def radio_owner(radio, devices: Iterable[Tuple[str, str]], routers: Iterable[str] = ()) -> str:
    """Which of the devices, given as (name, hardware address), a radio belongs to; "" for
    none. `routers`: the names of those that are routers or access points. The nearest
    address wins, and of two equally near the lower."""
    routers = set(routers)
    near = [(abs(step), step < 0, name) for name, mac in devices
            if (step := _step(radio, mac, name in routers)) is not None]
    return min(near)[2] if near else ""
