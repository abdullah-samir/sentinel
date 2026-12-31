# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Static, offline remediation guidance.

Maps a finding to a short fix plus a one-line risk note. No network calls and no
version-age guessing — just a curated offline lookup so the report is actionable.

Order of trust: advice the finding carries itself (a detection template's
"Remediation:" paragraph) → a CVE upgrade → the finding's TYPE → the service name,
for findings that ARE about an exposed service. A finding none of these match gets no
advice at all: a wrong or generic fix printed under a specific problem is worse than
none.
"""
from __future__ import annotations

import re
from typing import Dict, Optional, Tuple

from core.radio import doors_words
from reporting.risk import finding_class

NVD_DETAIL_BASE = "https://nvd.nist.gov/vuln/detail/"
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Finding-TYPE -> {fix, risk}. Specific, actionable guidance per finding type
# produced across the v2/v3 modules. Checked before the service-token match, so a
# typed finding gets precise guidance; untyped service findings still fall through
# to the service lookup below (fully backward-compatible).
TYPE_REMEDIATION: Dict[str, Dict[str, str]] = {
    "tls_expired": {
        "fix": "Renew/replace the TLS certificate and automate renewal (e.g. ACME).",
        "risk": "An expired certificate breaks trust and trains users to click through warnings."},
    "tls_self_signed": {
        "fix": "Replace the self-signed certificate with one from a trusted CA.",
        "risk": "Self-signed certificates cannot be validated and are trivially spoofed."},
    "tls_deprecated_protocol": {
        "fix": "Disable SSLv3/TLS1.0/1.1; require TLS 1.2+ with modern ciphers.",
        "risk": "Deprecated TLS versions are vulnerable to known downgrade/crypto attacks."},
    "tls_untrusted": {
        "fix": "Install a complete, trusted certificate chain from a recognized CA.",
        "risk": "An untrusted chain prevents clients from verifying the server's identity."},
    "ids_alert": {
        "fix": "Investigate the alerting host and signature; contain it if confirmed.",
        "risk": "An IDS signature fired — possible active intrusion or exploit attempt."},
    "ids_notice": {
        "fix": "Review the Zeek notice and confirm whether the behavior is expected.",
        "risk": "Zeek flagged anomalous activity worth a human look."},
    "rf_wideband_activity": {
        "fix": "Repeat the scan at another time and place. If the whole band stays busy, walk "
               "towards the strongest signal to find the source, and use 5 GHz or a cable "
               "for anything that must not drop out.",
        "risk": "A jammer or strong interference on 2.4 GHz cuts Wi-Fi, Zigbee and Bluetooth."},
    "rf_persistent_emitter": {
        "fix": "Look for a video sender, baby monitor or remote control on that frequency and "
               "switch it off to confirm.",
        "risk": "A steady signal on one frequency disturbs every network that shares it."},
    "rf_lab_channel_busy": {
        "fix": "Check again while the network is idle. If the channel stays busy, move the "
               "access point to the quieter channel named in the finding.",
        "risk": "A busy channel makes Wi-Fi slow and scans over Wi-Fi less reliable."},
    "wireless_alert": {
        "fix": "Read what the finding says about who sent the frames. If the access point sent "
               "them itself, look at the devices it names: one that is refused again and again "
               "often has an old password or sits between two access points. If they look "
               "forged, locate the transmitter by signal strength.",
        "risk": "A wireless alert can mean an attack, or a device that cannot stay connected."},
    "cleartext_cred": {
        "fix": "Move the service to an encrypted channel (TLS/SSH) and ROTATE the exposed credentials.",
        "risk": "Credentials observed in cleartext can be captured and replayed by anyone on-path."},
    "pd_finding": {
        "fix": "Review the matched nuclei template and remediate the reported exposure.",
        "risk": "An active-recon template matched a misconfiguration or exposure."},
    # --- credentials and names seen in captured traffic
    "mail_cred": {
        "fix": "Require TLS for mail (IMAPS 993, POP3S 995 or STARTTLS), turn plaintext "
               "login off, and change the exposed mailbox password.",
        "risk": "The mailbox login crossed the network in cleartext and can be replayed."},
    "snmp_community": {
        "fix": "Move to SNMPv3 with authentication and encryption, or restrict SNMP to the "
               "monitoring host; change the exposed community string.",
        "risk": "An SNMP v1/v2c community string is a password sent in cleartext."},
    "suspicious_dns": {
        "fix": "Identify the program making these lookups on the client, check the machine for "
               "malware, and block the domains at the resolver if they are not expected.",
        "risk": "Bursts of failed or high-risk lookups can be malware or DNS tunnelling, or "
                "only a misconfigured device."},
    # --- layer 2
    "arp_anomaly": {
        "fix": "Compare the listed MAC addresses with your devices. If two devices share the "
               "address, fix the DHCP/static assignment; if one MAC is unknown, disconnect it "
               "and enable dynamic ARP inspection or client isolation where available.",
        "risk": "More than one device answering for an address can be a repeater, an address "
                "conflict, or ARP spoofing (traffic interception)."},
    "rogue_device": {
        "fix": "Confirm who owns this device. Add it to the expected list if it is legitimate, "
               "otherwise disconnect it and change the Wi-Fi password.",
        "risk": "A device from an unexpected vendor may have been connected without approval."},
    # --- Wi-Fi configuration
    "wifi_open": {
        "fix": "If this network is yours, turn on WPA2/WPA3 (or OWE for a guest network). If it "
               "is a neighbour's, nothing needs fixing; keep your devices from joining it.",
        "risk": "Anyone in range can read unencrypted traffic on an open network."},
    "wifi_wep": {
        "fix": "If this network is yours, replace WEP with WPA2/WPA3 and choose a new password.",
        "risk": "WEP keys can be recovered in minutes."},
    "wifi_wps": {
        "fix": "If this network is yours, disable WPS (at least PIN mode) in the access point.",
        "risk": "The WPS PIN can be brute-forced to obtain the Wi-Fi password."},
    # --- Wi-Fi attacks seen on air
    "deauth_flood_src": {
        "fix": "If the access point sent the frames itself, look for devices that cannot stay "
               "connected (old password, weak signal, between two access points). If they look "
               "forged, enable Protected Management Frames (802.11w, mandatory with WPA3) on "
               "the access point and locate the transmitter by signal strength.",
        "risk": "Forged deauthentication frames knock clients offline and are often the first "
                "step of a handshake capture or an evil-twin attack. Sent by the access point "
                "itself they only mean that a device is not getting on."},
    "beacon_flood": {
        "fix": "Locate the transmitter by signal strength; tell users to join only known "
               "networks while it is active.",
        "risk": "A flood of fake networks hides a malicious access point and disrupts clients."},
    "evil_twin": {
        "fix": "Check whether the second access point is yours (a repeater or mesh node). If "
               "not, locate it, warn users, and use WPA3 or 802.1X with certificate checks.",
        "risk": "A copy of your network name can lure clients and capture their traffic."},
    # --- what the Tripwire (core/tripwire) reports; each case brings its own advice.
    "tripwire_login": {
        "fix": "Find out whose device it is and who used it. If nobody can explain it, take it "
               "off the Wi-Fi, then update it or set it back to how it was when new.",
        "risk": "Somebody at this device, or a program on it, wanted to get into another one."},
    "tripwire_search": {
        "fix": "If it was you, or an app you use, say so on the page Tripwire. If not, look at "
               "the device, and scan it.",
        "risk": "Whoever has just got into a network first looks for what else is there."},
    "tripwire_touch": {
        "fix": "Nothing to do if it stays with one touch.",
        "risk": "Nothing in a home needs a false door, but a single touch is often a mistake."},
    # --- what the radio features (core/radio) report. The radio guard brings its own advice.
    "radio_new_device": {
        "fix": "Compare the address with the labels of your devices. If nobody knows it, change "
               "the Wi-Fi password: then it has to leave.",
        "risk": "It can be a new device of yours, a guest, or somebody who knows the password."},
    "radio_attack": {
        "fix": "Switch on \"protected management frames\" (802.11w, always on with WPA3) in the "
               "router. Use a cable for what must not drop out, or the other band (2.4 or 5 GHz) "
               "if only one is attacked.",
        "risk": "Forged messages throw devices off the Wi-Fi, so cameras and sensors can miss "
                "something."},
    "radio_jam": {
        "fix": "Think of what was switched on near the box at that time: a microwave oven, a "
               "baby monitor, a video sender. Switch it off and look again. Connect what must "
               "not drop out, such as cameras and alarm devices, by cable or 5 GHz. If it comes "
               "back and nobody knows why, the telecom authority of your country can search for "
               "the source.",
        "risk": "While it lasts, cameras, sensors and locks on 2.4 GHz cannot report."},
    "own_device_hotspot": {
        "fix": doors_words.UNPLUG,
        "risk": doors_words.OPEN[True] + " One with a password can still have that of the "
                "factory."},
    "radio_air_disturber": {
        "fix": "Scan again when it is off. If it is always there, use 5 GHz for what matters.",
        "risk": "Devices on the same channel answer late or not at all."},
    # --- template / script results
    "tls_weak_cipher": {
        "fix": "Disable the reported cipher; allow only AEAD suites (AES-GCM, ChaCha20) with "
               "forward secrecy.",
        "risk": "Weak ciphers can be broken or downgraded to by an on-path attacker."},
    "nse_vuln": {
        "fix": "Confirm the script's result by hand, then apply the vendor update for the "
               "service it names.",
        "risk": "An nmap vulnerability script reported this service as vulnerable."},
}
TYPE_REMEDIATION["deauth_flood_aggregate"] = TYPE_REMEDIATION["deauth_flood_src"]
TYPE_REMEDIATION["beacon_ssid_spam"] = TYPE_REMEDIATION["beacon_flood"]
TYPE_REMEDIATION["open_wifi"] = TYPE_REMEDIATION["wifi_open"]
# red.detect names its findings after the template id ("tls-cert-expired").
TYPE_REMEDIATION["tls_cert_expired"] = TYPE_REMEDIATION["tls_expired"]
TYPE_REMEDIATION["tls_cert_expiring_soon"] = TYPE_REMEDIATION["tls_expired"]

# canonical key -> {fix, risk}
REMEDIATION: Dict[str, Dict[str, str]] = {
    "telnet": {"fix": "Disable Telnet; manage the device over SSH instead.",
               "risk": "Telnet carries credentials and sessions in cleartext."},
    "ftp": {"fix": "Replace FTP with SFTP or FTPS and disable anonymous login.",
            "risk": "FTP transmits credentials and files in cleartext."},
    "r-services": {"fix": "Disable rlogin/rsh/rexec; use SSH with key auth.",
                   "risk": "Berkeley r-services trust source hosts and send cleartext."},
    "smbv1": {"fix": "Disable SMBv1; require SMBv2/3 with signing, then patch.",
              "risk": "SMBv1 is obsolete and wormable (e.g. EternalBlue / WannaCry)."},
    "smb": {"fix": "Limit SMB to trusted subnets, require signing, and patch.",
            "risk": "Exposed SMB shares widen the attack and data-theft surface."},
    "plain-http": {"fix": "Serve over HTTPS/TLS and redirect HTTP to HTTPS.",
                   "risk": "Plaintext HTTP can be read or tampered with in transit."},
    "upnp": {"fix": "Disable UPnP at the network edge; restrict to the trusted LAN.",
             "risk": "UPnP can auto-expose internal services without authentication."},
    "rpcbind": {"fix": "Firewall port 111 and disable rpcbind if it is unused.",
                "risk": "rpcbind enumerates RPC services and aids DDoS amplification."},
    "rdp": {"fix": "Place RDP behind a VPN, require NLA, and patch promptly.",
            "risk": "Internet-exposed RDP is a leading ransomware entry point."},
    "vnc": {"fix": "Tunnel VNC over SSH/VPN and require strong authentication.",
            "risk": "VNC often ships with weak or no transport encryption."},
    "database": {"fix": "Bind databases to localhost/trusted nets and require auth.",
                 "risk": "Network-reachable databases risk bulk data exfiltration."},
    "mqtt": {"fix": "Require a username and password on the broker, use TLS (port 8883), and "
                    "limit who can reach it.",
             "risk": "An open MQTT broker lets anyone read or control connected devices."},
    "snmp": {"fix": "Use SNMPv3, or restrict SNMP to the monitoring host and change the default "
                    "community strings.",
             "risk": "SNMP v1/v2c sends its password in cleartext and exposes device details."},
    "tftp": {"fix": "Disable TFTP, or restrict it to the devices that boot from it.",
             "risk": "TFTP has no login: anyone who reaches it can read or write files."},
    "esp-ota": {"fix": "Set an OTA password in the device firmware, or disable over-the-air "
                       "updates when they are not needed.",
                "risk": "Without a password, anyone on the network can replace the firmware."},
    "remote-access": {"fix": "Remove the remote-access program if it is not needed; otherwise "
                             "allow only named accounts and require two-factor login.",
                      "risk": "Remote-desktop tools are a common way in after a password leak."},
    "name-resolution": {"fix": "Turn off LLMNR (group policy) and NetBIOS over TCP/IP (adapter "
                               "settings) where nothing depends on them.",
                        "risk": "Anyone on the network can answer these lookups and collect "
                                "password hashes."},
    "x11": {"fix": "Start the X server with -nolisten tcp and use SSH X forwarding instead.",
            "risk": "An open X display lets others watch the screen and log keystrokes."},
}

# Only for an exposed service nothing above knows. Labelled as general advice in the
# report ("general": True) so it never reads as a fix for this specific service.
DEFAULT = {
    "fix": "Check that this service is needed. If not, turn it off; if so, limit who can "
           "reach it and keep it updated.",
    "risk": "Every reachable service is one more way in.",
    "general": True,
}

# token (tag / nmap service name / title word) -> canonical key
ALIASES: Dict[str, str] = {
    "telnet": "telnet",
    "ftp": "ftp", "ftp-data": "ftp",
    "rlogin": "r-services", "rsh": "r-services", "rexec": "r-services",
    # nmap's own names for the r-services ports; only ever matched for an open_service
    "exec": "r-services", "login": "r-services", "shell": "r-services",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "smb": "smb",
    "http": "plain-http", "http-proxy": "plain-http", "http-alt": "plain-http",
    "upnp": "upnp",
    "rpcbind": "rpcbind", "sunrpc": "rpcbind", "portmapper": "rpcbind", "portmap": "rpcbind",
    "ms-wbt-server": "rdp", "rdp": "rdp",
    "vnc": "vnc",
    "ms-sql-s": "database", "mssql": "database", "mysql": "database",
    "postgresql": "database", "postgres": "database", "mongodb": "database",
    "mongod": "database", "redis": "database", "oracle-tns": "database",
    "mqtt": "mqtt", "snmp": "snmp", "tftp": "tftp", "esp-ota": "esp-ota",
    "anydesk": "remote-access", "teamviewer": "remote-access",
    "netbios-ns": "name-resolution", "llmnr": "name-resolution",
    "x11": "x11",
}

# Finding types that describe ONE exposed network service. Only these may be matched by
# service name: "http" in the tags of a missing-header finding does not make "serve over
# HTTPS" its fix.
_SERVICE_TYPES = {"open_service"}
_FIX_MARK = re.compile(r"(?:^|\n)\s*Remediation:\s*", re.IGNORECASE)


# For alarms about disconnect messages when somebody has looked at the messages themselves: the
# tag says who sent them, and then the advice does not have to cover both cases.
_DISCONNECT_TYPES = ("deauth_flood_src", "deauth_flood_aggregate", "wireless_alert")
_BY_SENDER: Dict[str, Dict[str, str]] = {
    "deauth:own": {
        "fix": "Nothing has to be done. If it happens often, look at the device it is sent to "
               "most: it often has an old password or stands between two access points.",
        "risk": "Your own access point sent these messages. That is normal, and only means that "
                "a device could not stay connected."},
    "deauth:forged": {
        "fix": "Enable protected management frames (802.11w, always on with WPA3) in the access "
               "point. Use a cable for what must not drop out, or the other band (2.4 or 5 GHz) "
               "if only one is attacked.",
        "risk": "Forged messages throw devices off the Wi-Fi and are often the first step of a "
                "handshake capture or an evil-twin attack."},
}


def split_remediation(detail) -> Tuple[str, str]:
    """``(description, fix)``: separate the "Remediation: …" paragraph a detection
    template appends to its detail. ``fix`` is "" when there is none."""
    text = str(detail or "")
    m = None
    for m in _FIX_MARK.finditer(text):
        pass                                          # the LAST marker starts the fix
    if m is None:
        return text, ""
    return text[:m.start()].rstrip(), " ".join(text[m.end():].split())


def _match(finding: dict) -> Optional[Dict[str, str]]:
    """Guidance for an exposed service, by its service name."""
    tags = [str(t).lower() for t in (finding.get("tags") or [])]
    title = str(finding.get("title", "")).lower()
    detail = str(finding.get("detail", "")).lower()
    evidence = str(finding.get("evidence", "")).lower()
    blob = " ".join([title, detail, evidence] + tags)

    # SMBv1 is a stronger, more specific signal than generic SMB.
    if "smbv1" in blob or "smb1" in blob:
        return REMEDIATION["smbv1"]

    tokens = list(tags)                       # structured tags first
    for ch in "()/,":
        title = title.replace(ch, " ")
    tokens += title.split()                   # then tokens parsed from the title
    for tok in tokens:
        key = ALIASES.get(tok)
        if key:
            return REMEDIATION[key]
    return None


def _cve_of(finding: dict) -> str:
    """The CVE id for a finding, from a ``cve:`` tag or the title/evidence."""
    for t in (finding.get("tags") or []):
        s = str(t)
        if s.lower().startswith("cve:"):
            return s.split(":", 1)[1].strip().upper()
    for field in (finding.get("title", ""), finding.get("evidence", "")):
        m = _CVE_RE.search(str(field))
        if m:
            return m.group(0).upper()
    return ""


def _product_of(finding: dict) -> str:
    """A human product name from a ``cpe:`` tag (vendor:product), "" without one."""
    for t in (finding.get("tags") or []):
        s = str(t)
        if s.lower().startswith("cpe:"):
            rest = s.split(":", 1)[1]
            # matched_cpe is "vendor:product[:version]"; a full 2.3 URI is also tolerated
            parts = [p for p in rest.replace("cpe:2.3:", "").split(":") if p and p != "*"]
            # drop a leading part-letter like 'a'/'o'/'h'
            if parts and parts[0] in ("a", "o", "h"):
                parts = parts[1:]
            if len(parts) >= 2:
                # NVD calls the vendor of a small project "<product>_project" or the same
                same = parts[0] == parts[1] or parts[0].endswith("_project")
                return " ".join(parts[1:2] if same else parts[:2]).replace("_", " ")
            if parts:
                return parts[0].replace("_", " ")
    return ""


def _vuln_remediation(finding: dict) -> Optional[Dict[str, str]]:
    cve = _cve_of(finding)
    if not cve:
        return None
    product = _product_of(finding)
    link = f"{NVD_DETAIL_BASE}{cve}"
    kev = "kev" in [str(t).lower() for t in (finding.get("tags") or [])]
    danger = ("it is on CISA's Known-Exploited list — patch urgently." if kev else
              "unpatched it may be exploitable." if product else
              "It may be exploitable while unpatched.")
    risk = f"{cve} affects {product}; {danger}" if product else danger[:1].upper() + danger[1:]
    return {"fix": f"Upgrade {product or 'the affected software'} to a fixed version. "
                   f"Details: {link}", "risk": risk}


def remediation_for(finding: dict) -> Optional[Dict[str, str]]:
    """Return {fix, risk} for a finding, or None when there is no advice that fits it.

    Order: the scan's own notes (none) -> CVE upgrade + NVD link -> the finding's own
    "Remediation:" paragraph -> per-type guidance -> service name (exposed services
    only). An exposed service of low severity or worse that nothing recognises gets
    DEFAULT, flagged ``general``."""
    if finding_class(finding) in ("notice", "change"):
        return None
    ftype = str(finding.get("type", "")).lower()
    tags = [str(t).lower() for t in (finding.get("tags") or [])]
    if ftype == "vuln" or "vuln" in tags:
        vuln = _vuln_remediation(finding)
        if vuln:
            return vuln
    typed = TYPE_REMEDIATION.get(ftype.replace("-", "_"))
    if ftype in _DISCONNECT_TYPES:
        typed = next((_BY_SENDER[t] for t in tags if t in _BY_SENDER), typed)
    own = split_remediation(finding.get("detail"))[1]
    if own:
        return {"fix": own, "risk": typed["risk"] if typed else ""}
    if typed:
        return typed
    if ftype not in _SERVICE_TYPES:
        return None
    specific = _match(finding)
    if specific:
        return specific
    sev = str(finding.get("severity", "info")).lower()
    return DEFAULT if sev in ("low", "medium", "high", "critical") else None
