# Settings

Everything has a default, and a first scan needs no setting at all. In order of precedence:

1. a flag of the command line, or a choice in the launcher, for one run
2. the environment
3. `deploy/sentinel.env`
4. the dashboard's Settings page
5. the default

`deploy/sentinel.env` has one `SENTINEL_*=value` per line. Copy
[`deploy/sentinel.env.example`](../deploy/sentinel.env.example) to start with; it explains the most
useful ones. Services read the file when they start, `sentinel` in a shell reads it every time, except for its
`SENTINEL_DASH_*` lines: they are for the dashboard's service only.
[`core/config.py`](../core/config.py) lists every setting of a scan. For a switch, 1 is on and 0 is
off.

## Boundaries

| Setting | Default | Meaning |
|---|---|---|
| `SENTINEL_SCOPE` | blank | The networks and hosts that may be assessed. Blank: only a run's own target |
| `SENTINEL_AUTHORIZED_LAB` | 1 | 0 leaves out everything intrusive |
| `SENTINEL_WIFI_OWN_NETWORKS` | blank | Your Wi-Fi networks, by name or access-point address. Only these, and the one the appliance is on, are graded |
| `SENTINEL_MIN_FREE_DISK`, `_MIN_FREE_MEM` | 300 MB, 120 MB (in bytes) | A run stops, and says so, when less than this is free |

## How a scan works

| Setting | Default | Meaning |
|---|---|---|
| `SENTINEL_PROFILE` | `standard` | The depth of a run whose workflow names none |
| `SENTINEL_NMAP_PRIVILEGED` | 0 | 1: SYN scans and operating system detection, through the scoped sudo rule in `deploy/sudoers.d/` |
| `SENTINEL_NMAP_TIMING`, `_NMAP_TIMEOUT`, `_NMAP_TOP_PORTS` | 4, 300 s, automatic | As the flags of `sentinel run` |
| `SENTINEL_TRIGGERS_ENABLED` | 1 | 0: no follow-up checks at all |
| `SENTINEL_BASELINE_ENABLED` | 1 | Compare each run with the one before |

The settings of the search for devices are in
[`deploy/SCAN-ENGINE-V5.md`](../deploy/SCAN-ENGINE-V5.md#settings).

## Single modules

| Setting | Default | Meaning |
|---|---|---|
| `SENTINEL_PASSIVE_DURATION`, `_IDS_DURATION`, `_KISMET_DURATION` | 60 s, 60 s, automatic | How long Zeek, Suricata and Kismet listen. Automatic for Kismet: 90 s, or 180 s when one adapter has to hear both bands |
| `SENTINEL_CAPTURE_SECONDS`, `_CAPTURE_FILTER` | 30 s, the run's scope | Length and filter of the tshark capture |
| `SENTINEL_WIFI_BANDS` | both | Where scans listen to the Wi-Fi: blank for both bands, `2.4` or `5` for one. A band that no adapter can hear is named in the report |
| `SENTINEL_WIFI_IFACE`, `_WIFI_SCAN_SECONDS`, `_WIFI_SCAN_CHANNEL` | found by what it can do, automatic, all | Adapter, length and channel of the Wi-Fi scan. Automatic: 30 s on 2.4 GHz, 60 s with a second adapter on 5 GHz, 90 s when one adapter does both |
| `SENTINEL_PD_RATE_LIMIT`, `_PD_NUCLEI_TIMEOUT`, `_PD_NUCLEI_BUDGET` | automatic, 420 s, automatic | Pace and time of the web checks |
| `SENTINEL_VULN_CVSS_THRESHOLD`, `_VULN_EPSS_THRESHOLD` | 7.0, 0.1 | From here on a CVE gets a finding of its own; one that is known to be exploited always does |
| `SENTINEL_ESP_SERIAL_PORT`, `_ESP_LISTEN_SECONDS` | `/dev/ttyACM0`, 30 s | Port of the ESP32 sensor, and how long a scan listens to it at least |
| `SENTINEL_DEVICE_EXPECTED_VENDORS` | blank | Makers you expect; a device from another one is reported |

## Where tools and data are

| Setting | Meaning |
|---|---|
| `SENTINEL_NUCLEI_PATH`, `_HTTPX_PATH`, `_TLSX_PATH`, `_ZEEK_PATH`, `_SURICATA_PATH`, `_KISMET_PATH`, `_SEARCHSPLOIT_PATH` | Tools that are not on `PATH` |
| `SENTINEL_OUI_DB_PATH` | One more list of hardware makers |
| `SENTINEL_VULN_DB`, `_PD_TEMPLATES_DIR`, `_IDS_RULESET_DIR` | Where the downloaded data is, when not in `data/state/` |

## Alerts

Off by default, and tested without a real mail server or webhook only. Put the secrets into
`deploy/sentinel.env`, never into a file that git knows.

| Setting | Meaning |
|---|---|
| `SENTINEL_ALERT_ENABLED=1` | Send one summary per run when there is something new: a vulnerability that is known to be exploited, a critical attack chain, or a serious change |
| `SENTINEL_ALERT_WEBHOOK_URL` | Where to post it |
| `SENTINEL_ALERT_SMTP_HOST`, `_ALERT_SMTP_PORT`, `_ALERT_SMTP_USER`, `_ALERT_SMTP_PASS`, `_ALERT_SMTP_FROM`, `_ALERT_SMTP_TO` | Or the mail to send |

## Dashboard and front panel

| Setting | Default | Meaning |
|---|---|---|
| `SENTINEL_DASH_READONLY` | 0 | 1: the dashboard shows everything and starts nothing |
| `SENTINEL_DASH_LAN_PORT` | off | 80: the dashboard is at `http://<name of the Pi>.local` for every device in the same network. [How that works](../deploy/README.md#the-dashboard-in-your-network) |
| `SENTINEL_DASH_SHELL` | 0 | 1: the web terminal. Read [`deploy/README.md`](../deploy/README.md#web-terminal-full-shell--off-by-default) first |
| `SENTINEL_PANEL_READONLY` | 0 | 1: the front panel shows everything and changes nothing |
| `SENTINEL_TFT_SPEED_HZ` | 4000000 | The clock of the panel's screen |
| `SENTINEL_RADIO` | 1 | 0: the [radio features](../deploy/RADIO.md) do not run, and scans leave their steps out |

The switches of the single radio features are on the Settings page, *Radio*, and in
`data/state/radio/settings.json`.
