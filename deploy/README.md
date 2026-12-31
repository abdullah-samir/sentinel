# Sentinel — 24/7 dashboard deployment (systemd + a tunnel)

Runs the Sentinel dashboard on boot as a background service, with a public address
through a tunnel, in **full-control mode** (scans can be triggered remotely). It survives
reboots. Because it is public, scan-capable, and unattended, **a long random
admin password is mandatory** (see Security below).

> **Scan Engine v3 sensors** (Zeek / Suricata / Kismet / ProjectDiscovery) have
> their own optional-tool installs, least-privilege `setcap`/sudo notes, and the
> out-of-band `vuln-sync` / `ids-update` / `pd-update` cache commands in
> [`SCAN-ENGINE-V3.md`](SCAN-ENGINE-V3.md). They are optional: each module
> skips-with-reason when its tool is absent. `sentinel modules` lists what is missing.

Also here: [the dashboard in your network](#the-dashboard-in-your-network),
[settings for the service and the command line](#settings-deploysentinelenv),
[keeping the downloaded data fresh](#keeping-the-cve-ids-and-template-data-fresh),
[backup and restore](#backup-and-restore), [the front panel](#front-panel-screen-and-buttons),
[the set-up hotspot](#headless-wi-fi-provisioning--captive-portal-phase-p1--ships-disabled) and
[the management hotspot](#always-on-management-hotspot-phase-p2--ships-disabled).

## What gets installed
- `sentinel-dashboard.service` — the FastAPI dashboard, as user `sentinel`, from
  the venv, bound to `127.0.0.1:8000` and, [for your own network](#the-dashboard-in-your-network),
  to port 80, `Restart=on-failure`. Reads ops flags from `deploy/sentinel.env`.
  The [radio features](RADIO.md) run inside it: while it is stopped, nobody listens.
- `sentinel-tunnel.service` — `ngrok http --url=<your-domain>.ngrok-free.dev 127.0.0.1:8000`,
  `Requires=`/`After=` the dashboard, `Restart=on-failure`.
- **IPv4 upstream (do not revert):** the tunnel targets `127.0.0.1:8000`, not a bare `8000`/`localhost` —
  ngrok resolves `localhost` to IPv6 `[::1]:8000` while the dashboard binds IPv4, which fails with
  `ERR_NGROK_8012` (connection refused). Keep it explicit IPv4.
- Public URL: `https://<your-domain>.ngrok-free.dev`. The domain is written in two files:
  put your own into `deploy/systemd/sentinel-tunnel.service` and, for the `status` command,
  into `deploy/sentinel-ctl.sh` before you install.

**Cloudflare instead of ngrok.** The appliance itself uses a Cloudflare tunnel today
(`cloudflared.service`, installed by Cloudflare's own program), and its ngrok unit is disabled.
One tunnel is enough: `sudo systemctl disable --now sentinel-tunnel.service`. The commands
`install`, `status`, `logs` and `restart` of `sentinel-ctl.sh` know the ngrok unit only:
`install` enables it again, and `restart` starts it. To restart only the dashboard:
`sudo systemctl restart sentinel-dashboard.service`.

## Prerequisites
1. The project is installed in the venv: `pip install -e .` in `/home/sentinel/sentinel`.
2. For the ngrok tunnel: `ngrok` is installed and its authtoken is configured **for user `sentinel`**:
   ```
   ngrok config add-authtoken <YOUR_NGROK_TOKEN>
   ```
   (The domain is a free static one that belongs to that ngrok account.)

## Install (one time)
```
# 1. Set a strong admin password FIRST (the service refuses to start without one):
/home/sentinel/sentinel/venv/bin/sentinel dashboard-setpass

# 2. Install + enable both services (survives reboot). Does not start them:
/home/sentinel/sentinel/deploy/sentinel-ctl.sh install

# 3. Start now:
sudo systemctl start sentinel-dashboard.service sentinel-tunnel.service
```
After this it is **full control on boot** and comes back automatically after a
reboot or a crash.

## Manage
```
deploy/sentinel-ctl.sh status     # both services + public URL
deploy/sentinel-ctl.sh logs       # tail both (journalctl -f)
deploy/sentinel-ctl.sh restart    # restart both
deploy/sentinel-ctl.sh safe       # view-only  (SENTINEL_DASH_READONLY=1) + restart
deploy/sentinel-ctl.sh full       # full control (SENTINEL_DASH_READONLY=0) + restart
```
`deploy/sentinel.env` (git-ignored) holds `SENTINEL_DASH_READONLY` — `0` = full
control (default), `1` = view-only. Flip it with `safe`/`full` or by editing the
file and restarting.

Stopping or restarting the dashboard also ends a scan that was started in it. The scan gets
a few seconds to write its report, which is then marked as stopped.

## The dashboard in your network
**<http://sentinel.local>** opens the dashboard on every phone and computer in the same network
as the Pi. Nothing has to be installed on them, it needs no internet, and it moves along: in
another Wi-Fi, or with a cable, the address is the same. The first part is the name of the Pi
(`hostname`), which Avahi, a part of Raspberry Pi OS, tells the network.

- Type `http://` in front the first time, or some browsers search the web for the name.
- **A device does not find the name?** Take the number instead: the Health page shows both, for
  example `http://192.0.2.10`. Android knows such names since version 12, and not while a VPN
  such as Tailscale is on. A guest Wi-Fi often keeps its devices apart; then neither works. Where
  the name is taken already, Avahi announces another one, such as `sentinel-2.local`.
- **The name works only sometimes?** Whoever looks for it asks everybody in the network, and some
  routers stop passing such questions on, often on one band only. The box notices when it hears
  nothing of that kind for a minute and a half. Then it says its name by itself, over and over,
  and reminds the devices it knows of its hardware address. That helps computers on a cable or on
  the other band, but hardly a phone with Android. After ten minutes the Health page says it, too.
  Restarting the router often cures it. In the Wi-Fi of a hotel it may be meant to be so.
- It is the whole dashboard, with the same password, sessions and [lockout](#brute-force-lockout),
  here for each device by itself. One device gets at most 40 connections at once, all together 200.
- **The connection is not encrypted.** Whoever can listen in that network can read what goes
  over it, the password too, and everybody in it gets to the sign-in page. In a network that is
  not yours, use the public `https` address, or switch this off. A recording that Sentinel makes
  while somebody signs in here holds the password as well; the report then says so.
- Without `https`, browsers keep some things back: the Movement radar cannot use the phone's
  compass or keep its screen on. At the public address both work.

**Switch it on** (`deploy/install.sh` has done this): port 80 for a program that is not root, and
one line in `deploy/sentinel.env`.
```
sudo cp deploy/sysctl/60-sentinel-lan.conf /etc/sysctl.d/
sudo sysctl -p /etc/sysctl.d/60-sentinel-lan.conf
printf '\nSENTINEL_DASH_LAN_PORT=80\n' >> deploy/sentinel.env
sudo systemctl restart sentinel-dashboard.service
```
**Switch it off:** `SENTINEL_DASH_LAN_PORT=0` in that file, and the last command again.

The dashboard listens at the address that each adapter of the Pi has in a private network, and
looks every three seconds whether they have changed. It never listens on all addresses at once:
those of a VPN and public ones are left out, and so is that of the
[set-up hotspot](#headless-wi-fi-provisioning--captive-portal-phase-p1--ships-disabled), where
port 80 belongs to the set-up page. On the management hotspot it is at
`http://sentinel.local` too. A program that wants port 80 on every address, such as
`lighttpd` or an airgeddon test with its own web page, does not get it meanwhile: switch this off
for that time. If the port is taken already, the Health page says so and the rest works on.

## Settings: deploy/sentinel.env
One `SENTINEL_*=value` per line. `deploy/sentinel.env.example` explains the most useful ones,
`core/config.py` lists them all. Typical content, next to `SENTINEL_DASH_READONLY`: where
tools are that are not on `PATH` (`SENTINEL_NUCLEI_PATH=...`, `SENTINEL_ZEEK_PATH=...`,
`SENTINEL_OUI_DB_PATH=...`) and the networks that may be assessed (`SENTINEL_SCOPE=...`).

- The **services** (dashboard, front panel) get the file from systemd: restart them after a
  change. A value set here beats the same setting on the dashboard's Settings page, which
  then shows it as pinned.
- The **command line** reads the same file, and the saved Settings page too, so
  `sentinel run ...` over SSH finds the same tools and does the same scan as the dashboard.
  A variable set in the shell beats both. `SENTINEL_DASH_*` lines are for the service only:
  no command takes them from the file, `sentinel dashboard` started by hand included.
- **One scan at a time.** Every scan takes the appliance's one run slot, whether it was
  started in the dashboard, on the front panel or in a shell. While it is taken, another
  one is refused (`sentinel run` ends with status 3) and a scheduled one waits. The slot is
  a lock on `data/state/run.lock`, which the system releases by itself when the scan ends,
  however it ends: there is never a stale lock to delete. `sentinel stop` and the dashboard's
  Stop button end the running scan, wherever it was started. When a scan was killed and only
  its nmap still runs, the next one is refused until that has ended; the message names it.

## Brute-force lockout
After **5 failed sign-ins** within 15 minutes an address is **locked for 15 minutes**;
until then even the correct password is refused, and the lock clears by itself. A browser
that has signed in here before keeps an allowance of its own, so other people's guesses
from behind the same address do not shut you out. Every lockout is logged (visible via
`sentinel-ctl.sh logs` / journald). This is in addition to the signed sessions and the
CSRF protection.

## Wi-Fi monitor adapter (red.wifi_scan)

The `red.wifi_scan` module does **passive** Wi-Fi reconnaissance (lists APs and
clients — it never transmits, deauths, or injects). It needs a monitor-capable
USB adapter: the TP-Link/Alfa **WN722N v2/v3 (Realtek RTL8188EUS)**. The driver
is out-of-tree and installed via DKMS (so it auto-rebuilds on kernel updates).

**On kernel 6.13+ (this Pi runs 6.18.50) the driver you want is the
`aircrack-ng/rtl8188eus` _PR #275_ branch** (gglluukk, "build support for kernel
6.7–7.x"), which the setup script fetches automatically. It builds cleanly on
6.18 and, unlike the in-kernel `rtl8xxxu`, actually **delivers RX frames** in
monitor mode — verified on this Pi: **30 real 802.11 frames captured with
`tcpdump` on channel 6**. The module name it installs is `8188eu`.

**One-time setup (run it yourself; needs root; NOT auto-run):**
```
sudo /home/sentinel/sentinel/deploy/wifi-monitor-setup.sh
sudo reboot
sentinel wifi-check
```
What the setup script does, in order:
1. Installs prerequisites **first** — `dkms`, `build-essential`, `git`, and the
   **kernel headers** (`raspberrypi-kernel-headers`, or `linux-headers-$(uname -r)`; on
   Debian 13 the package that follows the Pi 4 kernel is `linux-headers-rpi-v8`).
   It errors out clearly if the headers tree is missing (the DKMS build fails
   without it).
2. Clones the driver from GitHub (`aircrack-ng/rtl8188eus`) — **not** from apt —
   and checks out the **PR #275 branch** (`git fetch origin pull/275/head`), which
   is the one that builds on kernel 6.13+. It DKMS-installs it, deriving the source
   dir name `/usr/src/<name>-<version>` from the clone's own `dkms.conf` (e.g.
   `realtek-rtl8188eus-5.3.9~20221105`). Getting this name wrong is what caused the
   original *"Could not find module source directory … does not exist"* failure.
3. Blacklists `r8188eu` (always — the broken legacy driver). It blacklists
   `rtl8xxxu` **only when** an out-of-tree driver actually built, via
   `/etc/modprobe.d/sentinel-rtl8188eus-blacklist.conf`. The Pi's built-in Wi-Fi
   uses `brcmfmac` and is unaffected.
4. Verifies the driver is registered (`dkms status`) and tells you to **reboot**.

### Kernel 6.13+ (e.g. this Pi on 6.18): use the PR #275 branch
The **default** `aircrack-ng/rtl8188eus` branch (v5.3.9, last real update 2022)
**fails to compile on kernel 6.13+** — kbuild changed how `$(src)` resolves
(`fatal error: drv_types.h: No such file or directory`) and the kernel removed the
timer APIs (`del_timer_sync`, `from_timer`) the driver uses — and morrownr's fork
has been **removed upstream**.

**The fix is the `aircrack-ng/rtl8188eus` PR #275 branch** (gglluukk, commit
`2d93b74`, "build support for kernel 6.7–7.x"). It compiles cleanly on 6.18.50 and
installs as module **`8188eu`**. The setup script fetches it automatically
(`git fetch origin pull/275/head`); it still prints the first compiler error and
falls back to the in-kernel `rtl8xxxu` only if even PR #275 fails to build.

Why the fallback is a last resort: the in-kernel `rtl8xxxu` *advertises* monitor
mode and `iw set type monitor` succeeds, but for the RTL8188EU/EUS it **captures
0 frames** (see below). PR #275's `8188eu` captures real frames. When PR #275
installs, the script blacklists `rtl8xxxu` so `8188eu` owns the device, and a
**reboot is required**.

> **App-side note:** `red.wifi_scan` / `sentinel wifi-check` **accepts the
> `8188eu` driver** — `wifi-check` reports it as *"monitor-capable, accepted"* and
> `READY: yes`. (Only the in-kernel `rtl8xxxu` name was previously treated as
> not-ready, which no longer matters now that PR #275 provides `8188eu`.)

**`sentinel wifi-check`** auto-detects the adapter by **driver/chipset, not by
interface name** (it never assumes `wlan1`), and reports: is the DKMS driver
installed; which driver is bound; which interface is the USB adapter; and whether
monitor mode is available. It never treats the Pi's built-in / default-route
interface as the scan target. **Re-run `sentinel wifi-check` after any kernel update.**

Safety: the module enables monitor mode with `iw`/`ip` on that one adapter and
**never** runs `airmon-ng check kill` or touches NetworkManager/wpa_supplicant,
so the Pi's networking and your SSH session are never dropped; it also refuses to
use the interface carrying the default route or the active SSH connection. Until
the adapter + driver are set up, the `wifi_scan` workflow shows **unavailable**
in the dashboard and is skipped cleanly.

### Privilege (sudoers) — required for monitor mode
Entering monitor mode (`iw`/`ip`) and capturing (`airodump-ng`) need root, but the
app/dashboard runs as the unprivileged `sentinel` user. The module runs exactly
those three binaries via `sudo -n`, backed by a **tightly-scoped** rule at
`deploy/sudoers.d/sentinel-wifi` (installed to `/etc/sudoers.d/sentinel-wifi`,
mode 0440, by `wifi-monitor-setup.sh`). It grants `sentinel` passwordless sudo for
`/usr/sbin/iw`, `/usr/sbin/ip` and `/usr/sbin/airodump-ng`, and for `/usr/bin/nmap`, which
privileged scans (`SENTINEL_NMAP_PRIVILEGED=1`) need, **only** — nothing else.
Without it the scan fails with *"could not set wlan1 to monitor mode (rc=255)"*.

### The in-kernel rtl8xxxu captures 0 frames (why PR #275 matters)
If the adapter falls back to the in-kernel `rtl8xxxu` (i.e. PR #275 did not get
installed), it **advertises** monitor mode and `iw set type monitor` succeeds, but
for the RTL8188EU/EUS it **does not actually deliver RX frames** — a scan enters
monitor cleanly yet captures 0 APs (confirmed with `tcpdump`: 0 packets on channels
1/6/11 with a strong AP beaconing on ch 6). When this happens the module emits an
INFO *"Wi-Fi scan captured no frames"* finding. The fix is to install the PR #275
`8188eu` driver (above), which captured **30 real frames** on the same channel.
Re-run `sudo deploy/wifi-monitor-setup.sh` (it now fetches PR #275) and reboot.

## Web terminal (full shell) — OFF by default

The dashboard can serve an interactive **PTY terminal** (real `bash`, via
`/terminal`, xterm.js over a WebSocket) so you can administer the Pi from the
browser. It runs as the unprivileged `sentinel` user — but that user has
passwordless sudo for `iw`/`ip`/`airodump-ng`/`nmap`, so treat it as near-full control.

**This is arbitrary remote code execution by design.** It is therefore:
- **Disabled by default.** Enable it deliberately: set `SENTINEL_DASH_SHELL=1`
  in `deploy/sentinel.env` (env wins) or the stored `shell_enabled` flag, then
  `deploy/sentinel-ctl.sh restart`. When disabled, `/terminal` shows a notice and
  the WebSocket handshake is refused.
- **Login + session required**, on both the page and the WebSocket (the signed
  session cookie is validated before the socket is accepted; CSRF-protected login).
- **Refused in read-only mode** (`safe` / `SENTINEL_DASH_READONLY=1`).
- **Audited** — every session open/close is logged with the user and client IP
  (`deploy/sentinel-ctl.sh logs`).

**Only enable it on a trusted, non-public network.** Do NOT enable it while the
Cloudflare tunnel / any public URL is live — that would expose a shell to the
internet behind only the admin password. Take the tunnel down first
(`sudo systemctl stop cloudflared.service`, or `sentinel-tunnel.service` for ngrok), or bind the dashboard to
localhost / a VPN, before turning the terminal on.

## Keeping the CVE, IDS and template data fresh
Scans read three downloaded data sets and never go online for them: the CVE, EPSS and KEV
data (`blue.vuln_match`), the Suricata rules (`blue.ids_monitor`) and the nuclei templates
(`red.pd_scan`, `red.cve_verify`). What is published after the last download cannot be
found, so a run that used data older than 14 days says so in its report. A fourth one, the
list of hardware makers, names the maker of a device from its hardware address; the lists
that come with Debian and nmap are years old and know no newer device. It is fetched at most
once a week, as its publisher asks, and counts as old after half a year.
```
sentinel feeds                 # how old each of them is, and what is missing
sentinel feeds --update        # refresh all of them (online; refused while a scan runs)
sentinel vuln-sync --missing   # only the CVE years that are not there yet
sentinel oui-update            # only the list of hardware makers
```
A download that fails, is empty or is cut short never replaces the data that is there.
The first `--update` loads every CVE year since 2002 and keeps the Pi busy for a while. It
can be stopped: the years that were loaded stay, and `--missing` fetches the rest.

`sentinel feeds` ends with status 1 when something is missing, incomplete or older than 14
days. What only a tool that is not installed would read (Suricata, nuclei) does not count.

**Optional: let the Pi do it by itself.** Two unit files are ready but **not installed**,
and `sentinel-ctl.sh install` does not touch them. The timer looks once a day (or at the
next start, when the Pi was off) and refreshes what is missing or at least 6 days old, at
the lowest priority; while a scan is running it leaves everything for the next day.
```
sudo cp deploy/systemd/sentinel-feeds.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-feeds.timer
systemctl list-timers sentinel-feeds.timer       # when it runs next
journalctl -u sentinel-feeds.service             # what it did
sudo systemctl disable --now sentinel-feeds.timer      # to stop it again
```

## Updating the tools
The Health page of the dashboard lists every tool with its version and says whether there is a
newer one. The same in the terminal:
```
sentinel tools                       # what is installed, and what is known about updates
sentinel tools --check               # ask for the newest versions (online; installs nothing)
sentinel tools --update nuclei       # update one tool, or several
sentinel tools --update all          # every tool that has an update
```
On the page, "Check for updates", "Update" and "Update all" do the same, and "Update data now"
does what `sentinel feeds --update` does. Each shows what it prints and how it ended. In read-only
mode the page only shows.

The daily update (the section above) looks for newer versions too, if you have installed it. It
never installs one: that happens only when somebody asks for it. If its service was installed
before this section existed, it does not look yet, and the page says so. Then copy it once more:
```
sudo cp deploy/systemd/sentinel-feeds.service /etc/systemd/system/
sudo systemctl daemon-reload
```

For tools from the system's packages "newest" means the newest that the package sources of this
Pi offer. Their makers may be further ahead. Nothing here says whether there is a newer ngrok or
Wi-Fi monitor driver.

While a tool is being replaced no scan starts, and none is replaced while a scan runs. What was
printed and how it ended stays readable in `data/state/updates` until the next update. That
folder also holds the package lists of the last look (about 25 MB); it can be deleted at any
time, and is not worth a place in a backup.

A tool that is there but does not work is shown as "damaged", with the button "Repair" where an
update may help. "Update all" repairs those too. No tool is installed from here that is not
there yet; the list says how to get it.

How a tool is updated depends on where it came from:

- **httpx, tlsx, nuclei**: from the releases on GitHub. The download has to match its published
  checksum and to say its version before it takes the old file's place; if it does not work
  there, the old file comes back.
- **Exploit-DB**: from its own repository. A folder with changes of your own is left alone.
- **Tools from the system's packages** (nmap, tshark, Suricata, Zeek, Kismet, ...): needs root,
  and is **not set up** until you do it, see below.
- **By hand**: what carries the network connection (NetworkManager, wpa_supplicant, hostapd,
  nftables, OpenSSH, Raspberry Pi Connect, Tailscale, cloudflared, ngrok) and what was compiled
  on this Pi (the Wi-Fi monitor driver, hostapd-mana, BeEF). The list shows the command where
  there is one.

All other packages of the system are only counted. Update them in the terminal, at a time when
the Pi may restart: `sudo apt update && sudo apt full-upgrade`. With a new kernel the Wi-Fi
monitor driver has to be built again ("Wi-Fi monitor adapter" above).

**Optional: let the dashboard update the tools that come from the system's packages.** Three
files are ready but **not installed**. Together they allow one thing: the dashboard may have
root's own program update one tool from a fixed list.

- `deploy/sentinel-tool-update`, the program. It takes one name from its list and nothing else,
  and reads nothing that an ordinary user can write. It refuses an update that would remove a
  package or touch the kernel, the firmware or what carries the connection. Configuration files
  that you changed stay. The right to capture without root, which Suricata, Zeek and p0f lose
  when they are replaced, is given back. A service that ran before runs afterwards, and one
  that did not stays off. While another program installs packages, it waits for up to five
  minutes.
- `deploy/systemd/sentinel-tool-update@.service`, which runs it as root. When the Pi shuts down
  meanwhile, an installation that has begun is finished first; anything before it just ends.
- `deploy/polkit/51-sentinel-tool-update.rules`, which allows the dashboard to start that unit,
  for the names in its list.

After a power cut in the middle of an update the page calls the tool damaged. "Repair" finishes
the update, and gives back the rights and starts the service that it had before.

Whoever can sign in to the dashboard, or use its web terminal, can then start such an update.
What gets installed is still only what the package sources of this Pi offer and have signed.
Keep to the order: the program, the unit, and the rule last.
```
sudo install -d -o root -g root -m 0755 /usr/local/libexec
sudo install -o root -g root -m 0755 deploy/sentinel-tool-update /usr/local/libexec/
sudo install -o root -g root -m 0644 deploy/systemd/sentinel-tool-update@.service \
     /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start sentinel-tool-update@check     # does nothing, and says nothing if all is well
sudo install -o root -g root -m 0644 deploy/polkit/51-sentinel-tool-update.rules \
     /etc/polkit-1/rules.d/
journalctl -u 'sentinel-tool-update@*'              # what it did
```
Without the rule it still works in the terminal: `sentinel tools --update nmap` asks for the
password. All three are copies, on purpose: after a new version of Sentinel install them again.

To take the permission back, remove the rule, and that first. It must not stay on a system
without the unit: systemd lets whoever may start a unit that has no file make up what it runs, as
root. (The rule looks for the file itself, and allows nothing without it.) The rest can go after
it:
```
sudo rm /etc/polkit-1/rules.d/51-sentinel-tool-update.rules
sudo rm /etc/systemd/system/sentinel-tool-update@.service /usr/local/libexec/sentinel-tool-update
sudo systemctl daemon-reload
sudo rm -r /var/lib/sentinel-tool-update            # its package lists and notes
```

## Backup and restore
```
deploy/backup.sh --dry-run          # only list what would be saved
sudo deploy/backup.sh --small       # one archive: only what cannot be downloaded again
sudo deploy/backup.sh               # one archive: with the scanners and the CVE data
deploy/publish-backup.sh <archive>  # upload a small one as a release on GitHub
```
**On a new Pi** `deploy/install.sh` puts it back with one command: it takes the newest release (or
a file), downloads the rest and asks what to install. [`RESTORE.md`](RESTORE.md) is the guide.
The small one also leaves out what the [radio features](RADIO.md#settings-and-files) noted by
themselves; it keeps their switches, the places of your devices and the examples you saved.

The archive rebuilds the appliance even without GitHub: every commit, including those
never pushed (a git bundle), uncommitted work, all git-ignored files (settings, secrets,
run history, state), the unit files, the tunnel credentials, `~/pentest-tools`, and the
scanner folders `deploy/sentinel.env` points at. It also has the saved networks, the settings
in `/etc` that no package brought, the boot settings, cron tables and the source of the Wi-Fi
driver. `MANIFEST/` inside it lists the rest: packages and their versions, tool paths, the
capabilities Zeek and Suricata need, groups, which services were on. `--no-tools` and
`--no-feeds` leave out what can be downloaded again; `--small` does both, leaves out what
compiling left behind, and packs tighter. Databases are copied while the services run.

- **It contains secrets, and it is worth nothing on the SD card it is meant to replace:**
  copy it to another machine (the script prints the command) and delete it on the Pi.
- It ends with `BACKUP COMPLETE`, or with status 1 and a list of what is *not* in it, for
  example files and folders that only root may open (run it again with `sudo`).
- Restoring: [`RESTORE.md`](RESTORE.md). The archive explains itself, too, in
  `MANIFEST/REBUILD.txt`.

## Front panel (screen and buttons)
`sentinel-panel.service` runs `python -m display`: a 1.8 inch screen and five buttons on the
appliance itself. It shows what Sentinel is doing, how the Pi, its power supply and its internet
are, starts scans, moves the two hotspot switches and restarts the network.
[`display/README.md`](../display/README.md) describes its use,
[`HARDWARE-WIRING.md`](../HARDWARE-WIRING.md) the wiring and how to switch the SPI bus on.

It is **not installed** by anything, because it is useful only on a Pi that has the panel.
Try it in the foreground first; Ctrl-C ends it:
```
sudo apt install -y python3-pil python3-spidev python3-gpiozero python3-lgpio
sudo usermod -aG spi,gpio sentinel              # then log in again
cd /home/sentinel/sentinel && venv/bin/python -m display
```
Without hardware, `venv/bin/python -m display --preview DIR` writes pictures of every page.
Then install it as a service:
```
sudo cp deploy/systemd/sentinel-panel.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-panel
journalctl -u sentinel-panel                    # what it did, and what went wrong
```
- The first start asks for the five buttons, one after the other. The answer is kept in
  `data/state/front_panel.json`.
- It ends with status 69 when the screen, its bus or a library is not there, and is then not
  started again. 75 means that another program holds the pins; it tries again.
- It neither stops nor starts with the dashboard. After an update of Sentinel:
  `sudo systemctl restart sentinel-panel`. A scan that was started with its buttons goes on.
- `SENTINEL_PANEL_READONLY=1` in `deploy/sentinel.env` makes it show everything and change
  nothing. `SENTINEL_TFT_SPEED_HZ` lowers the clock of the screen's bus for long wires.

### Restart network on the panel
When the internet is gone but the Pi is fine, **Restart** on the panel's page *Network* (hold OK)
brings the connection back without a restart of the whole Pi. It needs three files of root's, which
**nothing installs by itself**: the script, the unit, and the rule that lets the panel start it. Read
them first; then, in this order, the rule last:
```
cd /home/sentinel/sentinel
sudo install -D -o root -g root -m 0755 -t /usr/local/libexec deploy/sentinel-network-restart
sudo install -o root -g root -m 0644 deploy/systemd/sentinel-network-restart.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo install -o root -g root -m 0644 deploy/polkit/52-sentinel-panel-network.rules /etc/polkit-1/rules.d/
```
There is nothing to enable: it runs only when it is started. The row on the panel works within a
minute. All three are copies. Repeat the lines after an update of Sentinel that changed them; the unit
runs its copy on purpose, never the one in the Sentinel folder, which is not root's. By hand, and to
see what it did:
```
sudo systemctl start sentinel-network-restart     # returns when it is done
journalctl -u sentinel-network-restart            # the steps, without names of networks
```
Try it once while somebody is near the Pi: it cuts the connection it repairs.

It goes up in steps, and stops as soon as an address, the router, the internet and names are all
there. It also stops when the internet is there over another adapter meanwhile, a cable that was
plugged in, say:

| Step | What it does | Left out when | At most |
|---|---|---|---|
| 1. Connect again | `nmcli connection up` for the network in use, else the saved ones in their order | | 40 s |
| 2. Restart services | `wpa_supplicant` and `NetworkManager` | the router answers and only the internet behind it is gone | 60 s; 3 minutes when one of the two hangs |
| 3. Reload the driver | takes `brcmfmac` out and loads it again | the uplink is another adapter or a cable; a hotspot runs on the same chip; the router answers and the fault lies behind it | 60 s; 5 minutes when the driver hangs |

All together that is four minutes at most, and seven and a half when something hangs. After 500 s
systemd ends it.

- **What else notices it.** Steps 1 and 3 leave other adapters, their hotspots and a scan that
  listens alone. Step 2 cuts off every hotspot; `sentinel-mgmt-ap` and `sentinel-provisioning` raise
  theirs again, they look every 5 s. A scan that listens goes on, but NetworkManager then leaves its
  adapter alone until that is plugged in again or the Pi restarts.
- **A hotspot on the uplink's own adapter** ends with step 1. If the uplink stays without a
  connection, its service raises it again, but only after NetworkManager's own attempts. That can
  take some minutes.
- **Why step 1 is often enough.** After four failed attempts (a router that gives no address counts:
  45 s each) NetworkManager stops trying that network for 300 s. The block only concerns connecting
  by itself; a request to connect is not held back by it, and a success resets it.
- **It changes nothing that is saved**: no network, password, address, route or DNS setting, no
  firewall rule, nothing of Tailscale or the tunnels (they reconnect by themselves). It never uses
  a network that is set not to connect automatically, unless it is in use just then. When two
  connections are up and the one in front has no internet, it puts the uplink in front, as
  `sentinel-provisioning` does it: that holds until the uplink connects the next time.
- **Left out on purpose:** `nmcli networking off/on` and `nmcli radio wifi off/on`, because
  NetworkManager remembers "off" across a restart of the Pi, so that a run that is cut off in
  between would leave the Pi offline for good; and `nmcli device connect`, because it creates a new
  saved network when it finds none.
- **Cut off in the middle:** the unit's `ExecStopPost` loads a driver that was taken out, also when
  only half of it was, and so does the next run. systemd finishes a restart of a service by itself. A
  restart of the Pi starts with everything as it was saved.
- To find out what is missing it asks `connectivitycheck.gstatic.com` for an empty page and opens
  a connection to 1.1.1.1 and 8.8.8.8. When only that name is not found, it looks for
  `one.one.one.one` too, because a filter may block the first. How far it got is in
  `/run/sentinel-network/state.json`.

To take it back, remove the rule first. It must not stay on a system without the unit: systemd lets
whoever may start a unit that has no file make up what it runs, as root. (The rule looks for the file
itself, and allows nothing without it.) The rest can go after it:
```
sudo rm /etc/polkit-1/rules.d/52-sentinel-panel-network.rules
sudo rm /etc/systemd/system/sentinel-network-restart.service /usr/local/libexec/sentinel-network-restart
sudo systemctl daemon-reload
```

## The witness of the scan receipt
Every report says what the scan has sent, and whether a packet left the network it was allowed in. The
numbers come from a small program of root's that counts in the kernel ([`RECEIPT.md`](RECEIPT.md)). Without
it scans run as usual, and the report says that there is no receipt. To install it, or to renew it after an
update of Sentinel that changed it:
```
cd /home/sentinel/sentinel
sudo install -D -o root -g root -m 0755 -t /usr/local/libexec deploy/sentinel-witness
sudo install -o root -g root -m 0644 deploy/systemd/sentinel-witness.socket \
     deploy/systemd/sentinel-witness@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-witness.socket
venv/bin/sentinel receipt test                  # proves it, in two seconds
```
Nothing runs between two scans: systemd starts the program when a scan begins. It takes no orders but
"count this thread of mine", from root and from the group `sentinel` only, and cannot change a packet. How
to take it away again is in `RECEIPT.md`.

## A USB stick for 5 GHz

`deploy/install.sh` brings this along. It does nothing until such a stick is plugged in
([`FIVE-GHZ.md`](FIVE-GHZ.md)): then `sentinel-stick.service` loads its driver, at a start of the
Pi after everything else, and the stick is called `wlan5`. Without it, a new stick could take the
name `wlan0` at the next start, and the box would lose its connection. By hand, in the project's
folder:
```bash
sudo install -D -o root -g root -m 0755 -t /usr/local/libexec deploy/sentinel-stick
sudo install -o root -g root -m 0644 deploy/systemd/sentinel-stick.service /etc/systemd/system/
(cd deploy/stick && find . -type f -exec sudo install -D -o root -g root -m 0644 {} /etc/{} \;)
sudo systemctl daemon-reload && sudo udevadm control --reload && sudo nmcli general reload conf
```
To undo it, pull the stick out first:
```bash
(cd deploy/stick && find . -type f -exec sudo rm -f /etc/{} \;)
sudo rm -f /etc/systemd/system/sentinel-stick.service /usr/local/libexec/sentinel-stick
sudo systemctl daemon-reload && sudo udevadm control --reload && sudo nmcli general reload conf
```

## An extra ear of the radar
A small board in another room can listen for the [movement radar](RADIO.md#movement-radar) as well
(`deploy/ear/README.md`). To write such a board the dashboard needs a small program of root's:
only root may read the password of the Wi-Fi, which the board has to know. To install it, or to renew it
after an update of Sentinel that changed it:
```
sudo apt install esptool                        # Debian's program that writes such boards
cd /home/sentinel/sentinel
sudo install -D -o root -g root -m 0755 -t /usr/local/libexec deploy/sentinel-ear-kit
sudo install -o root -g root -m 0644 deploy/systemd/sentinel-ear-kit.socket \
     deploy/systemd/sentinel-ear-kit@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-ear-kit.socket
```
Nothing runs until somebody chooses *Add an ear*. The program gives the password to the board and to
nobody else. It writes only a board that was plugged in after it began, and never the box's own sensor
board: while that one is switched on, it must be heard first, must stay where it is, and must still be
heard after the new board was asked what it is.

To see what it would do, without writing anything:
```
sudo /usr/local/libexec/sentinel-ear-kit try            # opens no port, only looks
sudo /usr/local/libexec/sentinel-ear-kit try ask        # also asks the new board what it is
```
(A name behind it is the port of the box's own sensor board, if that is not `/dev/ttyACM0`.) What it did,
and what went wrong: `journalctl -u 'sentinel-ear-kit@*'`. To take it away; ears in their rooms go on:
```
sudo systemctl disable --now sentinel-ear-kit.socket
sudo rm /etc/systemd/system/sentinel-ear-kit.socket /etc/systemd/system/sentinel-ear-kit@.service
sudo rm /usr/local/libexec/sentinel-ear-kit
sudo systemctl daemon-reload
sudo apt remove esptool && sudo apt autoremove
```

## Security (read this)
This deployment is **public + network-scan-capable + unattended**. Therefore:
- **Use a long, random admin password** (e.g. `openssl rand -base64 24`). Anyone who
  guesses it can launch scans. This is non-negotiable.
- Rotate the password any time with:
  ```
  /home/sentinel/sentinel/venv/bin/sentinel dashboard-setpass
  sudo systemctl restart sentinel-dashboard.service
  ```
  The restart makes the new password count, and it ends every session: everybody has to
  sign in again. (Changing the password on the Settings page needs no restart.)
- Only scan networks/devices you own or are explicitly authorized to test.
- Whoever can sign in to the dashboard sees who is on your Wi-Fi now, where your devices stand,
  and, while the [movement radar](RADIO.md#movement-radar) is on, whether something moves in the
  room.
- Secrets (password hash, session secret) live in `data/dashboard.json` and are
  git-ignored — never commit them. `deploy/sentinel.env` is git-ignored too.
- To take it offline fast, stop the tunnel that is running:
  `sudo systemctl stop sentinel-tunnel.service` for ngrok,
  `sudo systemctl stop cloudflared.service` for Cloudflare. The Health page says whether
  one of them still runs. Or `deploy/sentinel-ctl.sh safe` (keeps it up but view-only).

---

## Headless Wi-Fi provisioning + captive portal (Phase P1) — SHIPS DISABLED

When the Pi has no internet, this can raise a temporary Wi-Fi hotspot whose captive
portal lets you join a network or open the dashboard. It is **off by default** and
gated behind a single persisted setting — installing or even enabling the systemd
units changes nothing until you turn it on.

**Configure it (while online):** dashboard → Settings → **Network / Provisioning**.
Set an AP password first (a new one needs 12–63 characters that are not easy to guess); the
master switch unlocks once a password is set. All settings persist to
`data/state/provisioning.json` (written `0600` — it holds the PSK).

**Safety contract (enforced in code):**
- Default OFF; the monitor service is a *strict no-op* while disabled (no network
  action, not even a probe).
- Runs only when genuinely offline: the probe address gives no answer, or NetworkManager
  reports no network or a sign-in page.
- One adapter never carries the AP and a client connection **at the same time**. Joining a
  network is AP-down → join → (success: online, no AP / failure: client down, AP re-raised).
- Never drops the link with the default route, nor one that somebody is logged in over
  (SSH). Another link of the chosen adapter ends only when no other adapter is free for the
  hotspot. The exception is the adapter that the hotspot itself had lent to a known network:
  it takes that one back. It may also put another working link first in the routes. Never
  deletes a pre-existing profile; only ever creates the dedicated `sentinel-ap` profile and
  the one network you submit.
- Only devices on this hotspot reach the setup page, and they reach the Pi at this one address:
  not the dashboard at an address it has in another network. Rules in an nftables table of their
  own, `sentinel_setup_ap`, see to both. If they cannot be set, the hotspot comes up all the same
  and the service's log says so.
- Hysteresis: AP rises only after offline persists past `grace_seconds`; it drops only
  after internet is confirmed stable — flapping connectivity can't flap the AP.
- Fail-safe: any error/timeout re-raises the AP, so the device is not left with neither
  internet nor an AP. Exception: a Pi with one radio on a network without internet keeps
  that link and raises no AP. Disabling while an AP is up tears it down.
- While the AP is up, it pauses for up to 45 s every 5 minutes (15 with a phone connected)
  so that a known network can come back.

**Privilege model:** the root `sentinel-provisioning.service` owns all nmcli/NM-config
actions and the monitor loop. The **unprivileged** `sentinel-portal.service` (bound to
`ap_ip:80`, `CAP_NET_BIND_SERVICE`, never root) forwards only validated
`{action, ssid, password, hidden}` to the root service over
`/run/sentinel/provisioning.sock`, which belongs to root and the group named in the unit
(`SENTINEL_PROV_GROUP=sentinel`) and is closed to everybody else. The portal never runs
nmcli and never writes under `/etc/NetworkManager`. Submitted passwords are never logged.

**Install the units (a conscious step; still inert until the setting is on).** Look at
Settings first: if the master switch is already on there, the hotspot is live from here on,
and so is **Expose the dashboard on the hotspot** when that is ticked.
```
sudo cp deploy/systemd/sentinel-provisioning.service /etc/systemd/system/
sudo cp deploy/systemd/sentinel-portal.service       /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-provisioning.service sentinel-portal.service
```
To take them out again, disable **both**: an enabled portal starts the root service
whenever the Pi starts, also when that one is disabled.

**Another web server on port 80.** One that listens on `0.0.0.0:80`, such as `lighttpd`,
overlaps the portal's `ap_ip:80`. Free the port first (e.g.
`sudo systemctl disable --now lighttpd`, as was done on this Pi, or give it another port if
you need it). Until then the portal waits, but only up to the next restart of the Pi: with
provisioning switched on, the portal then usually has port 80 first, and the other server
does not start. Settings says so. On this hotspot the dashboard does not listen itself, so the portal's
"Open Dashboard" link is hidden unless you tick **Expose the dashboard on the hotspot**.
The portal then passes requests on to the dashboard at 127.0.0.1; the web terminal is not
passed on.

**PRE-FLIGHT — verify the self-link guard sees the uplink (do this FIRST).** Before
enabling provisioning or raising any AP, while `wlan0` is still the current uplink, run:
```
python -c "from core.provisioning_net import NmcliBackend, default_route; \
           print(default_route()); print(repr(NmcliBackend(dict).self_link_reason('wlan0')))"
```
It must print the **real uplink interface** and a **NON-EMPTY** refusal string for it
(the guard that stops the AP hijacking your connection). If `default_route()` is
not the real uplink, or `self_link_reason('<uplink>')` is `''`, **STOP** — the guard
isn't seeing the route; do not enable provisioning until it does. (The guard also
fails *closed*: if the kernel's route table cannot be read, or the check errors in another
way, the AP is refused, not permitted.)

**Not verified on the radio yet.** Both units are installed and running on the appliance, but
the whole way (internet gone, hotspot up, a phone joins, the Pi is on the new network) has not
been tried there. Do that with Ethernet or a monitor attached; it is not in the test suite.

### Choose the Wi-Fi network

The dashboard's page **Interfaces** (card *Wi-Fi network*) and the panel's page Network connect the
Pi to another network, also while it is connected to one. The same root service does it
(`core/wifi_choice.py`), so `sentinel-provisioning` has to run; the switch *Provisioning* may be
off. After an update of the code, restart the service or the Pi once: until then both say so.

- It uses the adapter that has the Pi's Wi-Fi link, else the built-in one. A cable, another link and
  the management hotspot stay as they are; a set-up hotspot on that adapter makes way.
- A wrong password, no address or no internet (a page to sign in on counts as none): the Pi goes back
  to the network before. *Keep this network also when it has no internet* prevents only the last one,
  and it does not apply when the Pi had no internet before either.
- A saved network is never changed or deleted. A new one stays saved only when it worked.
- Not while a scan runs, and no scan gets the adapter during a change.
- After a power cut in the middle, the service finishes the change when it starts: it keeps the new
  network if that one works, else it goes back.
- Networks that ask for a user name are listed, but can only be chosen when they are saved already.
- The list and the last outcome are in `data/state/wifi_choice.json`, never a password. The set-up
  page of the hotspot, which anybody nearby may reach, cannot ask for any of this.

If the Pi does not come back: join the management hotspot, look at the panel, or plug in a cable.
This has not been tried on the radio yet. Try it the first time with one of these at hand.

## Always-on management hotspot (Phase P2) — SHIPS DISABLED

A second, independent Wi-Fi feature: a persistent WPA2 hotspot on a **dedicated USB
adapter** so you can reach the dashboard from a phone **even when the Pi is
offline**. It is NOT the provisioning AP above — there is no captive portal and no
DNS hijack (just one friendly-hostname entry), and it comes up with or without internet.
Configure it in **Settings → Management hotspot**. All settings persist to
`data/state/mgmt_ap.json` (written `0600` — it holds the PSK); the PSK is never echoed
back or logged.

**Zero-risk contract (enforced by `core/mgmt_ap_service.py`):** the master switch
`mgmt_ap_enabled` ships **off**; while off the root supervisor is a strict no-op and
holds **no** interface reservation. When on, the AP rises **only** on the configured
NIC — which must **not** be the live default-route/SSH interface (same
`self_link_reason` guard as P1, fail-closed), and which is remembered by its MAC, because
the `wlan` numbers can change at a restart — and the NIC is reserved in
`mode="ap"` for the AP's lifetime. If the NIC is missing, busy, or unsafe, the AP
simply does not come up: **there is no fallback** to another adapter. Its pinned subnet
(default `10.42.1.0/24`) is validated not to clash with P1's AP subnet, so both
hotspots can run at once on two radios. `share_internet` is **off** by default
(management-only): a rule in an nftables table of its own, `sentinel_mgmt_ap`, drops what
clients send beyond the Pi. Turn it on to NAT them out through the current uplink. The
password follows the same rules as that of the set-up hotspot.

**The Pi's own network comes first.** It can happen that only the hotspot's adapter can join
a network the Pi knows, for example when the `wlan` numbers have changed at a restart and
your home network is saved for `wlan0`. While the Pi is on no network at all, the hotspot
then leaves the adapter free for 6 minutes after the Pi has started or has lost its link. If
the network has not come by then, the hotspot comes up, because away from home it is the only
way in. From then on it looks for that network every few minutes: with another free Wi-Fi
adapter, or, while no device is connected to the hotspot, by going off the air for a moment,
usually less than a minute. It takes about four minutes when the network is in range but
gives the Pi no address, also before the hotspot comes up for the first time. A connected
phone only loses the hotspot when another adapter has heard the network. With one adapter
and a phone that stays connected, the Pi therefore stays offline. Settings says so, and why
the hotspot is not on the air. All this ends as soon as the Pi is on a network with another
adapter. Your saved networks are never changed or deleted.

When the set-up hotspot runs on another adapter, that one makes way for the networks that are
saved for any adapter. The management hotspot then comes up at once and looks for them itself
only every 18 minutes, or every hour and a half when the other adapter had the link last.

**Install the unit (inert until the setting is on):**
```
sudo cp deploy/systemd/sentinel-mgmt-ap.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-mgmt-ap.service
```
It is a **separate** root unit from `sentinel-provisioning.service` (distinct NM profile
`sentinel-mgmt-ap`), so the two coexist.

**Reaching the dashboard over the hotspot (additive forwarder).** Where the dashboard is
[offered in your network](#the-dashboard-in-your-network), it answers on this hotspot by itself,
at `http://sentinel.local`. The forwarder below is the way without that: the dashboard then
listens on `127.0.0.1:8000` only, and a tiny socket-activated forwarder passes on what comes to
port 8000 of the hotspot's own address. In both cases the table `sentinel_mgmt_ap` closes that
address to every other network, with and without `share_internet`, and the hotspot's clients
reach the Pi at this address only:
```
sudo cp deploy/systemd/sentinel-mgmt-proxy.socket   /etc/systemd/system/
sudo cp deploy/systemd/sentinel-mgmt-proxy.service  /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-mgmt-proxy.socket
```
`sentinel-mgmt-proxy.socket` listens on `10.42.1.1:8000` (`FreeBind` so it binds even
before the AP is up) and `systemd-socket-proxyd` splices connections to the dashboard. The
port at the end of its `ExecStart=` line must be one the dashboard listens on: the main
port 8000, or the one `SENTINEL_DASH_DIRECT_PORT` names in `deploy/sentinel.env` (a second
port for forwarders like this one, on which nobody can fake where they come from).
From a phone on the **Sentinel** network: `http://10.42.1.1:8000` or
`http://sentinel.local:8000` (the AP's dnsmasq resolves `sentinel.local` → the gateway).
The dashboard's cookies are not Secure-only and it enforces no `Host` allow-list, so this
works over plain HTTP.

**Another address for this hotspot: the forwarder comes first.** Add a line
`ListenStream=<new address>:8000` below the present one in
`/etc/systemd/system/sentinel-mgmt-proxy.socket`, then run
`sudo systemctl daemon-reload && sudo systemctl restart sentinel-mgmt-proxy.socket`, and
only then change the address in Settings. The hotspot moves by itself within seconds, the
forwarder does not. So while it runs without that line, Settings refuses the new address:
the dashboard could not be opened over the hotspot any more. The old line can go later.

An earlier version of this hotspot (on a USB adapter) and the forwarder were brought up live on
this Pi and verified: the hotspot was on the air, `10.42.1.1:8000` served the login, the address
in the home network refused it, and the uplink `wlan0` was untouched throughout. What was changed
since then, such as making way for the Pi's own network, is covered by tests only.
