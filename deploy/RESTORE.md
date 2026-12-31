# Bringing Sentinel back on another Raspberry Pi

This is for somebody who has never seen this project. You need no knowledge of Linux: write a
memory card, type one command, answer three questions. The result is the same appliance as
the old one: its code, settings, scan results, reports, tunnel and tools.

**What has been tried, and what not.** The scripts were run on a test system in the computer (a
bare Debian 13), with a real backup and also with the internet cut off in the middle. **Nobody has
yet brought a Raspberry Pi back from an empty memory card with them.** The first real start, the
hotspots, the screen and the Wi-Fi adapters are therefore untested. Keep the old card until the
new Pi does everything you need.

- [What you need](#what-you-need)
- [Step 1: write the card](#step-1-write-the-card)
- [Step 2: start the Pi and log in](#step-2-start-the-pi-and-log-in)
- [Step 3: the one command](#step-3-the-one-command)
- [What the questions mean](#what-the-questions-mean)
- [Step 4: sign in again](#step-4-sign-in-again)
- [Step 5: look whether it works](#step-5-look-whether-it-works)
- [When something does not work](#when-something-does-not-work)
- [Making a new backup and uploading it](#making-a-new-backup-and-uploading-it)
- [What a backup does not hold](#what-a-backup-does-not-hold)
- By hand, for those who want to: [the archive](#archive-layout),
  [a new Pi](#part-1--a-new-pi-by-hand), [the same Pi](#part-2--the-same-pi-by-hand)

## What you need
- A **Raspberry Pi 4 or 5** with 4 GB of memory or more. (A Pi 3 works, but deep scans are
  slow; with less than 2 GB they can fail.)
- A **memory card of 32 GB** or more, and a computer that can write it.
- The power supply that belongs to the Pi. A weak one causes errors that look like something
  else.
- **Internet** for the Pi: best a network cable, else Wi-Fi.
- If you have them: the TP-Link WN722N Wi-Fi adapter, the screen with its buttons
  ([wiring](../HARDWARE-WIRING.md)), the ESP32 sensor. Everything else works without them.
- Switch the **old Pi off** if it still runs. Two of them would share one tunnel address and
  one name.

## Step 1: write the card
1. Install **Raspberry Pi Imager** from <https://www.raspberrypi.com/software/> and start it.
2. Device: your Pi. Operating system: *Raspberry Pi OS (other)*, then **Raspberry Pi OS Lite
   (64-bit)**. It has to be this one: 64-bit, and Debian 13 "trixie".
3. Storage: your card. Everything on it will be erased.
4. When it asks for settings, fill them in:
   - user name `sentinel` and a password you will remember (another name works, too, but then
     you have two users),
   - your Wi-Fi, if there is no cable,
   - under *Services* or *Remote access*: **switch SSH on**.
5. Write it, and put the card into the Pi.

## Step 2: start the Pi and log in
Plug in the network cable, then the power. The first start takes about two minutes. On your
computer open a terminal (Windows: *PowerShell*) and type, with the name you gave the Pi:
```
ssh sentinel@raspberrypi.local
```
Answer `yes` to the question, then type the password; it is not shown. If the name is not
found, look up the address of the Pi in your router and use that: `ssh sentinel@<address>`.
A screen and a keyboard on the Pi do as well.

## Step 3: the one command
Copy this line, paste it into that terminal, and press Enter:
```
curl -fsSL https://raw.githubusercontent.com/abdullah-samir/sentinel/main/deploy/install.sh | sudo bash
```
It checks the Pi, downloads the newest backup from the
[releases](https://github.com/abdullah-samir/sentinel/releases) of this repository, asks what
to install, and does everything else by itself. How long it takes depends mostly on the
internet connection and the card: count on an hour or more, most of it for the CVE data. When
it is done, it says in plain words what works and what does not, and offers to restart.

**If the connection breaks or something fails: run the same command again.** What is done is
kept, and only the rest is tried. A part that cannot be downloaded does not stop the others.

**With a backup from a file**, for example from a USB stick, or when the repository is not
public any more. Copy the file to the Pi (`scp sentinel-backup-... sentinel@raspberrypi.local:`),
then on the Pi:
```
sudo apt update && sudo apt install -y zstd
tar --zstd -xf sentinel-backup-*-small.tar.zst --wildcards '*/MANIFEST/install.sh'
sudo bash sentinel-backup-*/MANIFEST/install.sh --backup sentinel-backup-*-small.tar.zst
```
The code comes from the backup then, if GitHub does not give it.

**A new appliance without old data:** the same command ending in `| sudo bash -s -- --no-backup`.

## What the questions mean
**What should be installed?** *Recommended* is right for most: all that Sentinel's own scans
use. *Everything* also brings the tools for use by hand and all other programs of the old Pi.
*Let me choose* shows a list; type the numbers you want to switch on or off, then Enter.

| Part | What it is for | Download | Needed? |
|---|---|---|---|
| (always) | Sentinel, nmap, tshark, Suricata, Python, CVE data and rules | 330 MB | yes |
| `zeek` | Zeek: lists devices, services and names by listening to the traffic | 10 MB | recommended |
| `kismet` | Kismet: finds Wi-Fi access points and devices by listening (needs a monitor adapter) | 23 MB | recommended with the Wi-Fi adapter |
| `scanners` | nuclei, httpx, tlsx: test web services, and confirm possible CVEs | 70 MB | recommended |
| `exploitdb` | Exploit-DB: says offline whether an exploit for a CVE is public | 75 MB | recommended |
| `wifi` | Driver for the TP-Link WN722N v2/v3 Wi-Fi adapter (compiled here) | 100 MB | yes with a TP-Link WN722N v2/v3, else no |
| `pentest` | Wi-Fi and password tools for use by hand: hashcat, bettercap, airgeddon, BeEF, ... | 205 MB | no |
| `esp32` | PlatformIO and esptool: only to write the ESP32 sensor's program to it, to change it, or to add the radio addition | 30 MB | no: the sensor also works without |
| `claude` | Claude Code, the assistant the project is maintained with (needs an account) | 345 MB | no |
| `tailscale` | Tailscale: reach the Pi from anywhere over a private network (needs an account) | 38 MB | no |
| `cloudflared` | Cloudflare tunnel: the dashboard at its public address (from the backup) | 40 MB | yes for the public address |
| `ngrok` | ngrok tunnel: the second way to a public address (from the backup) | 11 MB | no |
| `old-packages` | Every other Debian package that was installed by hand on the old Pi | 430 MB | no |

A scan that needs a part which is not there leaves that check out and says so in its report.
You can add a part at any time: the same command ending in `| sudo bash -s -- --minimal --with zeek,kismet`.

**Add the networks the old Pi knew?** *Yes* adds the saved Wi-Fi networks, so that the Pi gets
online wherever the old one did. The connection you are using is not touched. Networks with a
fixed address, VPNs and hotspots are left out, because the old Pi may still have that address;
when it is off, `--network all` adds them, too.

**This Pi has Sentinel data of its own. Put it aside?** Only asked when Sentinel was used on it
before. *No* keeps everything as it is. *Yes* moves its data and settings to a folder
`sentinel-before-...` in the home folder, and takes those of the backup.

**A password for the dashboard** is only asked for without a backup. Otherwise it is the old one.

### Without questions
```
curl -fsSL https://raw.githubusercontent.com/abdullah-samir/sentinel/main/deploy/install.sh \
  | sudo bash -s -- --yes --recommended --with esp32 --without exploitdb --network wifi --reboot
```
`--dry-run` only says what would be done, `--help` lists all options.

## Step 4: sign in again
A backup holds no sign-ins to other people's services. After the restart, log in as `sentinel`:

- **The user itself.** If you gave the card another user name, `sentinel` was made without a
  password. Give it one: `sudo passwd sentinel`.
- **GitHub**, to upload changes. Make a new key and show it:
  ```
  ssh-keygen -t ed25519
  cat ~/.ssh/id_ed25519.pub
  ```
  Paste that line at <https://github.com/settings/keys> (*New SSH key*). Then:
  ```
  cd ~/sentinel && git remote set-url origin git@github.com:abdullah-samir/sentinel.git
  git push
  ```
- **Claude Code**, if installed: type `claude` and follow what it says. The conversation of the
  old Pi is not there; the one that starts by itself with the Pi is a new one:
  `tmux attach -t claude` shows it (leave it with Ctrl-B, then D).
- **Tailscale**, if installed: `sudo tailscale up`, and open the address it shows.
- **Raspberry Pi Connect**, if you use it: `rpi-connect signin`.
- The **tunnel** needs nothing: the public address leads to the new Pi.

## Step 5: look whether it works
```
cd ~/sentinel
curl http://127.0.0.1:8000/health       # the dashboard answers
venv/bin/sentinel modules               # every check, and what it is missing
venv/bin/sentinel feeds                 # how old the CVE data and the rules are
venv/bin/sentinel wifi-check            # the Wi-Fi adapter
systemctl --failed                      # should list nothing
```
Open the dashboard from a phone or computer in the same network: <http://sentinel.local>, with
the name of your Pi, or `http://` and its number. If neither works, your backup may be older than
this way in: [The dashboard in your network](README.md#the-dashboard-in-your-network) says which
line is missing. Until then take the public address, or from your computer
`ssh -L 8000:127.0.0.1:8000 sentinel@<address of the Pi>` and then <http://127.0.0.1:8000>.
The password is the one of the old Pi. Under *Reports* are its old reports.

## When something does not work
| What you see | What to do |
|---|---|
| `STOPPED: this system is armhf` or another version of Debian | The card has the wrong system: step 1 again, 64-bit |
| `STOPPED: ... newer than Debian 13` | Raspberry Pi OS has moved on. Take the newest file that says "trixie" from <https://downloads.raspberrypi.com/raspios_lite_arm64/images/>, and in Imager *Use custom* as the operating system |
| `STOPPED: no internet` | Cable in? Wi-Fi: `sudo nmtui`. Then the same command again |
| `STOPPED: the clock of this Pi is wrong` | Wait a minute, then the same command again |
| `STOPPED: GitHub does not say whether there is a backup` | The same command again a little later, or [from a file](#step-3-the-one-command) |
| `STOPPED: the backup could not be downloaded` | The same command again: it goes on where it stopped |
| `STOPPED: not enough room` | A larger card, or choose less |
| `Could not get lock` | The Pi is updating itself. It waits up to 10 minutes; then the same command again |
| A part "did not work" | The same command again. The reason is in `/var/log/sentinel-install.log` |
| The dashboard does not answer | `sudo journalctl -u sentinel-dashboard -n 30` |
| "wifi" fails, or `wifi-check` finds no driver | `sudo apt full-upgrade`, restart, then the command with `--minimal --with wifi` |
| The screen stays dark | Restart once (its bus counts from then on), then `journalctl -u sentinel-panel` |
| The ESP32 sensor is not found | `ls /dev/ttyACM*`; to write its program again see [Part 1, step 11](#11-flash-the-esp32-s3) |
| The public address shows the old Pi, or changes back and forth | The old Pi is still on |
| The hotspot of the Pi does not come up | Its adapter is remembered by its hardware address: choose the new one in Settings |

## Making a new backup and uploading it
On the running Pi:
```
cd ~/sentinel
sudo deploy/backup.sh --small                       # about 70 MB, takes a few minutes
deploy/publish-backup.sh ~/sentinel-backup-*-small.tar.zst
```
With `sudo`, because the saved networks and a few settings can only be read that way. It ends
with `BACKUP COMPLETE`, or with a list of what is missing. When there is more than one archive
in the home folder, name the one you mean.

`publish-backup.sh` uploads it with its checksum as a new release, and `install.sh` takes the
newest one. It asks for a **token**: on GitHub under *Settings, Developer settings, Personal
access tokens, Fine-grained tokens*, make one for the repository `sentinel` with *Contents:
Read and write*. It is only used for the upload and not stored.

Releases of a public repository can be downloaded by everybody, so for one of those the script
only goes on when you type `public`. To keep the backups in a private repository:
```
SENTINEL_BACKUP_GITHUB=<owner>/<private repository> deploy/publish-backup.sh <archive>
```
(the token has to be for that one). `install.sh` cannot see it there: download the file in your
browser, and install [from the file](#step-3-the-one-command).

`deploy/backup.sh` without `--small` also saves what could be downloaded again (scanners, CVE
data): an archive several times as large, with which the Pi can be rebuilt with less internet.
Copy that one to another computer.

## What a backup does not hold
- The passwords of Linux users, and the key by which your computer recognises the Pi. `ssh` therefore
  warns once: `ssh-keygen -R <name or address of the Pi>`, then connect again.
- Sign-ins: GitHub, Claude and its conversations, Tailscale, Raspberry Pi Connect.
- In a small one: what `install.sh` downloads. `MANIFEST/left-out.txt` in the archive lists it.
- In a small one also: what the [radio features](RADIO.md) noted by themselves (which device was new
  when, attacks, hours). The switches, your rooms, the places of your devices and of the box, which
  lines and rooms the radar watches, and what you taught the radar and the live picture are in it.
- In a small one also: **the plan of the home** that you drew on the page *Radar*, and your walks through its
  rooms. A small backup is made to be uploaded, and there everybody can read it. A full backup has both.
  You can also save the plan as a file on the page itself, and read it there again.
- The extra ears of the radar need nothing: which ear stands where, and its key, is in every backup,
  so the ears find the new Pi and go on. That key is as secret as the saved Wi-Fi passwords, which are
  in the backup as well. When you give away or publish a backup, change the Wi-Fi password, and set up
  the ears again.
- The folder `~/sentinel-board`: the copy of your radio board, and the way back from the radio
  addition. Copy it to your own computer yourself.
- Logs of the system, and changes in other working copies that were in no commit.

---

## Archive layout
`sentinel-backup-<host>-<YYYYMMDD-HHMM>-small.tar.zst`, or without `--small`
`sentinel-backup-<host>-<YYYYMMDD-HHMM>.tar.gz`:
```
sentinel-backup-<host>-<stamp>/
  repo/             # sentinel.bundle (every commit of every branch, or with --this-branch of one, also those never
                    #   pushed), uncommitted.patch and untracked/ (work that was in no commit)
  repo-ignored/     # git-ignored repo files, repo-relative (data/, deploy/sentinel.env,
                    #   esp32/config.h, captures/, esp32/.pio/build/<board>/firmware.bin, …)
  system/
    systemd/        # sentinel-*.service, .socket and .timer, cloudflared*
    systemd-user/   # units of the user itself (~/.config/systemd/user)
    sudoers.d/      # sentinel-wifi      (restore as 0440 root:root)
    modprobe.d/     # sentinel-rtl8188eus-blacklist.conf
    apt/            # package sources and their keys (Zeek and Kismet are not in Debian)
    etc/            # settings in /etc that no package brought, or that were changed: host
                    #   name, time zone, language, udev, sysctl, …
    boot/           # config.txt and cmdline.txt of /boot/firmware
    network/        # the saved networks: system-connections/ and netplan/
    cron/           # the cron tables of the owner and of root
    dkms/           # source of the self-built Wi-Fi driver
    local-bin/      # commands in /usr/local/bin that no package has
  home/             # .bashrc, .profile, .gitconfig, .ssh/authorized_keys, …
  tunnel/
    cloudflared/    # etc-config.yml, home-config.yml, <tunnel-id>.json, cert.pem
    ngrok/          # ngrok.yml
  pentest-tools/    # ~/pentest-tools (hostapd-mana, BeEF, …)
  tools/            # the scanners deploy/sentinel.env points at, as they were in the home
                    #   directory (nuclei, httpx, tlsx, …). Not there after --small or --no-tools
  MANIFEST/         # install.sh, REBUILD.txt (this in short), SUMMARY.txt (groups),
                    #   settings.txt (model, time zone, Wi-Fi country), git-remote.txt,
                    #   commit.txt, units.txt, enabled-units.txt, user-units.txt,
                    #   packages-manual.txt, package-versions.txt, apt-selections.txt,
                    #   dpkg-selections.txt, pip-freeze.txt, tools.txt, tool-versions.txt,
                    #   file-capabilities.txt, changed-settings.txt, left-out.txt, uname.txt,
                    #   os-release.txt, lsusb.txt
```
Unpack it in the home directory, not in `/tmp`: that is memory on a Pi, and the archive can
be large. Throughout, `A` is the folder that comes out of it; set it again in every new shell:
```bash
tar xf sentinel-backup-<host>-<stamp>.tar.zst && A="$PWD/sentinel-backup-<host>-<stamp>"
```

---

## Part 1 — A new Pi, by hand
What `install.sh` does, as single steps. Raspberry Pi OS Lite (64-bit), Debian 13; what the old
one was is in `MANIFEST/os-release.txt` and `MANIFEST/uname.txt`.

### 1. Create the `sentinel` user
```bash
sudo adduser --disabled-password --gecos "" sentinel        # skip if it exists
sudo usermod -aG sudo,dialout sentinel                       # dialout = ESP serial
sudo install -d -o sentinel -g sentinel /home/sentinel
# set a password / copy an SSH key so you can log in as sentinel, then continue AS sentinel
```

### 2. Install OS dependencies
From `MANIFEST/apt-selections.txt` (key packages) — full list is in
`MANIFEST/dpkg-selections.txt` if you need to mirror exactly:
```bash
# where Zeek and Kismet come from
sudo install -d -m 0755 /etc/apt/keyrings
sudo cp "$A"/system/apt/*.asc /etc/apt/keyrings/
sudo cp "$A"/system/apt/{security-zeek,kismet}.list /etc/apt/sources.list.d/
sudo apt update
sudo apt install -y git python3-venv build-essential dkms \
     linux-headers-rpi-v8 \
     nmap tshark aircrack-ng iw rfkill network-manager dnsmasq-base nftables p0f ieee-data
# the optional sensors (deploy/SCAN-ENGINE-V3.md describes them)
sudo apt install -y suricata suricata-update zeek-8.0-core kismet
# PDF reports
sudo apt install -y libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0
# front panel (screen and buttons): the libraries it drives the pins with
sudo apt install -y python3-pil python3-spidev python3-gpiozero python3-lgpio
# to write an extra ear of the radar
sudo apt install -y esptool
# tshark: allow non-root capture
sudo dpkg-reconfigure wireshark-common    # answer "Yes"
# the groups of the old user: wireshark, kismet, spi and gpio exist only now
for g in $(sed -n 's/^groups: *//p' "$A/MANIFEST/SUMMARY.txt"); do
  sudo usermod -aG "$g" sentinel
done
# let Zeek, Suricata and the others capture without root
sudo sh "$A/MANIFEST/file-capabilities.txt"
```
Log out and in again, so that the groups count. An error about a group or a program that is
not there means that its package was not installed.

`cloudflared` and `ngrok` are **manual binaries** (paths in `apt-selections.txt`), not apt
packages. Install the one(s) you use:
```bash
# cloudflared (active tunnel on this Pi):
sudo curl -L -o /usr/local/bin/cloudflared \
  https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64
sudo chmod 755 /usr/local/bin/cloudflared
# ngrok (optional, only if you use the ngrok tunnel): download from ngrok.com to /usr/local/bin
```

### 3. The code, at the backed-up commit
From the archive: that needs no network, and has the commits that were never pushed.
```bash
git clone "$A/repo/sentinel.bundle" /home/sentinel/sentinel
cd /home/sentinel/sentinel
git checkout "$(cat "$A/MANIFEST/commit.txt")"     # exact SHA from the backup
# the work that was in no commit yet
if [ -s "$A/repo/uncommitted.patch" ]; then git apply "$A/repo/uncommitted.patch"; fi
cp -a "$A/repo/untracked/." .
git remote set-url origin https://github.com/abdullah-samir/sentinel.git
```
`MANIFEST/git-remote.txt` names the branch it was; `git checkout <branch>` goes back to it.

### 4. Python environment
```bash
python3 -m venv venv
. venv/bin/activate
pip install --upgrade pip
pip install -e .
# To pin the exact set the backup ran with:  pip install -r <(grep -v '^-e ' "$A/MANIFEST/pip-freeze.txt")
```

### 5. Restore the git-ignored repo files (secrets, state, run history, firmware)
```bash
# copy everything under repo-ignored/ back onto the repo tree, preserving paths
cp -a "$A/repo-ignored/." /home/sentinel/sentinel/
# lock down the secret/state files (owner-only)
chmod 600 /home/sentinel/sentinel/data/dashboard.json \
          /home/sentinel/sentinel/deploy/sentinel.env \
          /home/sentinel/sentinel/data/dashboard_settings.json 2>/dev/null || true
chmod 700 /home/sentinel/sentinel/data/state 2>/dev/null || true
chmod 600 /home/sentinel/sentinel/data/state/*.json 2>/dev/null || true   # provisioning.json, mgmt_ap.json (PSKs)
chmod 700 /home/sentinel/sentinel/data/state/radio 2>/dev/null || true
chmod 600 /home/sentinel/sentinel/data/state/radio/*.json* 2>/dev/null || true   # who and what the box heard
chmod 600 /home/sentinel/sentinel/esp32/config.h 2>/dev/null || true
```

### 6. Restore system files
```bash
# systemd unit COPIES captured at backup time (as they were installed on the old Pi)
sudo cp "$A"/system/systemd/*.service /etc/systemd/system/ 2>/dev/null || true
sudo cp "$A"/system/systemd/*.socket  /etc/systemd/system/ 2>/dev/null || true
sudo cp "$A"/system/systemd/*.timer   /etc/systemd/system/ 2>/dev/null || true
# units of the user itself; switch each on with: systemctl --user enable --now <name>
install -d /home/sentinel/.config/systemd/user
cp "$A"/system/systemd-user/* /home/sentinel/.config/systemd/user/ 2>/dev/null || true
# scoped sudoers — MUST be 0440 root:root or sudo ignores it
sudo install -m 0440 -o root -g root "$A/system/sudoers.d/sentinel-wifi" /etc/sudoers.d/sentinel-wifi
sudo visudo -cf /etc/sudoers.d/sentinel-wifi      # syntax check
sudo systemctl daemon-reload
# the owner's shell settings and keys, the cron tables, commands without a package
cp -a "$A/home/." /home/sentinel/
[ -s "$A/system/cron/owner" ] && crontab "$A/system/cron/owner"
sudo cp -a "$A"/system/local-bin/* /usr/local/bin/
```
Do not copy these three as a whole; look into them and take over what you need:

- `$A/system/etc/`: settings without a package. The host name: `sudo raspi-config`.
- `$A/system/boot/config.txt`: the screen needs the line `dtparam=spi=on` in
  `/boot/firmware/config.txt`.
- `$A/system/network/`: the saved networks. At the very end, copy the ones you want to the
  folder of the same name in `/etc/NetworkManager/` or to `/etc/netplan/`, with mode 0600 and
  owned by root, and restart. One with a fixed address must not be used by two Pis at once.

### 7. Restore the Cloudflare tunnel (and ngrok, if used)
```bash
# cloudflared system + user config and the tunnel credentials
sudo install -d -m 0755 /etc/cloudflared
sudo install -m 0644 "$A/tunnel/cloudflared/etc-config.yml" /etc/cloudflared/config.yml
install -d -m 0700 /home/sentinel/.cloudflared
install -m 0644 "$A/tunnel/cloudflared/home-config.yml" /home/sentinel/.cloudflared/config.yml 2>/dev/null || true
# credentials JSON (named inside config.yml) + origin cert — restore owner-only
cp -a "$A"/tunnel/cloudflared/*.json  /home/sentinel/.cloudflared/ 2>/dev/null || true
cp -a "$A"/tunnel/cloudflared/cert.pem /home/sentinel/.cloudflared/ 2>/dev/null || true
chmod 400 /home/sentinel/.cloudflared/*.json 2>/dev/null || true
chmod 600 /home/sentinel/.cloudflared/cert.pem 2>/dev/null || true
chown -R sentinel:sentinel /home/sentinel/.cloudflared
# ngrok (optional)
install -d -m 0700 /home/sentinel/.config/ngrok
install -m 0600 "$A/tunnel/ngrok/ngrok.yml" /home/sentinel/.config/ngrok/ngrok.yml 2>/dev/null || true
```
> DNS note: the cloudflared config leads the public host names to `http://127.0.0.1:8000`. The tunnel credential is tied to the tunnel **ID** in
> `config.yml`; the public hostnames must still point at that tunnel in the Cloudflare
> dashboard (DNS CNAME → `<id>.cfargotunnel.com`). Reuse the same tunnel, or create a new
> one and update `config.yml` + DNS.

### 8. Restore the pentest toolkit and the scanners
```bash
cp -a "$A/pentest-tools" /home/sentinel/pentest-tools
chown -R sentinel:sentinel /home/sentinel/pentest-tools
cp -a "$A/tools/." /home/sentinel/          # nuclei, httpx, tlsx, the vendor list, …
```
Without a `tools/` folder (`backup.sh --no-tools`), `MANIFEST/tools.txt` names what was
there, and [`SCAN-ENGINE-V3.md`](SCAN-ENGINE-V3.md) and [`SCAN-ENGINE-V4.md`](SCAN-ENGINE-V4.md)
say where to get it.

### 9. Wi-Fi monitor driver (compiled for the kernel, so never copied)
The driver of the USB adapter belongs to one kernel. The archive has its source; `dkms`
compiles it, and does so again after every kernel update:
```bash
sudo cp -a "$A"/system/dkms/* /usr/src/
sudo dkms install realtek-rtl8188eus/5.3.9~20221105      # name and version of the folder
sudo cp "$A"/system/modprobe.d/* /etc/modprobe.d/        # only when that worked
sudo reboot
```
Without the source: `sudo deploy/wifi-monitor-setup.sh` downloads it. After the restart:
`venv/bin/sentinel wifi-check`.

### 10. Install + start Sentinel services
```bash
cd /home/sentinel/sentinel
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-dashboard.service
sudo systemctl enable --now cloudflared.service        # the active tunnel
# management hotspot + its forwarder (both ship inert until enabled in the dashboard):
sudo systemctl enable --now sentinel-mgmt-ap.service sentinel-mgmt-proxy.socket
# ngrok tunnel is OPTIONAL and was disabled on the source Pi — enable only if you use it:
# sudo systemctl enable --now sentinel-tunnel.service
systemctl status sentinel-dashboard.service cloudflared.service --no-pager
```
`MANIFEST/enabled-units.txt` says which units were switched on on the old Pi. These two are
optional (see [`README.md`](README.md)):
```bash
sudo systemctl enable --now sentinel-panel.service     # the screen and the buttons
sudo install -m 0644 deploy/polkit/50-sentinel-panel.rules /etc/polkit-1/rules.d/     # its page System > Power
sudo systemctl enable --now sentinel-feeds.timer       # keeps the downloaded data fresh
```
To set up an [extra ear](README.md#an-extra-ear-of-the-radar) of the radar, a program of root's is
needed as well. Ears that you had go on without it.

The buttons "Update" on the Health page and "Restart network" on the panel each need a program
of root's, a unit and a rule. [`README.md`](README.md) has the commands, under "Updating the
tools" and "Restart network on the panel".

### 11. Flash the ESP32-S3
A sensor that worked with the old Pi has its program already: plug it in, that is all. To write
the image of the backup onto such a board again (no rebuild):
```bash
sudo apt install -y pipx && pipx install esptool
~/.local/bin/esptool --chip esp32s3 -p /dev/ttyACM0 write-flash 0x10000 \
  "$A/repo-ignored/esp32/.pio/build/esp32-s3-devkitc-1/firmware.bin"
```
A new, empty board also needs what goes before the program. That comes with a build from source
(`esp32/config.h` was restored in step 5). Take it as well when the
[radio addition](esp-guard/README.md) was on this board: the line above is not enough then, because
the board may go on with the program in its second place. The build sets that right; add the addition
again afterwards.
```bash
pipx install platformio
cd /home/sentinel/sentinel/esp32 && ~/.local/bin/pio run -t upload
```

### 12. Verify
```bash
curl -fsS http://127.0.0.1:8000/health && echo OK      # dashboard health
# log in at http://127.0.0.1:8000 (or the tunnel URL) with the restored admin password
cd /home/sentinel/sentinel && . venv/bin/activate
sentinel modules                                       # every module, and what it is missing
sentinel feeds --update                                # fresh CVE, IDS and template data
```
Then confirm: a run writes `data/results/<run_id>.json`, and (if you use it) the management
hotspot can be toggled on in **Settings → Management hotspot**.

---

## Part 2 — The same Pi, by hand
The OS, user, driver and binaries are already in place — you only need the code at the
backed-up commit plus the ignored files. Git refuses the checkout while files you have
changed since are in the way: commit them first.
```bash
cd /home/sentinel/sentinel
git fetch "$A/repo/sentinel.bundle" '+refs/heads/*:refs/remotes/backup/*'
git checkout "$(cat "$A/MANIFEST/commit.txt")"
if [ -s "$A/repo/uncommitted.patch" ]; then git apply "$A/repo/uncommitted.patch"; fi
cp -a "$A/repo/untracked/." .
cp -a "$A/repo-ignored/." .                      # secrets, state, run history back
chmod 600 data/dashboard.json deploy/sentinel.env data/state/*.json esp32/config.h 2>/dev/null || true
chmod 700 data/state/radio 2>/dev/null || true
chmod 600 data/state/radio/*.json* 2>/dev/null || true
```
```bash
. venv/bin/activate && pip install -e .          # in case deps changed
sudo systemctl restart sentinel-dashboard.service
curl -fsS http://127.0.0.1:8000/health && echo OK
```
Restore `~/.cloudflared`, `~/pentest-tools`, the scanners or the system files from the
archive only if they were lost (steps 6–8). The DKMS Wi-Fi driver survives a code restore;
rebuild (step 9) only after a kernel upgrade.
