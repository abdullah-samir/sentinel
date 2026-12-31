#!/usr/bin/env bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
#
# INSTALL — turns a fresh Raspberry Pi OS Lite (64-bit, Debian 13) into a Sentinel, and puts a
# backup back on it when there is one. One command (deploy/RESTORE.md is the guide to it):
#
#   curl -fsSL https://raw.githubusercontent.com/abdullah-samir/sentinel/main/deploy/install.sh | sudo bash
#
# What it does, in this order: looks whether this machine is fit for it; asks what to install;
# system packages; the user "sentinel"; the code from GitHub (or from the backup, when that
# has newer commits); the data and settings of the backup; the Python environment; the parts
# that were chosen; the services; the CVE, IDS and template data; a check of everything; and
# last, only if wanted, the saved networks of the old Pi.
#
# It can be run again at any time: what is done is kept, what failed is tried again. A part
# that cannot be installed does not stop the others; it is named at the end.
#
# The appliance always belongs to the user "sentinel" and lives in /home/sentinel/sentinel,
# whatever the name of the one who logs in: the units, the sudo rule, the tunnel and the
# hand-built tools have that path in them.
# Most functions are called by name, through step().
# shellcheck disable=SC2317
set -euo pipefail
umask 022
export LC_ALL=C.UTF-8           # ssh brings the language of the other computer, unknown here yet

GITHUB="https://github.com/abdullah-samir/sentinel"
OWNER="sentinel"
SYS="${SENTINEL_INSTALL_SYSROOT:-}"                 # the tests bring their own system
HOME_DIR="$SYS/home/$OWNER"
REPO="$HOME_DIR/sentinel"
STATE="$SYS/var/lib/sentinel-install"
LOG="$SYS/var/log/sentinel-install.log"
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

# --- the parts one can choose --------------------------------------------------
# name | recommended? | download, disk (MB) | what it is for
PARTS=(
  "zeek|yes|10|45|Zeek: lists devices, services and names by listening to the traffic"
  "kismet|yes|23|55|Kismet: finds Wi-Fi access points and devices by listening (needs a monitor adapter)"
  "scanners|yes|70|215|nuclei, httpx, tlsx: test web services, and confirm possible CVEs"
  "exploitdb|yes|75|370|Exploit-DB: says offline whether an exploit for a CVE is public"
  "wifi|yes|100|450|Driver for the TP-Link WN722N v2/v3 Wi-Fi adapter (compiled here)"
  "pentest|no|205|1250|Wi-Fi and password tools for use by hand: hashcat, bettercap, airgeddon, BeEF, ..."
  "esp32|no|30|80|PlatformIO and esptool: only to write the ESP32 sensor's program to it, to change it, or to add the radio addition"
  "claude|no|345|350|Claude Code, the assistant the project is maintained with (needs an account)"
  "tailscale|no|38|85|Tailscale: reach the Pi from anywhere over a private network (needs an account)"
  "cloudflared|yes|40|40|Cloudflare tunnel: the dashboard at its public address (from the backup)"
  "ngrok|no|11|32|ngrok tunnel: the second way to a public address (from the backup)"
  "old-packages|no|430|2100|Every other Debian package that was installed by hand on the old Pi"
)
BASE_PACKAGES=(
  git curl ca-certificates zstd unzip sqlite3 cron locales libcap2-bin
  python3 python3-venv
  nmap tshark tcpdump aircrack-ng iw rfkill wireless-regdb p0f ieee-data
  suricata suricata-update
  network-manager dnsmasq-base nftables                               # the two hotspots
  libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core      # PDF reports
  python3-pil python3-spidev python3-gpiozero python3-lgpio           # screen and buttons
  esptool                                                             # writes an extra ear of the radar
)
PENTEST_PACKAGES=(
  bettercap bully crunch ettercap-text-only hashcat hcxdumptool hcxtools john macchanger mdk4
  reaver hostapd ruby bundler nodejs libnl-3-200 libnl-genl-3-200 tmux xterm
)
BASE_DOWNLOAD=330; BASE_DISK=1800                    # MB, with Python, the CVE data and rules
FEEDS_DOWNLOAD=170; FEEDS_DISK=1000                   # MB of these that --no-feeds saves
# Known to work with this version of Sentinel; a backup names those of the old Pi.
declare -A VERSION=([nuclei]=3.11.1 [httpx]=1.13.0 [tlsx]=1.5.0)
DRIVER_BLACKLIST="sentinel-rtl8188eus-blacklist.conf"

usage() {
  cat <<EOF
Usage: sudo bash install.sh [options]

Without options it asks. The same by options, for a run that nobody watches:

  --recommended        install what is recommended
  --all                install everything
  --minimal            only what Sentinel cannot do without
  --with a,b           these parts as well          (names: --list)
  --without a,b        but not these
  --yes                ask nothing (without a choice above: --recommended)
  --backup FILE        put this archive back, instead of the latest one on GitHub
  --no-backup          a new appliance, without old data
  --network WHAT       the saved networks of the old Pi: no | wifi | all
                       wifi: only those that get their address from the router
                       all:  also those with a fixed address, and VPNs
                       (with --yes and without this: no)
  --no-feeds           leave the CVE, IDS and template data for later
  --reboot             restart at the end, when all is done
  --force              go on although this system is not the one this was made for
  --dry-run            only say what would be done; changes nothing, needs no sudo
  --list               the parts, with what they are for, and their size
EOF
}

# --- talking -------------------------------------------------------------------
say()  { printf '%s\n' "$*"; }
log()  { printf '  %s\n' "$*"; }
sect() { printf '\n== %s ==\n' "$*"; }
stop() { printf '\nSTOPPED: %s\n' "$1" >&2; shift; if [ $# -gt 0 ]; then printf '  %s\n' "$@" >&2; fi; exit 1; }
# Steps run in a subshell of their own, so what they have to say at the end goes to files.
failed() { log "! $*"; printf '%s\n' "$*" >> "$STATE/failed"; }
note()   { log "$*";   printf '%s\n' "$*" >> "$STATE/notes"; }

TTY=""
ask() { # question  default   -> REPLY
  REPLY="$2"
  if [ -z "$TTY" ]; then return 0; fi
  printf '%s ' "$1" > /dev/tty
  IFS= read -r REPLY < "$TTY" || REPLY=""
  REPLY="${REPLY:-$2}"
}
yes_to() { # question  default(y|n)
  local hint="[y/N]"
  if [ "$2" = y ]; then hint="[Y/n]"; fi
  ask "$1 $hint" "$2"
  case "$REPLY" in [yY]*) return 0 ;; *) return 1 ;; esac
}

# Long output goes to the log. When the command fails, its end is shown.
quiet() {
  local rc=0 mark
  mark="$(wc -l < "$LOG")"
  printf '\n$ %s\n' "$*" >> "$LOG"
  "$@" >> "$LOG" 2>&1 < /dev/null || rc=$?
  if [ "$rc" -ne 0 ]; then
    # shellcheck disable=SC2016
    { tail -n "+$((mark + 3))" "$LOG" | grep -v '^[[:space:]]*$' | tail -n 6 | cut -c1-200 | sed 's/^/      | /'; } || true
  fi
  return "$rc"
}

as_owner() { # as the user "sentinel", in its home, without the environment of root
  # shellcheck disable=SC2016
  runuser -u "$OWNER" -- env -i HOME="$HOME_DIR" USER="$OWNER" LOGNAME="$OWNER" \
    LANG=C.UTF-8 TERM="${TERM:-dumb}" SHELL=/bin/bash \
    PATH="$HOME_DIR/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    sh -c 'cd "$1" && shift && exec "$@"' sh "${WORKDIR:-$HOME_DIR}" "$@"
}
in_repo() { WORKDIR="$REPO" as_owner "$@"; }

# One part of the work. "set -e" does not count inside an if, so none is used here.
step() { # title  function
  local rc
  sect "$1"
  set +e; ( set -e; "$2" ); rc=$?; set -e
  if [ "$rc" -ne 0 ]; then failed "$1: did not work (details: $LOG)"; fi
}
is_done()  { [ -e "$STATE/done-$1" ]; }
set_done() { date -Is > "$STATE/done-$1"; }

# --- downloads -----------------------------------------------------------------
# HTTP/1.1: over some home routers the newer one breaks off large files from GitHub.
# What has arrived of the backup is kept for the next run: its checksum tells whether the parts
# fit together. Nothing else has one, so a part that an earlier run left is not used there.
fetch() { # address  file
  local try rc code keep=0
  case "$2" in "$STATE"/download/*) keep=1 ;; *) rm -f "$2.part" ;; esac
  for try in 1 2 3 4; do
    rc=0
    code="$(curl -fL --http1.1 -sS --connect-timeout 20 --speed-limit 1000 --speed-time 60 \
              -C - -o "$2.part" -w '%{http_code}' "$1" 2>> "$LOG")" || rc=$?
    if [ "$rc" -eq 0 ]; then mv "$2.part" "$2"; return 0; fi
    # the server cannot go on from there: from the start, then
    if [ "$rc" -eq 33 ] || [ "$code" = 416 ]; then rm -f "$2.part"; fi
    if [ "$try" -lt 4 ]; then sleep "${SENTINEL_INSTALL_PAUSE:-$((try * 5))}"; fi
  done
  if [ "$keep" -eq 0 ]; then rm -f "$2.part"; fi
  return 1
}
exists_online() { curl -fsIL --http1.1 --connect-timeout 20 -o /dev/null "$1" 2>/dev/null; }
git_net() { git -c http.version=HTTP/1.1 -c safe.directory='*' "$@"; }
clone() { # address  folder  [options]
  local try from="$1" to="$2"; shift 2
  for try in 1 2 3; do
    rm -rf "$to.new"
    if quiet git_net clone -q "$@" "$from" "$to.new"; then mv "$to.new" "$to"; return 0; fi
    if [ "$try" -lt 3 ]; then sleep "${SENTINEL_INSTALL_PAUSE:-5}"; fi
  done
  rm -rf "$to.new"
  return 1
}

apt_() { DEBIAN_FRONTEND=noninteractive quiet apt-get -o DPkg::Lock::Timeout=600 \
           -o Dpkg::Options::=--force-confold -y "$@"; }
installed() { [ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | cut -c1-2)" = ii ]; }
known() { apt-cache show "$1" >/dev/null 2>&1; }
# All at once, twice: a slow connection fails now and then, and what has arrived is kept. If
# that fails one by one, so that one bad package does not cost the others.
packages() { # options (or "") package...
  local p opts="$1" todo=() refused=(); shift
  for p in "$@"; do
    if installed "$p"; then continue; fi
    if known "$p"; then todo+=("$p"); else refused+=("$p"); fi
  done
  if [ "${#todo[@]}" -gt 0 ]; then
    log "installing ${#todo[@]} package(s) and what they need ..."
    # shellcheck disable=SC2086       # the options are words of their own
    if ! apt_ install $opts "${todo[@]}" && ! { sleep "${SENTINEL_INSTALL_PAUSE:-10}"; apt_ install $opts "${todo[@]}"; }; then
      log "not all at once; trying them one by one ..."
      quiet dpkg --configure -a || true
      for p in "${todo[@]}"; do
        # shellcheck disable=SC2086
        apt_ install $opts "$p" >/dev/null || refused+=("$p")
      done
    fi
  fi
  if [ "${#refused[@]}" -gt 0 ]; then failed "packages that could not be installed: ${refused[*]}"; return 1; fi
  log "OK: $# package(s)"
}

# A package source with its key: downloaded, else from the backup. One that does not answer
# is taken out again, because it would make every later apt-get update fail.
package_source() { # name  key-address  key-file  "deb [...] line"
  local list="$SYS/etc/apt/sources.list.d/$1.list" key="$SYS$3"
  mkdir -p "${key%/*}"
  if ! fetch "$2" "$STATE/key"; then
    if [ -n "$A" ] && [ -s "$A/system/apt/${3##*/}" ]; then cp "$A/system/apt/${3##*/}" "$STATE/key"
    else log "its key could not be downloaded"; return 1; fi
  fi
  install -m 0644 "$STATE/key" "$key"; rm -f "$STATE/key"
  printf '%s\n' "$4" > "$list"
  if ! quiet apt-get -o DPkg::Lock::Timeout=600 -o APT::Update::Error-Mode=any \
         -o Dir::Etc::sourcelist="$list" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update; then
    rm -f "$list"; log "the package source does not answer"; return 1
  fi
}

# ---------------------------------------------------------------------------- #
# choosing
# ---------------------------------------------------------------------------- #
declare -A WANT=()
MODE=""; WITH=""; WITHOUT=""; YES=0; DRY=0; FORCE=0; FEEDS=1; REBOOT=0
BACKUP=""; NETWORK=""; A=""; ORIGIN=""

field() { cut -d'|' -f"$2" <<< "$1"; }
offered() { # part   (some only make sense with something from the backup)
  case "$1" in
    cloudflared)  [ -n "$A" ] && [ -n "$(ls "$A"/tunnel/cloudflared 2>/dev/null)" ] ;;
    ngrok)        [ -n "$A" ] && [ -s "$A/tunnel/ngrok/ngrok.yml" ] ;;
    old-packages) [ -n "$A" ] && [ -s "$A/MANIFEST/packages-manual.txt" ] ;;
    *) true ;;
  esac
}
choose() { # all | recommended | minimal
  local line name
  for line in "${PARTS[@]}"; do
    name="$(field "$line" 1)"; WANT[$name]=0
    offered "$name" || continue
    case "$1" in
      all) WANT[$name]=1 ;;
      recommended) if [ "$(field "$line" 2)" = yes ]; then WANT[$name]=1; fi ;;
    esac
  done
}
switch() { # names  0|1
  local name
  for name in ${1//,/ }; do
    if ! printf '%s\n' "${PARTS[@]}" | grep -q "^$name|"; then
      stop "there is no part \"$name\"." "The parts: bash install.sh --list"
    fi
    if ! offered "$name"; then
      if [ "$2" -eq 1 ]; then log "note: $name needs a backup that has something for it: left out"; fi
      continue
    fi
    WANT[$name]="$2"
  done
}
wanted() { [ "${WANT[$1]:-0}" -eq 1 ]; }
sum() { # column
  local line n=0
  for line in "${PARTS[@]}"; do
    if wanted "$(field "$line" 1)"; then n=$((n + $(field "$line" "$1"))); fi
  done
  echo "$n"
}
show_parts() { # numbered?
  local line name i=0 mark
  printf '      %-30s %9s\n' "always: Sentinel itself" "$BASE_DOWNLOAD MB"
  printf '           %s\n' "nmap, tshark, Suricata, Python, the CVE data and the rules. Needed."
  for line in "${PARTS[@]}"; do
    name="$(field "$line" 1)"
    i=$((i + 1))
    if [ "$1" -eq 1 ] && ! offered "$name"; then continue; fi
    mark="   "
    if [ "$1" -eq 1 ]; then mark="[ ]"; if wanted "$name"; then mark="[x]"; fi; fi
    printf ' %2d %s %-29s %6s MB   %s\n' "$i" "$mark" "$name" "$(field "$line" 3)" \
      "$(if [ "$(field "$line" 2)" = yes ]; then echo recommended; else echo "not needed for scans"; fi)"
    printf '           %s\n' "$(field "$line" 5)"
  done
}
menu() {
  local n
  say ""
  say "What should be installed?"
  say "  1  Everything"
  say "  2  Recommended: all that Sentinel's own scans use"
  say "  3  Let me choose"
  ask "Type 1, 2 or 3, then Enter [2]:" 2
  case "$REPLY" in
    1) choose all; return 0 ;;
    3) choose recommended ;;
    *) choose recommended; return 0 ;;
  esac
  while true; do
    say ""
    show_parts 1
    say ""
    say "  To download: about $((BASE_DOWNLOAD + $(sum 3))) MB; on the card: about $((BASE_DISK + $(sum 4))) MB"
    ask "Numbers to switch on or off (like: 2 5), a = all, n = none, or just Enter to go on:" ""
    case "$REPLY" in
      "") return 0 ;;
      a|A) choose all ;;
      n|N) choose minimal ;;
      *)
        for n in ${REPLY//,/ }; do
          case "$n" in *[!0-9]*) log "\"$n\" is not a number"; continue ;; esac
          if [ "$((10#$n))" -lt 1 ] || [ "$((10#$n))" -gt "${#PARTS[@]}" ]; then log "there is no $n"; continue; fi
          n="$(field "${PARTS[$((10#$n - 1))]}" 1)"
          switch "$n" "$((1 - ${WANT[$n]:-0}))"
        done ;;
    esac
  done
}

# ---------------------------------------------------------------------------- #
# is this machine fit for it?
# ---------------------------------------------------------------------------- #
os() { sed -nE "s/^$1=\"?([^\"]*)\"?\$/\1/p" "$SYS/etc/os-release" 2>/dev/null; }
unfit() { # what is wrong  what to do...
  if [ "$FORCE" -eq 1 ]; then log "! $1 Going on because of --force."; return 0; fi
  stop "$@"
}
check_machine() {
  local arch model mem there here
  sect "is this machine fit for it?"
  arch="$(dpkg --print-architecture 2>/dev/null || uname -m)"
  if [ "$arch" != arm64 ]; then
    unfit "this system is $arch, Sentinel needs a 64-bit one for ARM (arm64)." \
          "Write the card again with \"Raspberry Pi OS Lite (64-bit)\"."
  fi
  if [[ "$(os VERSION_ID)" =~ ^[0-9]+$ ]] && [ "$(os VERSION_ID)" -gt 13 ]; then
    unfit "this is $(os PRETTY_NAME), newer than Debian 13 (trixie), which this script is made for." \
          "Write the card with the older system: https://downloads.raspberrypi.com/raspios_lite_arm64/images/" \
          "(the newest one there that says \"trixie\"), or try it on this one: add --force."
  elif [ "$(os VERSION_ID)" != 13 ]; then
    unfit "this is $(os PRETTY_NAME), and this script is made for Debian 13 (trixie)." \
          "Write the card again with the current \"Raspberry Pi OS Lite (64-bit)\"."
  fi
  model="$(tr -d '\0' 2>/dev/null < "$SYS/proc/device-tree/model" || true)"
  log "OK: $(os PRETTY_NAME), $arch, ${model:-not a Raspberry Pi}"
  case "$model" in
    *"Raspberry Pi 4"*|*"Raspberry Pi 5"*|*"Compute Module 4"*|*"Compute Module 5"*) ;;
    *) log "note: made for a Raspberry Pi 4 or 5. On another one it can be slow, and the screen"
       log "      and the buttons may not work." ;;
  esac
  mem="$(awk '/^MemTotal/{print int($2/1024)}' "$SYS/proc/meminfo" 2>/dev/null || echo 0)"
  if [ "${mem:-0}" -lt 1800 ]; then
    log "note: only ${mem:-0} MB of memory. Deep scans need 2 GB, better 4 GB."
  fi
  if ! curl -fsI --connect-timeout 20 -o "$TMP/head" http://deb.debian.org/debian/ 2>/dev/null; then
    stop "no internet: deb.debian.org does not answer." \
         "Connect the Pi by cable, or to the Wi-Fi with: sudo nmtui" \
         "Then run the same command again."
  fi
  there="$(sed -nE 's/^[Dd]ate: *(.*[^\r])\r?$/\1/p' "$TMP/head" | tail -1)"
  there="$(date -d "$there" +%s 2>/dev/null || echo 0)"; here="$(date +%s)"
  if [ "$there" -gt 0 ] && [ $((there > here ? there - here : here - there)) -gt 86400 ]; then
    stop "the clock of this Pi is wrong ($(date '+%Y-%m-%d %H:%M'))." \
         "It sets itself a minute after the Pi is online. Then run the same command again."
  fi
  if ! exists_online "$GITHUB"; then
    log "note: $GITHUB does not answer. With --backup FILE the code can come from the backup."
  fi
  log "OK: internet and clock"
}
check_room() {
  local need free where="$SYS/"
  need=$((BASE_DISK + $(sum 4) + 300))
  if [ -n "$A" ]; then need=$((need + $(du -sm "$A" 2>/dev/null | cut -f1))); fi
  free="$(df -Pm "$where" | awk 'NR==2{print $4}')"
  log "on the card: about $need MB needed, $free MB free"
  # Run again, most of it is there already.
  if [ "$free" -lt "$need" ] && ! is_done packages; then
    unfit "not enough room: about $need MB needed, $free MB free." \
          "Choose less (for example --minimal), or use a card of 32 GB or more."
  fi
}

# ---------------------------------------------------------------------------- #
# the backup
# ---------------------------------------------------------------------------- #
# A release holds the archive, whole or in parts, and sentinel-backup.sha256, which names
# them in their order. Not every release has to be a backup: the newest one that is counts.
SUMS="sentinel-backup.sha256"
# "There is none" and "nobody answered" are not the same: after the first one a new appliance
# is made, and the old data would then never come back by itself.
answer_of() { # address  file   -> the code of the answer; 000: none
  curl -fsL --http1.1 --connect-timeout 20 --retry 2 -o "$2" -w '%{http_code}' "$1" 2>/dev/null || true
}
find_release() { # -> BASE_URL; 1: there is none, 2: nobody knows
  BASE_URL="$GITHUB/releases/latest/download"
  case "$(answer_of "$BASE_URL/$SUMS" "$TMP/$SUMS")" in 200) return 0 ;; 404) ;; *) return 2 ;; esac
  case "$(answer_of "https://api.github.com/repos/${GITHUB#https://github.com/}/releases?per_page=50" "$TMP/releases")" in
    200) ;; 404) return 1 ;; *) return 2 ;;
  esac
  BASE_URL="$(grep -oE '"browser_download_url": *"[^"]*/'"$SUMS"'"' "$TMP/releases" \
              | head -1 | sed -E 's/.*"(https:[^"]*)\/[^/"]*"$/\1/')"
  if [ -z "$BASE_URL" ]; then return 1; fi
  if [ "$(answer_of "$BASE_URL/$SUMS" "$TMP/$SUMS")" != 200 ]; then return 2; fi
}
good_sums() { # file: only checksums, and only names that are ours
  [ -s "$1" ] && ! grep -qvE '^[0-9a-f]{64}  sentinel-backup-[A-Za-z0-9._-]+$' "$1"
}
download_backup() {
  local sum name parts=()
  good_sums "$TMP/$SUMS" || stop "the list of checksums on GitHub is damaged ($BASE_URL/$SUMS)."
  mkdir -p "$STATE/download"
  while read -r sum name; do
    if [ -f "$STATE/download/$name" ] && echo "$sum  $STATE/download/$name" | sha256sum -c --status; then
      log "$name is there already"
    else
      log "downloading $name ..."
      rm -f "$STATE/download/$name"
      fetch "$BASE_URL/$name" "$STATE/download/$name" \
        || stop "the backup could not be downloaded." "Run the same command again: it goes on where it stopped."
      echo "$sum  $STATE/download/$name" | sha256sum -c --status \
        || { rm -f "$STATE/download/$name"; stop "$name arrived damaged (its checksum is wrong)." "Run the same command again."; }
    fi
    parts+=("$STATE/download/$name")
  done < "$TMP/$SUMS"
  log "OK: the checksum is right"
  ARCHIVE=("${parts[@]}")
}
unpack_backup() { # uses ARCHIVE, sets A and ORIGIN
  local first top un=(gzip -d)
  first="$(basename "${ARCHIVE[0]}")"
  ORIGIN="${first%%.tar*}"
  case "$first" in *.tar.zst*) un=(zstd -q -d --long=27) ;; esac
  if ! is_done unpacked || [ "$(cat "$STATE/unpacked" 2>/dev/null)" != "$ORIGIN" ]; then
    log "unpacking ..."
    rm -rf "$STATE/backup" "$STATE/done-unpacked"; mkdir "$STATE/backup"
    if ! cat "${ARCHIVE[@]}" | "${un[@]}" 2>> "$LOG" \
         | tar -x -p --no-same-owner -C "$STATE/backup" 2>> "$LOG"; then
      stop "the backup cannot be unpacked: it is damaged, or the card is full."
    fi
    printf '%s\n' "$ORIGIN" > "$STATE/unpacked"; set_done unpacked
  fi
  top=("$STATE"/backup/sentinel-backup-*)
  A="${top[0]}"
  if [ ! -d "$A/MANIFEST" ] || [ ! -d "$A/repo-ignored" ]; then
    A=""; stop "$first is not a backup of Sentinel."
  fi
  log "OK: $ORIGIN, of $(sed -n 's/^generated: *//p' "$A/MANIFEST/SUMMARY.txt" 2>/dev/null | cut -c1-16)"
}
get_backup() {
  local found=0
  sect "the backup"
  if [ "$BACKUP" = none ]; then log "none: this becomes a new appliance"; return 0; fi
  if ! command -v zstd >/dev/null; then
    { apt_ update && apt_ install zstd; } || stop "zstd could not be installed; the backup cannot be unpacked without it."
  fi
  if [ -z "$BACKUP" ]; then
    find_release || found=$?
    if [ "$found" -eq 2 ]; then
      stop "GitHub does not say whether there is a backup: it does not answer." \
           "Run the same command again later, or give the file with --backup FILE." \
           "Only if you want a new appliance without old data: --no-backup"
    elif [ "$found" -eq 0 ]; then
      log "found one on GitHub"
      download_backup
    elif [ -n "$TTY" ]; then
      log "there is none on GitHub."
      ask "The path of a backup file on this Pi, or just Enter for a new appliance without old data:" ""
      if [ -z "$REPLY" ]; then BACKUP=none; return 0; fi
      BACKUP="$REPLY"
    else
      stop "there is no backup on GitHub." "Give its file with --backup FILE, or say --no-backup for a new appliance."
    fi
  fi
  if [ -n "$BACKUP" ]; then
    if [ ! -r "$BACKUP" ]; then stop "there is no file $BACKUP."; fi
    BACKUP="$(readlink -f "$BACKUP")"
    if [ -r "$BACKUP.sha256" ]; then
      if [ "$(sha256sum < "$BACKUP" | cut -c1-64)" != "$(cut -c1-64 "$BACKUP.sha256" | head -1)" ]; then
        stop "$BACKUP is damaged: its checksum is wrong."
      fi
      log "OK: the checksum is right"
    fi
    ARCHIVE=("$BACKUP")
  fi
  unpack_backup
}

# ---------------------------------------------------------------------------- #
# the steps
# ---------------------------------------------------------------------------- #
do_packages() {
  local bad=0
  # Without these answers, only root could capture.
  printf '%s\n' "wireshark-common wireshark-common/install-setuid boolean true" \
                "kismet-common kismet-common/install-setuid boolean true" | debconf-set-selections || true
  quiet dpkg --configure -a || true                  # the power went off in the middle, last time
  if ! apt_ update; then log "note: not every package source answered"; fi
  packages --no-install-recommends "${BASE_PACKAGES[@]}" || bad=1
  # Answered after it was installed, wireshark-common has to be asked again.
  if ! getcap "$(command -v dumpcap)" 2>/dev/null | grep -q cap_net_raw; then
    DEBIAN_FRONTEND=noninteractive quiet dpkg-reconfigure wireshark-common || true
  fi
  # From here on the room on the card is not asked for again: most of it is taken.
  if installed tshark || installed suricata; then set_done packages; fi
  [ "$bad" -eq 0 ]
}

# The groups of the old user, as far as the packages that bring them are installed.
do_groups() {
  local g have old
  old="$(sed -n 's/^groups: *//p' "$A/MANIFEST/SUMMARY.txt" 2>/dev/null || true)"
  have="$(id -nG "$OWNER")"
  for g in sudo adm dialout plugdev video netdev gpio spi i2c input wireshark kismet $old; do
    if ! getent group "$g" >/dev/null || grep -qw -- "$g" <<< "$have"; then continue; fi
    quiet usermod -aG "$g" "$OWNER"
    have="$have $g"
  done
  log "OK: the groups of $OWNER"
}
do_user() {
  local keys who="${SUDO_USER:-}" where
  where="$(getent passwd "$OWNER" | cut -d: -f6 || true)"
  if [ -z "$where" ]; then
    quiet adduser --disabled-password --gecos "" "$OWNER"
    log "OK: made the user $OWNER"
  else
    log "OK: the user $OWNER is there"
  fi
  if ! getent group "$OWNER" >/dev/null; then quiet groupadd "$OWNER"; quiet usermod -aG "$OWNER" "$OWNER"; fi
  do_groups
  # Who logs in with a key as somebody else can then log in as sentinel as well.
  if [ -n "$who" ] && [ "$who" != "$OWNER" ] && [ "$who" != root ]; then
    keys="$SYS$(getent passwd "$who" | cut -d: -f6)/.ssh/authorized_keys"
    if [ -s "$keys" ]; then add_keys "$keys"; fi
  fi
  if passwd -S "$OWNER" 2>/dev/null | grep -qE "^$OWNER (L|LK|NP) "; then
    note "the user $OWNER has no password yet. Give it one: sudo passwd $OWNER"
  fi
}
add_keys() { # file
  local to="$HOME_DIR/.ssh/authorized_keys" line
  install -d -m 0700 "$HOME_DIR/.ssh"; touch "$to"
  while IFS= read -r line || [ -n "$line" ]; do
    if [ -n "$line" ] && ! grep -qxF -- "$line" "$to"; then printf '%s\n' "$line" >> "$to"; fi
  done < "$1"
  chmod 600 "$to"; chown -R "$OWNER:$OWNER" "$HOME_DIR/.ssh"
}

git_repo() { git -c safe.directory='*' -C "$REPO" "$@"; }
do_code() {
  local bundle="" commit="" branch f
  if [ -n "$A" ] && [ -s "$A/repo/sentinel.bundle" ]; then
    bundle="$A/repo/sentinel.bundle"; commit="$(cat "$A/MANIFEST/commit.txt")"
  fi
  if is_done code && [ -d "$REPO/.git" ]; then
    log "OK: the code is there ($(git_repo log -1 --format='%h of %cs'))"; return 0
  fi
  if [ ! -d "$REPO/.git" ]; then
    if [ -e "$REPO" ]; then mv "$REPO" "$REPO.before-$(date +%Y%m%d-%H%M%S)"; fi
    if clone "$GITHUB.git" "$REPO"; then log "downloaded from GitHub"
    elif [ -n "$bundle" ]; then
      log "GitHub does not answer: taking the code from the backup"
      quiet git -c safe.directory='*' clone -q "$bundle" "$REPO"
      quiet git_repo remote set-url origin "$GITHUB.git"
    else return 1; fi
  fi
  if [ -n "$bundle" ] && ! is_done code; then
    quiet git_repo fetch -q "$bundle" '+refs/heads/*:refs/remotes/backup/*'
    if git_repo rev-parse -q --verify origin/main >/dev/null \
       && git_repo merge-base --is-ancestor "$commit" origin/main; then
      log "GitHub has everything the old Pi had, or more: taking that"
    else
      branch="$(sed -n 's/^branch: *//p' "$A/MANIFEST/git-remote.txt" | head -1)"
      case "$branch" in ""|HEAD|\?) branch=main ;; esac
      # Commits that only this Pi has stay reachable by a name.
      if [ -n "$(git_repo rev-list -n 1 --branches --not --remotes "$commit" 2>/dev/null)" ]; then
        f="before-restore-$(date +%Y%m%d-%H%M%S)"
        quiet git_repo branch "$f"; note "this Pi had commits of its own: they are in the branch $f"
      fi
      quiet git_repo checkout -q -B "$branch" "$commit"
      note "the code is that of the backup: it has commits that are not on GitHub (push them: git push)"
    fi
    if [ -s "$A/repo/uncommitted.patch" ]; then
      if quiet git_repo apply --check "$A/repo/uncommitted.patch"; then
        quiet git_repo apply "$A/repo/uncommitted.patch"; log "and the changes that were in no commit yet"
      else
        cp "$A/repo/uncommitted.patch" "$STATE/left/"
        note "changes that were in no commit do not fit the newer code; they are in $STATE/left/uncommitted.patch"
      fi
    fi
    f="$(find "$A/repo/untracked" -type f 2>/dev/null | wc -l)"
    if [ "$f" -gt 0 ]; then cp -a --update=none "$A/repo/untracked/." "$REPO/"; log "and $f new file(s) that were in no commit"; fi
  fi
  chown -R "$OWNER:$OWNER" "$REPO"
  set_done code
  log "OK: $(git_repo log -1 --format='%h of %cs')"
}

do_data() {
  local env="$REPO/deploy/sentinel.env" old f
  if [ -n "$A" ] && [ "$(cat "$STATE/restored" 2>/dev/null)" = "$ORIGIN" ]; then
    log "OK: the data of this backup was put back before; what is new since then is kept"
  elif [ -n "$A" ]; then
    # somebody has used this one already (and it is not half of our own copy)
    if [ -e "$REPO/data/dashboard.json" ] && [ "$(cat "$STATE/restoring" 2>/dev/null)" != "$ORIGIN" ]; then
      if [ -n "$TTY" ] && ! yes_to "This Pi has Sentinel data of its own. Put it aside and take that of the backup?" n; then
        note "the data of the backup was not put back: this Pi keeps its own"; return 0
      elif [ -z "$TTY" ]; then
        failed "the data of the backup was not put back: this Pi has its own. Run without --yes to decide"; return 0
      fi
      quiet systemctl stop sentinel-dashboard.service sentinel-panel.service || true
      # not in the repository: git would offer the passwords in it for the next commit
      old="$HOME_DIR/sentinel-before-$(date +%Y%m%d-%H%M%S)"
      install -d -m 0700 "$old"
      while IFS= read -r -d '' f; do                  # settings and captures that are replaced
        if [ -f "$REPO/$f" ] && ! cmp -s "$A/repo-ignored/$f" "$REPO/$f"; then (cd "$REPO" && cp -a --parents "$f" "$old/"); fi
      done < <(cd "$A/repo-ignored" && find . -path ./data -prune -o -type f -printf '%P\0')
      mv "$REPO/data" "$old/data"; chown -R "$OWNER:$OWNER" "$old"
      note "the data and settings this Pi had are in $old"
    fi
    printf '%s\n' "$ORIGIN" > "$STATE/restoring"
    cp -a "$A/repo-ignored/." "$REPO/"
    mv "$STATE/restoring" "$STATE/restored"
    rm -f "$STATE/done-system" "$STATE/switched"         # its settings and services count as well
    log "OK: settings, $(find "$REPO/data/results" -name '*.json' 2>/dev/null | wc -l) scan results, state"
  fi
  mkdir -p "$REPO"/data/{results,logs,state,models} "$REPO/captures"
  if [ ! -f "$env" ]; then cp "$env.example" "$env"; log "OK: new settings in deploy/sentinel.env"; fi
  # As they are written by Sentinel itself: some hold passwords.
  chmod 600 "$env"
  for f in "$REPO"/data/dashboard*.json "$REPO"/data/state/{provisioning,mgmt_ap,known_hosts}.json "$REPO/esp32/config.h" \
      "$REPO"/data/state/radio/*.json "$REPO"/data/state/radio/*.jsonl; do
    if [ -e "$f" ]; then chmod 600 "$f"; fi
  done
  if [ -d "$REPO/data/state/radio" ]; then chmod 700 "$REPO/data/state/radio"; fi
  chown -R "$OWNER:$OWNER" "$REPO"
}

# A line of deploy/sentinel.env, unless there is one with that name.
setting() { # name  value
  local env="$REPO/deploy/sentinel.env"
  if ! grep -q "^[[:space:]]*\(export[[:space:]]*\)\?$1=" "$env"; then printf '%s=%s\n' "$1" "$2" >> "$env"; fi
}

do_python() {
  local limits=()
  # One without pip is what is left when python3-venv was missing, or the power went off.
  if ! in_repo venv/bin/python -m pip --version >/dev/null 2>&1; then
    rm -rf "$REPO/venv"; quiet in_repo python3 -m venv venv
  fi
  log "installing the Python packages ..."
  quiet in_repo venv/bin/pip install --upgrade pip || true
  if [ -n "$A" ] && [ -s "$A/MANIFEST/pip-freeze.txt" ]; then      # the versions of the old Pi
    grep -E '^[A-Za-z0-9._-]+==' "$A/MANIFEST/pip-freeze.txt" | grep -vi '^sentinel==' > "$REPO/venv/versions.txt" || true
    chown "$OWNER:$OWNER" "$REPO/venv/versions.txt"
    limits=(-c venv/versions.txt)
  fi
  if ! quiet in_repo venv/bin/pip install --no-cache-dir "${limits[@]}" -e .; then
    if [ "${#limits[@]}" -eq 0 ]; then return 1; fi
    if ! exists_online https://pypi.org/simple/pip/; then log "the server of the Python packages does not answer"; return 1; fi
    log "the versions of the old Pi do not work here: taking the current ones"
    quiet in_repo venv/bin/pip install --no-cache-dir -e .
  fi
  quiet in_repo venv/bin/sentinel workflows
  log "OK: Sentinel starts"
}

# A folder that is there is whole: one whose copy was cut off has another name.
copy_whole() { # from  to  owner
  rm -rf "$2.new"; cp -a "$1" "$2.new"; chown -R "$3" "$2.new"; mv "$2.new" "$2"
}
# What nobody can download: built by hand on the old Pi.
do_home() {
  local f n
  if [ -z "$A" ]; then log "nothing to do without a backup"; return 0; fi
  if [ -d "$A/pentest-tools" ] && [ ! -e "$HOME_DIR/pentest-tools" ]; then
    copy_whole "$A/pentest-tools" "$HOME_DIR/pentest-tools" "$OWNER:$OWNER"
    log "OK: the hand-built tools"
  fi
  if [ -d "$A/tools" ]; then                        # only a full backup has them
    # One by one: "cp -a tools/." would give the home folder itself to root.
    while IFS= read -r -d '' f; do
      cp -a --update=none "$A/tools/$f" "$HOME_DIR/"; chown -R "$OWNER:$OWNER" "$HOME_DIR/$f"
    done < <(cd "$A/tools" && find . -mindepth 1 -maxdepth 1 -printf '%P\0')
    log "OK: the scanners that are in this backup"
  fi
  mkdir -p "$SYS/usr/local/bin"
  for f in "$A"/system/local-bin/*; do
    if [ -e "$f" ] || [ -L "$f" ]; then cp -a --update=none "$f" "$SYS/usr/local/bin/"; fi
  done
  for f in .bashrc .bash_aliases .profile .gitconfig .tmux.conf .vimrc .nanorc; do
    if [ ! -e "$A/home/$f" ]; then continue; fi
    # one that somebody has changed here stays
    if [ -e "$HOME_DIR/$f" ] && ! cmp -s "$HOME_DIR/$f" "$SYS/etc/skel/$f"; then continue; fi
    install -o "$OWNER" -g "$OWNER" -m 0644 "$A/home/$f" "$HOME_DIR/$f"
  done
  if [ -s "$A/home/.ssh/authorized_keys" ]; then add_keys "$A/home/.ssh/authorized_keys"; fi
  for n in "owner:$OWNER" "root:root"; do
    if [ -s "$A/system/cron/${n%%:*}" ] && ! crontab -u "${n##*:}" -l >/dev/null 2>&1; then
      quiet crontab -u "${n##*:}" "$A/system/cron/${n%%:*}"; log "OK: the cron table of ${n##*:}"
    fi
  done
  log "OK: shell settings"
}

# The data of this backup was not wanted, so its settings are not either.
keeps_its_own() { [ -n "$A" ] && [ "$(cat "$STATE/restored" 2>/dev/null)" != "$ORIGIN" ]; }
has_line() { grep -qE "^[[:space:]]*$1([[:space:]]|\$)" "$2" 2>/dev/null; }
do_system() {
  local zone lang country name d f to boot="$SYS/boot/firmware" set n=0
  if [ -z "$A" ]; then
    log "nothing to do without a backup. The screen needs the SPI bus: sudo raspi-config, Interface Options"
    return 0
  fi
  if keeps_its_own; then log "this Pi keeps its own"; return 0; fi
  if is_done system; then log "OK: put back before; what was changed since then is kept"; return 0; fi
  set="$A/MANIFEST/settings.txt"
  zone="$(sed -n 's/^timezone: *//p' "$set" 2>/dev/null || true)"
  if [ -n "$zone" ] && [ -e "$SYS/usr/share/zoneinfo/$zone" ]; then
    ln -sfn "/usr/share/zoneinfo/$zone" "$SYS/etc/localtime"; printf '%s\n' "$zone" > "$SYS/etc/timezone"
    log "OK: time zone $zone"
  fi
  if [ -s "$A/system/etc/locale.gen" ]; then
    while IFS= read -r lang; do
      if ! has_line "$lang" "$SYS/etc/locale.gen"; then printf '%s\n' "$lang" >> "$SYS/etc/locale.gen"; n=1; fi
    done < <(grep -E '^[a-zA-Z]' "$A/system/etc/locale.gen")
    if [ "$n" -eq 1 ]; then quiet locale-gen; fi
    if [ -s "$A/system/etc/default/locale" ]; then cp "$A/system/etc/default/locale" "$SYS/etc/default/locale"; fi
    if [ -s "$A/system/etc/default/keyboard" ]; then cp "$A/system/etc/default/keyboard" "$SYS/etc/default/keyboard"; fi
    log "OK: language and keyboard"
  fi
  # Boot settings: only the switches Sentinel needs. The rest belongs to this very Pi.
  if [ -s "$A/system/boot/config.txt" ] && [ -e "$boot/config.txt" ]; then
    for f in dtparam=spi=on dtparam=i2c_arm=on enable_uart=1; do
      if has_line "$f" "$A/system/boot/config.txt" && ! has_line "$f" "$boot/config.txt"; then
        cp --update=none "$boot/config.txt" "$boot/config.txt.before-sentinel"
        printf '\n[all]\n%s\n' "$f" >> "$boot/config.txt"
        log "OK: $f (counts after a restart)"
      fi
    done
  fi
  country="$(sed -n 's/^wifi: *//p' "$set" 2>/dev/null || true)"
  if [ -n "$country" ] && [ -e "$boot/cmdline.txt" ] && ! grep -q ieee80211_regdom "$boot/cmdline.txt"; then
    cp --update=none "$boot/cmdline.txt" "$boot/cmdline.txt.before-sentinel"
    sed -i "1s/[[:space:]]*\$/ cfg80211.ieee80211_regdom=$country/" "$boot/cmdline.txt"
    log "OK: Wi-Fi country (counts after a restart)"
  fi
  # What came with no package. Files that are here already stay as they are.
  for d in udev/rules.d modprobe.d modules-load.d sysctl.d tmpfiles.d cron.d security/limits.d \
           polkit-1/rules.d NetworkManager/conf.d NetworkManager/dispatcher.d \
           $(cd "$A/system/etc" 2>/dev/null && ls -d systemd/system/*.d 2>/dev/null); do
    for f in "$A/system/etc/$d"/*; do
      if [ ! -e "$f" ] && [ ! -L "$f" ]; then continue; fi
      if grep -qxF "/etc/$d/${f##*/}" "$A/MANIFEST/changed-settings.txt" 2>/dev/null; then continue; fi
      to="$SYS/etc/$d/${f##*/}"
      if [ -e "$to" ] || [ -L "$to" ]; then continue; fi
      mkdir -p "$SYS/etc/$d"; cp -a "$f" "$to"; chown -h root:root "$to"; chmod go+r "$to" 2>/dev/null || true
      n=$((n + 1))
    done
  done
  for f in "$A"/system/etc/sudoers.d/*; do
    if [ ! -e "$f" ] || [ -e "$SYS/etc/sudoers.d/${f##*/}" ] || ! quiet visudo -cf "$f"; then continue; fi
    install -m 0440 -o root -g root "$f" "$SYS/etc/sudoers.d/${f##*/}"
  done
  if [ -s "$A/MANIFEST/changed-settings.txt" ]; then
    mkdir -p "$STATE/left"; cp -a "$A/system/etc" "$STATE/left/"
    note "settings of packages that were changed on the old Pi are not put back by themselves; they are in $STATE/left/etc"
  fi
  name="$(head -1 "$A/system/etc/hostname" 2>/dev/null | tr -cd 'A-Za-z0-9-' || true)"
  if [ -n "$name" ] && [ "$name" != "$(cat "$SYS/etc/hostname" 2>/dev/null)" ]; then
    printf '%s\n' "$name" > "$SYS/etc/hostname"
    if grep -q '^127\.0\.1\.1' "$SYS/etc/hosts"; then sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t$name/" "$SYS/etc/hosts"
    else printf '127.0.1.1\t%s\n' "$name" >> "$SYS/etc/hosts"; fi
    # Where Raspberry Pi Imager wrote the name, it is taken from at every start.
    if [ -e "$boot/user-data" ]; then sed -i "s/^hostname:.*/hostname: $name/" "$boot/user-data"; fi
    note "after the restart this Pi is called $name: ssh $OWNER@$name.local"
  fi
  set_done system
}

# --- the parts -------------------------------------------------------------------
part_zeek() {
  local p=zeek-8.0-core
  if ! installed "$p" && ! installed zeek-core; then
    package_source security-zeek https://download.opensuse.org/repositories/security:/zeek/Debian_13/Release.key \
      /etc/apt/keyrings/zeek-obs.asc \
      "deb [signed-by=/etc/apt/keyrings/zeek-obs.asc] http://download.opensuse.org/repositories/security:/zeek/Debian_13/ /"
  fi
  if ! installed "$p" && ! known "$p"; then
    p=zeek-core; log "note: Zeek 8.0 is not there any more: taking the current one"
  fi
  packages --no-install-recommends "$p"
  setting SENTINEL_ZEEK_PATH /opt/zeek/bin/zeek
}
part_kismet() {
  if ! installed kismet; then
    package_source kismet https://www.kismetwireless.net/repos/kismet-release.gpg.key \
      /etc/apt/keyrings/kismet-release.asc \
      "deb [signed-by=/etc/apt/keyrings/kismet-release.asc] https://www.kismetwireless.net/repos/apt/release/trixie trixie main"
  fi
  packages --no-install-recommends kismet
}
version_of() { # tool: as on the old Pi, else as tried
  local v=""
  if [ -n "$A" ]; then v="$(awk -F'\t' -v t="$1" '$1 == t {print $2}' "$A/MANIFEST/tool-versions.txt" 2>/dev/null || true)"; fi
  if [[ ! "$v" =~ ^[0-9.]+$ ]]; then v="${VERSION[$1]}"; fi
  echo "$v"
}
part_scanners() {
  local t v zip url dir="$HOME_DIR/pd-tools" bad=0
  install -d -o "$OWNER" -g "$OWNER" "$dir"
  for t in nuclei httpx tlsx; do
    if [ -x "$dir/$t" ]; then log "$t is there already"; continue; fi
    v="$(version_of "$t")"; zip="${t}_${v}_linux_arm64.zip"
    url="https://github.com/projectdiscovery/$t/releases/download/v$v"
    log "downloading $t $v ..."
    if fetch "$url/$zip" "$STATE/$zip" && fetch "$url/${t}_${v}_checksums.txt" "$STATE/sums" \
       && (cd "$STATE" && grep -E " \*?$zip\$" sums | sha256sum -c --status) \
       && quiet unzip -o -q "$STATE/$zip" "$t" -d "$STATE"; then
      install -m 0755 -o "$OWNER" -g "$OWNER" "$STATE/$t" "$dir/$t"
    else failed "$t $v could not be downloaded"; bad=1; fi
    rm -f "$STATE/$zip" "$STATE/sums" "$STATE/$t"
  done
  setting SENTINEL_NUCLEI_PATH /home/sentinel/pd-tools/nuclei
  setting SENTINEL_HTTPX_PATH /home/sentinel/pd-tools/httpx
  setting SENTINEL_TLSX_PATH /home/sentinel/pd-tools/tlsx
  [ "$bad" -eq 0 ]
}
part_exploitdb() {
  if [ ! -x "$HOME_DIR/exploitdb/searchsploit" ]; then
    rm -rf "$HOME_DIR/exploitdb"
    log "downloading it (a few minutes) ..."
    clone https://gitlab.com/exploit-database/exploitdb.git "$HOME_DIR/exploitdb" --depth 1
    chown -R "$OWNER:$OWNER" "$HOME_DIR/exploitdb"
  fi
  setting SENTINEL_SEARCHSPLOIT_PATH /home/sentinel/exploitdb/searchsploit
  setting SENTINEL_EXPLOITDB_PATH /home/sentinel/exploitdb
  log "OK"
}
# The driver belongs to one kernel, so it is compiled here. dkms does that again by itself
# whenever a new kernel is installed.
part_wifi() {
  local running kind src="" name ver k built=0 list="$SYS/etc/modprobe.d/$DRIVER_BLACKLIST"
  running="$(uname -r)"; kind="${running##*+rpt-}"                   # rpi-v8 (Pi 3, 4), rpi-2712 (Pi 5)
  packages "" dkms build-essential bc
  if [ "$kind" != "$running" ]; then packages --no-install-recommends "linux-headers-$kind"; fi
  if [ ! -e "$SYS/lib/modules/$running/build" ]; then
    packages --no-install-recommends "linux-headers-$running" || log "this kernel is older than its headers"
  fi
  if [ -n "$A" ]; then
    for k in "$A"/system/dkms/*/dkms.conf; do if [ -e "$k" ]; then src="${k%/dkms.conf}"; fi; done
  fi
  if [ -n "$src" ]; then
    name="$(sed -n 's/^PACKAGE_NAME="\(.*\)"$/\1/p' "$src/dkms.conf")"
    ver="$(sed -n 's/^PACKAGE_VERSION="\(.*\)"$/\1/p' "$src/dkms.conf")"
    if [ -z "$name" ] || [ -z "$ver" ]; then src=""; fi
  fi
  if [ -n "$src" ]; then
    mkdir -p "$SYS/usr/src" "$SYS/etc/modprobe.d"
    if [ ! -d "$SYS/usr/src/$name-$ver" ]; then copy_whole "$src" "$SYS/usr/src/$name-$ver" root:root; fi
    if [ -z "$(dkms status -m "$name" -v "$ver" 2>/dev/null)" ]; then quiet dkms add -m "$name" -v "$ver"; fi
    for k in "$SYS"/lib/modules/*/build; do
      k="${k%/build}"; k="${k##*/}"
      case "$k" in *"+rpt-$kind"|"$running") ;; *) continue ;; esac
      log "compiling it for the kernel $k (a few minutes) ..."
      if quiet dkms install --force -m "$name" -v "$ver" -k "$k"; then built=1
        if [ "$k" = "$running" ]; then built=2; fi
      fi
    done
    if [ "$built" -eq 1 ]; then
      log "only for a newer kernel than the one that runs: installing that one, too"
      apt_ install "linux-image-$kind" || built=0
    fi
    if [ "$built" -gt 0 ]; then
      if [ -s "$A/system/modprobe.d/$DRIVER_BLACKLIST" ]; then install -m 0644 "$A/system/modprobe.d/$DRIVER_BLACKLIST" "$list"
      else printf '%s\n' "# written by deploy/install.sh: the driver $name takes their place" \
             "blacklist r8188eu" "blacklist rtl8xxxu" > "$list"; fi
      quiet depmod -a || true
      log "OK: compiled. It counts after a restart"
      return 0
    fi
    log "the source from the backup does not compile here; trying the one from GitHub ..."
  fi
  if ! quiet bash "$REPO/deploy/wifi-monitor-setup.sh"; then
    log "if a newer kernel is waiting: restart, then run this again with --minimal --with wifi"
    return 1
  fi
  log "OK. It counts after a restart"
}
part_pentest() {
  local bad=0
  packages "" "${PENTEST_PACKAGES[@]}" || bad=1
  if [ ! -e "$HOME_DIR/airgeddon" ]; then
    if clone https://github.com/v1s1t0r1sh3r3/airgeddon.git "$HOME_DIR/airgeddon" --depth 1; then
      chown -R "$OWNER:$OWNER" "$HOME_DIR/airgeddon"
    else failed "airgeddon could not be downloaded"; bad=1; fi
  fi
  if [ ! -d "$HOME_DIR/pentest-tools" ]; then
    note "hostapd-mana and BeEF were built by hand: only a backup has them"
  fi
  [ "$bad" -eq 0 ]
}
part_esp32() {
  packages --no-install-recommends pipx
  if ! as_owner test -x "$HOME_DIR/.local/bin/pio"; then quiet as_owner pipx install platformio; fi
  if ! as_owner test -x "$HOME_DIR/.local/bin/esptool"; then quiet as_owner pipx install esptool; fi
  note "the first time the program of the ESP32 is compiled, PlatformIO downloads its compiler: 6 GB on the card"
}
part_claude() {
  packages --no-install-recommends tmux
  if ! as_owner test -x "$HOME_DIR/.local/bin/claude"; then
    fetch https://claude.ai/install.sh "$STATE/claude-install.sh"
    chmod 644 "$STATE/claude-install.sh"; cp "$STATE/claude-install.sh" "$HOME_DIR/.claude-install.sh"
    rm -f "$STATE/claude-install.sh"
    chown "$OWNER:$OWNER" "$HOME_DIR/.claude-install.sh"
    log "downloading it ..."
    quiet as_owner bash "$HOME_DIR/.claude-install.sh" || { rm -f "$HOME_DIR/.claude-install.sh"; return 1; }
    rm -f "$HOME_DIR/.claude-install.sh"
  fi
  note "sign in to Claude: log in as $OWNER and type: claude"
}
part_tailscale() {
  if ! installed tailscale; then
    package_source tailscale https://pkgs.tailscale.com/stable/debian/trixie.noarmor.gpg \
      /usr/share/keyrings/tailscale-archive-keyring.gpg \
      "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/debian trixie main"
  fi
  packages --no-install-recommends tailscale
  note "sign in to Tailscale: sudo tailscale up"
}
put() { # mode  file  folder     (in the owner's home)
  if [ -e "$2" ]; then install -m "$1" -o "$OWNER" -g "$OWNER" "$2" "$3/${4:-${2##*/}}"; fi
}
part_cloudflared() {
  local bin="$SYS/usr/local/bin/cloudflared" t="$A/tunnel/cloudflared" h="$HOME_DIR/.cloudflared" f
  if [ ! -x "$bin" ]; then
    fetch https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64 "$STATE/cloudflared"
    chmod 755 "$STATE/cloudflared"
    quiet "$STATE/cloudflared" --version                       # an error page is no program
    install -m 0755 "$STATE/cloudflared" "$bin"; rm -f "$STATE/cloudflared"
  fi
  install -d -m 0755 "$SYS/etc/cloudflared"
  if [ -s "$t/etc-config.yml" ]; then install -m 0644 "$t/etc-config.yml" "$SYS/etc/cloudflared/config.yml"; fi
  install -d -m 0700 -o "$OWNER" -g "$OWNER" "$h"
  put 0644 "$t/home-config.yml" "$h" config.yml
  put 0600 "$t/cert.pem" "$h"
  for f in "$t"/*.json; do put 0400 "$f" "$h"; done
  note "the tunnel leads to this Pi and to the old one, as long as both are on: switch the old one off"
}
part_ngrok() {
  if [ ! -x "$SYS/usr/local/bin/ngrok" ]; then
    fetch https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-arm64.tgz "$STATE/ngrok.tgz"
    quiet tar -xzf "$STATE/ngrok.tgz" -C "$STATE" ngrok
    install -m 0755 "$STATE/ngrok" "$SYS/usr/local/bin/ngrok"; rm -f "$STATE/ngrok" "$STATE/ngrok.tgz"
  fi
  install -d -o "$OWNER" -g "$OWNER" "$HOME_DIR/.config"
  install -d -m 0700 -o "$OWNER" -g "$OWNER" "$HOME_DIR/.config/ngrok"
  put 0600 "$A/tunnel/ngrok/ngrok.yml" "$HOME_DIR/.config/ngrok"
  log "OK"
}
part_old_packages() {
  local p list=() gone=()
  while IFS= read -r p; do
    case "$p" in
      linux-image*|linux-headers*|linux-kbuild*|raspi-firmware|*-archive-keyring) continue ;;     # this Pi's own
      zeek*|kismet*|tailscale|claude-code) continue ;;                      # parts of their own
    esac
    if installed "$p"; then continue; fi
    if known "$p"; then list+=("$p"); else gone+=("$p"); fi
  done < "$A/MANIFEST/packages-manual.txt"
  if [ "${#gone[@]}" -gt 0 ]; then note "packages of the old Pi that do not exist any more: ${gone[*]}"; fi
  if [ "${#list[@]}" -eq 0 ]; then log "OK: all there"; return 0; fi
  packages "" "${list[@]}"
}

# --- the services ----------------------------------------------------------------
unit_state() { # unit -> enabled | disabled | masked | ""
  if [ -s "$A/MANIFEST/units.txt" ]; then awk -F'\t' -v u="$1" '$1 == u {print $2}' "$A/MANIFEST/units.txt"
  else awk -v u="$1" '$1 == u {print $2}' "$A/MANIFEST/enabled-units.txt" 2>/dev/null || true; fi
}
# Every unit is switched as on the old Pi once. Run again, perhaps weeks later to add a part,
# this must not undo what somebody has switched since.
is_new()   { ! grep -qxF -- "$1" "$STATE/switched" 2>/dev/null; }
switched() { printf '%s\n' "$1" >> "$STATE/switched"; }
switch_on() {
  if ! is_new "$1"; then return 0; fi
  if quiet systemctl enable "$1"; then switched "$1"; log "on: $1"
  else failed "$1 could not be switched on"; fi
}
do_services() {
  local f u commit="" to="$SYS/etc/systemd/system" line caps path sudoers="$REPO/deploy/sudoers.d/sentinel-wifi"
  # The unit files that come with the code. One that was changed on the old Pi is taken as
  # it was there (a second address for the hotspot's forwarder, say).
  if [ -n "$A" ]; then commit="$(cat "$A/MANIFEST/commit.txt" 2>/dev/null || true)"; fi
  for f in "$REPO"/deploy/systemd/*; do
    u="${f##*/}"
    if [ -n "$A" ] && [ ! -e "$A/system/systemd/$u" ]; then continue; fi        # was not installed
    # The Tripwire only waits until somebody switches it on, on its page. The witness of the scan
    # receipt is only a socket until a scan begins, the ear kit until the owner sets up an extra ear of the radar.
    # And the stick's unit waits for a stick.
    if [ -z "$A" ]; then case "$u" in sentinel-dashboard.service|sentinel-tripwire.service|sentinel-witness*|sentinel-stick.service|sentinel-ear-kit*) ;; *) continue ;; esac; fi
    if [ -n "$A" ] && ! git_repo show "$commit:deploy/systemd/$u" 2>/dev/null | cmp -s - "$A/system/systemd/$u"; then
      f="$A/system/systemd/$u"
      if ! cmp -s "$f" "$REPO/deploy/systemd/$u"; then log "$u: as it was on the old Pi, not as in the code"; fi
    fi
    install -m 0644 -o root -g root "$f" "$to/$u"
  done
  if [ -n "$A" ]; then
    for f in "$A"/system/systemd/*; do
      u="${f##*/}"
      if [ ! -e "$f" ] || [ -e "$REPO/deploy/systemd/$u" ]; then continue; fi
      case "$u" in cloudflared*) if [ ! -x "$SYS/usr/local/bin/cloudflared" ]; then continue; fi ;; esac
      install -m 0644 -o root -g root "$f" "$to/$u"
    done
  fi
  quiet systemctl daemon-reload || true
  log "OK: unit files"

  # Four programs may be run as root by the dashboard: this rule names them.
  if quiet visudo -cf "$sudoers"; then
    install -m 0440 -o root -g root "$sudoers" "$SYS/etc/sudoers.d/sentinel-wifi"; log "OK: the sudo rule"
  else failed "the sudo rule for the Wi-Fi and nmap was not installed (visudo refuses it)"; fi

  # Sentinel's own programs that run as root: a copy that only root can change, for each unit
  # that starts one. They are renewed with the code, and are here before a rule allows them.
  for f in "$to"/sentinel-*.service; do
    path="$(sed -n 's|^ExecStart=\(/usr/local/libexec/sentinel-[a-z-]*\).*|\1|p' "$f" 2>/dev/null | head -n 1)"
    if [ -z "$path" ]; then continue; fi
    if [ -f "$REPO/deploy/${path##*/}" ]; then
      install -D -m 0755 -o root -g root "$REPO/deploy/${path##*/}" "$SYS$path"; log "OK: ${path##*/}"
    else failed "${f##*/}: its program deploy/${path##*/} is not in the code"; fi
  done

  # What the screen's buttons and the dashboard may start as root, each rule only where the
  # unit is that it speaks of. The first one stays as it is here; the others belong to a
  # program and are renewed with it.
  for f in "$REPO"/deploy/polkit/*.rules; do
    if [ ! -e "$f" ]; then continue; fi
    path="$SYS/etc/polkit-1/rules.d/${f##*/}"
    case "${f##*/}" in
      51-*) u=sentinel-tool-update@.service ;;
      52-*) u=sentinel-network-restart.service ;;
      *)    u=sentinel-panel.service; if [ -e "$path" ]; then continue; fi ;;
    esac
    if [ ! -e "$to/$u" ]; then continue; fi
    install -D -m 0644 -o root -g root "$f" "$path"; log "OK: the rule ${f##*/}"
  done

  # A stick for 5 GHz: its driver comes last, its name is its own, and nobody joins a network with
  # it. They belong to the unit that loads the driver, and are renewed with it.
  if [ -e "$to/sentinel-stick.service" ]; then
    while IFS= read -r f; do
      install -D -m 0644 -o root -g root "$REPO/deploy/stick/$f" "$SYS/etc/$f"
    done < <(cd "$REPO/deploy/stick" && find . -type f -printf '%P\n' | sort)
    log "OK: what a stick for 5 GHz needs (counts after a restart)"
  fi

  # Port 80 for the dashboard, which is not root: http://<name of this Pi>.local
  if [ -e "$to/sentinel-dashboard.service" ]; then
    f="$SYS/etc/sysctl.d/60-sentinel-lan.conf"
    install -D -m 0644 -o root -g root "$REPO/deploy/sysctl/60-sentinel-lan.conf" "$f"
    if quiet sysctl -p "$f"; then log "OK: the dashboard may use port 80"
    else log "OK: the dashboard may use port 80 after the restart"; fi
  fi

  # Capturing without root, for the programs that need it.
  { printf 'setcap cap_net_admin,cap_net_raw=eip %s\n' /usr/bin/dumpcap /usr/bin/suricata /usr/sbin/p0f /opt/zeek/bin/zeek
    if [ -n "$A" ]; then grep '^setcap ' "$A/MANIFEST/file-capabilities.txt" || true; fi; } | sort -u > "$TMP/caps"
  while read -r line caps path; do
    if [[ ! "$caps" =~ ^[a-z_,]+[=+][eip]+$ ]] || [ ! -f "$SYS$path" ] || [ -L "$SYS$path" ]; then continue; fi
    quiet setcap "$caps" "$SYS$path" || failed "$path may not capture without root ($line)"
  done < "$TMP/caps"
  log "OK: Zeek, Suricata and the others may capture"

  if [ -z "$A" ]; then
    switch_on sentinel-dashboard.service
    switch_on sentinel-tripwire.service
    switch_on sentinel-witness.socket
    switch_on sentinel-ear-kit.socket
    # Sentinel starts Suricata itself, for a scan; all the time it would only cost memory.
    if is_new suricata.service; then quiet systemctl disable --now suricata.service || true; switched suricata.service; fi
    return 0
  fi
  for f in "$to"/sentinel-* "$to"/cloudflared*; do
    if [ ! -f "$f" ]; then continue; fi
    u="${f##*/}"
    if [ "$(unit_state "$u")" != enabled ]; then continue; fi
    if keeps_its_own; then case "$u" in cloudflared*|sentinel-tunnel*) ;; *) continue ;; esac; fi
    case "$u" in
      sentinel-tunnel.service) if [ ! -x "$SYS/usr/local/bin/ngrok" ]; then continue; fi ;;
      cloudflared.service) if [ ! -s "$SYS/etc/cloudflared/config.yml" ] || [ ! -x "$SYS/usr/local/bin/cloudflared" ]; then continue; fi ;;
    esac
    switch_on "$u"
  done
  # The other services, as they were. Never those one gets into this Pi by.
  if [ -s "$A/MANIFEST/units.txt" ] && ! keeps_its_own; then
    systemctl list-unit-files --no-legend --no-pager --state=enabled,disabled 2>/dev/null | awk '{print $1, $2}' > "$TMP/units" || true
    while read -r u line; do
      case "$u" in
        sentinel-*|cloudflared*|ssh*|NetworkManager*|wpa_supplicant*|dhcpcd*|systemd-*|getty*|serial-*|console*|keyboard*) continue ;;
        cloud-*|rpi-*|userconfig*|regenerate*|resize*|netplan*|networking*|*.mount|*.target|dbus*|polkit*|sudo*|cryptdisks*) continue ;;
      esac
      if ! is_new "$u"; then continue; fi
      case "$line-$(unit_state "$u")" in
        disabled-enabled) quiet systemctl enable "$u" || true ;;
        enabled-disabled) quiet systemctl disable --now "$u" || true; log "off, as on the old Pi: $u" ;;
        *-masked) quiet systemctl mask --now "$u" || true ;;
      esac
      switched "$u"
    done < "$TMP/units"
  fi
  do_user_units
}
do_user_units() {
  local dir="$HOME_DIR/.config/systemd/user" f u
  if [ -z "$(ls "$A/system/systemd-user" 2>/dev/null)" ]; then return 0; fi
  as_owner mkdir -p "$dir/default.target.wants"
  for f in "$A"/system/systemd-user/*; do
    u="${f##*/}"
    if [ -e "$dir/$u" ]; then continue; fi
    # The conversation it went on with was on the old Pi: start a new one.
    if grep -q 'bin/claude' "$f"; then
      if ! wanted claude; then continue; fi
      sed -E '/^ExecStart=/s/ --resume [0-9a-f-]+//' "$f" > "$TMP/unit"
    else cp "$f" "$TMP/unit"; fi
    install -m 0644 -o "$OWNER" -g "$OWNER" "$TMP/unit" "$dir/$u"
    if grep -qxF "$u" "$A/MANIFEST/user-units.txt" 2>/dev/null; then
      as_owner ln -sfn "$dir/$u" "$dir/default.target.wants/$u"; log "on for $OWNER: $u"
    fi
  done
  if grep -q '^linger: *yes' "$A/MANIFEST/settings.txt" 2>/dev/null; then
    mkdir -p "$SYS/var/lib/systemd/linger"; touch "$SYS/var/lib/systemd/linger/$OWNER"
  fi
}

has_password() { grep -q '"password_hash": *"[^"]' "$REPO/data/dashboard.json" 2>/dev/null; }
do_start() {
  if ! has_password && [ -n "$TTY" ]; then
    say "  The dashboard needs a password. Choose one; it is not shown while you type."
    in_repo venv/bin/sentinel dashboard-setpass < "$TTY" || true
  fi
  if ! has_password; then
    note "the dashboard has no password yet and does not start without one: sudo -u $OWNER $REPO/venv/bin/sentinel dashboard-setpass, then: sudo systemctl start sentinel-dashboard"
    return 0
  fi
  quiet systemctl restart sentinel-dashboard.service
  log "OK: the dashboard is started"
  if [ -n "$A" ] && [ "$(unit_state cloudflared.service)" = enabled ] && wanted cloudflared; then
    quiet systemctl restart cloudflared.service; log "OK: the tunnel is started"
  fi
  # The hotspots and the panel would act on the network and the pins of a half-ready Pi.
  log "everything else starts with the next restart"
}

do_feeds() {
  log "the first time this takes long (every CVE since 2002): 20 minutes and more. If it is"
  log "interrupted, this goes on where it stopped: sentinel vuln-sync --missing"
  in_repo venv/bin/sentinel feeds --update < /dev/null 2>&1 | tee -a "$LOG" | sed 's/^/  /'
}

# ---------------------------------------------------------------------------- #
# does it work?
# ---------------------------------------------------------------------------- #
good()  { printf '  works     %s\n' "$*"; }
later() { printf '  later     %s\n' "$*"; }
bad()   { printf '  NOT OK    %s\n' "$*"; printf '%s\n' "$*" >> "$STATE/failed"; }
do_check() {
  local i code="" u line name status part t
  if has_password; then
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/health 2>/dev/null || true)"
      if [ "$code" = 200 ]; then break; fi
      sleep "${SENTINEL_INSTALL_PAUSE:-2}"
    done
    if [ "$code" = 200 ]; then good "the dashboard answers"
    else bad "the dashboard does not answer after $i tries (why: sudo journalctl -u sentinel-dashboard -n 30)"; fi
  else later "the dashboard: it needs a password first"; fi

  if [ -n "$A" ]; then
    i="$(find "$A/repo-ignored/data/results" -name '*.json' 2>/dev/null | wc -l)"
    t="$(find "$REPO/data/results" -name '*.json' 2>/dev/null | wc -l)"
    if [ "$t" -ge "$i" ]; then good "$t scan results (the backup has $i)"; else bad "only $t of the $i scan results of the backup are here"; fi
  fi

  # Every module says itself what it is missing.
  if in_repo venv/bin/sentinel modules > "$TMP/modules" 2>> "$LOG" < /dev/null; then
    while IFS= read -r line; do
      name="$(sed -nE 's/^ *Phase [^·]*· ([a-z]+\.[a-z0-9_]+) .*/\1/p' <<< "$line")"
      if [ -z "$name" ]; then continue; fi
      status="$(sed -nE 's/.*\[(.*)\]$/\1/p' <<< "$line")"
      case "$status" in available) good "$name"; continue ;; available*) good "$name (${status#available, })"; continue ;; esac
      case "$name" in
        blue.passive_intel) part=zeek ;; blue.kismet_monitor) part=kismet ;; red.wifi_scan) part=wifi ;;
        red.pd_scan|red.vhost_enum|red.cve_verify) part=scanners ;; blue.esp_sensor) part=sensor ;; *) part="" ;;
      esac
      if [ "$part" = sensor ]; then later "$name: when the ESP32 sensor is plugged in"
      elif [ -n "$part" ] && ! wanted "$part"; then later "$name: not chosen (to add it: --minimal --with $part)"
      elif [ "$part" = wifi ] || [ "$part" = kismet ]; then later "$name: after the restart, with the adapter plugged in (${status#unavailable: })"
      elif [[ "$status" == *sentinel\ * ]]; then later "$name: needs its data (${status#unavailable: })"
      else bad "$name: ${status#unavailable: }"; fi
    done < "$TMP/modules"
  else bad "sentinel modules does not run"; fi

  for u in "$SYS"/etc/systemd/system/multi-user.target.wants/{sentinel-,cloudflared}* \
           "$SYS"/etc/systemd/system/{sockets,timers}.target.wants/{sentinel-,cloudflared}*; do
    if [ ! -L "$u" ]; then continue; fi
    u="${u##*/}"
    if systemctl -q is-active "$u" 2>/dev/null; then good "$u runs"
    elif [ "$u" = sentinel-dashboard.service ]; then continue          # said above
    elif [ "$u" = cloudflared.service ] && ! wanted cloudflared; then later "$u: not chosen"
    elif [ "$u" = cloudflared.service ]; then bad "$u does not run (why: sudo journalctl -u cloudflared -n 30)"
    else later "$u: starts with the restart"; fi
  done
  if [ -d "$HOME_DIR/pentest-tools/hostapd-mana" ] && wanted pentest; then
    if as_owner sh -c 'hostapd-mana -v 2>&1 | grep -qi hostapd'; then good "hostapd-mana"; else bad "hostapd-mana does not start"; fi
    if as_owner sh -c 'cd pentest-tools/beef && bundle check >/dev/null 2>&1'; then good "BeEF has all it needs"; else bad "BeEF: something it needs is missing (bundle check)"; fi
  fi
}

# ---------------------------------------------------------------------------- #
# the saved networks: last, and only files. Nothing is connected or cut off by this; the
# connection in use stays, and what is added counts from the next restart on.
# ---------------------------------------------------------------------------- #
ssids_in() { # file: a keyfile of NetworkManager, or netplan's yaml
  case "$1" in
    *.yaml|*.yml) awk '/access-points:/{getline; sub(/^ */, ""); sub(/: *$/, ""); gsub(/^"|"$/, ""); print}' "$1" ;;
    *) sed -n 's/^ssid=//p' "$1" ;;
  esac
}
fixed_or_vpn() { # file
  # shared, ap: a hotspot. It would take the adapter that this Pi is online with.
  grep -qE '^(method=(manual|shared)|mode=ap|address[0-9]*=.*/|type=(vpn|wireguard|tun|bridge))|^ *(addresses|gateway4|tunnels|bridges):' "$1"
}
do_network() {
  local f to d n=0 skip=0 same=0
  if [ -n "$A" ]; then
    for f in "$SYS"/etc/NetworkManager/system-connections/* "$SYS"/run/NetworkManager/system-connections/* "$SYS"/etc/netplan/*; do
      if [ -f "$f" ]; then ssids_in "$f"; fi
    done 2>/dev/null | sort -u > "$TMP/known"
    for f in "$A"/system/network/system-connections/* "$A"/system/network/netplan/*; do
      if [ ! -s "$f" ]; then continue; fi
      # the two hotspots: their services make them
      if grep -qE 'sentinel-(mgmt-)?ap["]?[[:space:]]*$' "$f"; then continue; fi
      case "$f" in */netplan/*) d="$SYS/etc/netplan" ;; *) d="$SYS/etc/NetworkManager/system-connections" ;; esac
      if [ ! -d "$d" ]; then skip=$((skip + 1)); continue; fi
      to="$d/${f##*/}"
      if [ -n "$(ssids_in "$f")" ]; then
        if ssids_in "$f" | grep -qxFf "$TMP/known"; then same=$((same + 1)); continue; fi
        # Raspberry Pi Imager gives its file the same name on every Pi, whatever network is in it.
        if [ -e "$to" ]; then to="$d/old-pi-${f##*/}"; fi
      fi
      if [ -e "$to" ]; then same=$((same + 1)); continue; fi
      if fixed_or_vpn "$f" && [ "$NETWORK" != all ]; then skip=$((skip + 1)); continue; fi
      install -m 0600 -o root -g root "$f" "$to"; n=$((n + 1))
    done
  fi
  log "OK: $n added, $same were known here already. They count after a restart"
  if [ "$skip" -gt 0 ]; then
    note "$skip saved network(s) with a fixed address, a VPN or a hotspot were not put back. When the old Pi is off: run this again with --network all"
  fi
}

# ---------------------------------------------------------------------------- #
plan() {
  sect "dry run: this would be done"
  log "to download: about $((BASE_DOWNLOAD + $(sum 3))) MB; on the card: about $((BASE_DISK + $(sum 4))) MB"
  show_parts 1
  log "networks of the old Pi: ${NETWORK:-would be asked}"
  log "nothing was changed"
}

main() {
  local arg line name list
  while [ $# -gt 0 ]; do
    arg="$1"; shift
    case "$arg" in
      --all|--recommended|--minimal) MODE="${arg#--}" ;;
      --with|--without|--backup|--network)
        if [ $# -eq 0 ] || [ -z "$1" ]; then stop "$arg needs a value." "bash install.sh --help"; fi
        case "$arg" in
          --with) WITH="$WITH,$1" ;; --without) WITHOUT="$WITHOUT,$1" ;;
          --backup) BACKUP="$1" ;; --network) NETWORK="$1" ;;
        esac
        shift ;;
      --no-backup) BACKUP=none ;;
      --no-feeds)  FEEDS=0 ;;
      --yes|-y)    YES=1 ;;
      --reboot)    REBOOT=1 ;;
      --force)     FORCE=1 ;;
      --dry-run|-n) DRY=1 ;;
      --list)      show_parts 0; exit 0 ;;
      -h|--help)   usage; exit 0 ;;
      *) printf 'unknown option: %s\n\n' "$arg" >&2; usage >&2; exit 2 ;;
    esac
  done
  if [ "$FEEDS" -eq 0 ]; then
    BASE_DOWNLOAD=$((BASE_DOWNLOAD - FEEDS_DOWNLOAD)); BASE_DISK=$((BASE_DISK - FEEDS_DISK))
  fi
  case "$NETWORK" in ""|no|wifi|all) ;; *) stop "--network can be no, wifi or all." ;; esac
  for name in ${WITH//,/ } ${WITHOUT//,/ }; do
    if ! printf '%s\n' "${PARTS[@]}" | grep -q "^$name|"; then stop "there is no part \"$name\"." "The parts: bash install.sh --list"; fi
  done

  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  if [ "$DRY" -eq 1 ]; then STATE="$TMP/state"; LOG="$TMP/log"
  elif [ "$(id -u)" -ne 0 ]; then
    stop "this needs the rights of the administrator." "Put sudo in front: sudo bash install.sh"
  fi
  mkdir -p "${LOG%/*}" "$STATE/left"; chmod 700 "$STATE"
  : >> "$LOG"; chmod 600 "$LOG"; printf '\n#### %s\n' "$(date -Is)" >> "$LOG"
  # Piped into bash, standard input is this script: the person is at the terminal.
  if [ "$YES" -eq 0 ] && [ "$DRY" -eq 0 ]; then
    if { : < /dev/tty; } 2>/dev/null; then TTY=/dev/tty
    else stop "there is nobody to ask (no terminal)." "Say what to do with options, for example: --yes --recommended"; fi
  fi
  if [ "$DRY" -eq 0 ]; then
    exec 9> "$STATE/lock"
    if ! flock -n 9; then stop "this is running already, in another window."; fi
  fi
  : > "$STATE/failed"; : > "$STATE/notes"

  say "Sentinel: installation. What it does in detail is written to $LOG"
  check_machine
  if [ "$DRY" -eq 1 ]; then
    sect "the backup"
    if [ "$BACKUP" = none ]; then log "none: a new appliance"
    elif [ -n "$BACKUP" ]; then if [ -r "$BACKUP" ]; then log "would take $BACKUP"; else stop "there is no file $BACKUP."; fi
    else
      line=0; find_release || line=$?
      case "$line" in
        0) log "would take the one on GitHub:"; sed 's/^[0-9a-f]*  /    /' "$TMP/$SUMS" ;;
        1) log "there is none on GitHub: would ask for a file, or make a new appliance" ;;
        *) log "GitHub does not answer: would stop here" ;;
      esac
    fi
    offered() { true; }                                  # nobody has looked into it yet
  else
    get_backup
  fi

  if [ -n "$MODE" ] || [ -n "$WITH" ] || [ "$YES" -eq 1 ] || [ "$DRY" -eq 1 ]; then choose "${MODE:-recommended}"
  else menu; fi
  switch "$WITH" 1; switch "$WITHOUT" 0
  if [ "$DRY" -eq 1 ]; then plan; exit 0; fi

  sect "what will be installed"
  list="Sentinel itself"
  for line in "${PARTS[@]}"; do name="$(field "$line" 1)"; if wanted "$name"; then list="$list, $name"; fi; done
  log "$list"
  log "to download: about $((BASE_DOWNLOAD + $(sum 3))) MB"
  check_room
  if [ -n "$TTY" ] && ! yes_to "Start?" y; then say "Nothing was installed."; exit 0; fi

  step "system packages" do_packages
  step "the user $OWNER" do_user
  step "the code" do_code
  if [ ! -f "$REPO/pyproject.toml" ] || ! getent passwd "$OWNER" >/dev/null; then
    stop "without the user and the code there is nothing to go on with." \
         "Run the same command again; if it stops here again, the reason is in $LOG"
  fi
  step "data and settings" do_data
  step "Python environment" do_python
  step "home folder and hand-built tools" do_home
  for line in "${PARTS[@]}"; do
    name="$(field "$line" 1)"
    if wanted "$name"; then step "$name" "part_${name//-/_}"; fi
  done
  step "system settings" do_system
  step "groups" do_groups                             # some came with the parts
  chown -R "$OWNER:$OWNER" "$REPO/deploy"
  step "services" do_services
  step "start" do_start
  if [ "$FEEDS" -eq 1 ]; then step "CVE data, IDS rules, templates" do_feeds
  else note "still to do: sudo -u $OWNER $REPO/venv/bin/sentinel feeds --update"; fi
  step "does it work?" do_check

  if [ -n "$A" ] && [ -n "$(ls "$A"/system/network/* 2>/dev/null)" ]; then
    if [ -z "$NETWORK" ] && [ -n "$TTY" ]; then
      say ""
      say "The backup has the networks the old Pi knew. They are only added: the connection in"
      say "use stays as it is."
      if yes_to "Add those that get their address from the router?" y; then NETWORK=wifi; fi
    fi
    if [ -n "$NETWORK" ] && [ "$NETWORK" != no ]; then step "saved networks" do_network
    else note "the saved networks of the old Pi were not put back (again with --network wifi)"; fi
  fi

  finish
}

finish() {
  local ok=0 name
  say ""
  say "========================================================================"
  apt-get clean || true
  if [ -s "$STATE/failed" ]; then
    say "  DONE, BUT NOT EVERYTHING WORKED"
    sort -u "$STATE/failed" | sed 's/^/    - /'
    say "  Run the same command again: it only does what is missing. Details: $LOG"
    ok=1
  else
    say "  DONE. Everything that was chosen is installed."
    rm -rf "$STATE/backup" "$STATE/download" "$STATE/done-unpacked"      # can be fetched again
  fi
  if [ -s "$STATE/notes" ]; then say "  To know:"; awk '!seen[$0]++' "$STATE/notes" | sed 's/^/    - /'; fi
  if grep -qx 'SENTINEL_DASH_LAN_PORT=80' "$REPO/deploy/sentinel.env" 2>/dev/null; then
    name="$(tr 'A-Z' 'a-z' < "$SYS/etc/hostname" 2>/dev/null | tr -cd 'a-z0-9-' || true)"
    say "  The dashboard: http://${name:-raspberrypi}.local on every device in the same network."
  else
    say "  The dashboard: http://127.0.0.1:8000 on the Pi itself. From your computer:"
    say "    ssh -L 8000:127.0.0.1:8000 $OWNER@<address of the Pi>   then http://127.0.0.1:8000"
  fi
  say "  Now restart the Pi: drivers, groups and the other services count from then on."
  say "========================================================================"
  if [ "$REBOOT" -eq 1 ] || { [ -n "$TTY" ] && [ "$ok" -eq 0 ] && yes_to "Restart now?" y; }; then systemctl reboot; fi
  exit "$ok"
}

# Everything above is only read. If the download broke off, nothing of it is run.
main "$@"
