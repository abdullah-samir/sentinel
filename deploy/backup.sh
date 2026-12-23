#!/usr/bin/env bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
#
# FULL BACKUP — one dated archive that rebuilds Sentinel on this Pi or on a fresh one,
# even when GitHub is out of date or gone. deploy/RESTORE.md says how, MANIFEST/REBUILD.txt
# inside the archive the same in short.
#
# What it holds:
#   repo/          sentinel.bundle: every commit of every branch, also those never pushed;
#                  uncommitted.patch and untracked/: work that is in no commit yet.
#   repo-ignored/  all git-ignored files: run history, secrets, settings, state, caches,
#                  esp32/config.h and the built firmware image. Left out: what is rebuilt
#                  anyway (venv/, .pio/, __pycache__/).
#   system/        the Sentinel, tunnel and user units, the sudoers rule, the Wi-Fi driver
#                  blacklist, and the package sources Zeek and Kismet come from.
#   tunnel/        configuration + credentials of both tunnels.
#   pentest-tools/ ~/pentest-tools (hand-built, painful to recreate).
#   tools/         the scanner folders deploy/sentinel.env points at (~/pd-tools, ...).
#   MANIFEST/      what else to install: packages, Python versions, tool paths, file
#                  capabilities, groups, enabled units.
#
# SECURITY: the archive holds secrets, so it is only ever readable by its owner. Nothing
# but file names, counts and sizes is printed, never a value. What is there but could not
# be saved is named again at the end, and the exit status is then 1.
set -euo pipefail
umask 077
export LC_ALL=C                 # what git and tar could not read is found in their messages

usage() {
  cat <<'EOF'
Usage: deploy/backup.sh [--dry-run] [--no-tools] [--no-feeds]

  --dry-run    only list what would be saved: no archive is written, sudo is never used
  --no-tools   leave out the scanner folders deploy/sentinel.env points at (they can be
               downloaded again; MANIFEST/tools.txt names them)
  --no-feeds   leave out the CVE, IDS and template data (`sentinel feeds --update`
               fetches it again)

The archive goes to the home directory of the repository's owner, or to
$SENTINEL_BACKUP_DIR. It contains secrets: copy it off the Pi and keep it safe.
EOF
}

DRY=0; TOOLS=1; FEEDS=1
for arg in "$@"; do
  case "$arg" in
    -n|--dry-run) DRY=1 ;;
    --no-tools)   TOOLS=0 ;;
    --no-feeds)   FEEDS=0 ;;
    -h|--help)    usage; exit 0 ;;
    *) printf 'unknown option: %s\n\n' "$arg" >&2; usage >&2; exit 2 ;;
  esac
done

# --- where everything is -------------------------------------------------------
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"          # getcap is not on a user's PATH
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
OWNER="$(stat -c %U "$REPO")"
# The home of whoever owns the repository, not $HOME: under sudo that is /root, where
# neither the tools nor the tunnel credentials are.
HOME_DIR="$(getent passwd "$OWNER" 2>/dev/null | cut -d: -f6 || true)"
HOME_DIR="${HOME_DIR:-${HOME:-/home/sentinel}}"
SYS="${SENTINEL_BACKUP_SYSROOT:-}"                     # the tests bring their own /etc

HOST="$(hostname -s 2>/dev/null || hostname)"
NAME="sentinel-backup-${HOST}-$(date +%Y%m%d-%H%M)"
OUT_DIR="${SENTINEL_BACKUP_DIR:-$HOME_DIR}"            # default: OUTSIDE the repo
ARCHIVE="${OUT_DIR%/}/${NAME}.tar.gz"
if [ ! -d "$OUT_DIR" ]; then echo "error: no such folder: $OUT_DIR" >&2; exit 2; fi

# Only small things are collected here (/tmp is memory on this Pi). Whatever is big is
# archived from where it is: IN_PLACE lists it, RENAME puts it in the right folder.
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-backup.XXXXXX")"
ROOT="$STAGE/$NAME"
IN_PLACE="$STAGE/in-place.list"
RENAME=()
GAPS=()
declare -A NAMED=()
cleanup() { rm -rf "$STAGE" "$ARCHIVE.partial"; }
trap cleanup EXIT
mkdir -p "$ROOT"/{repo/untracked,repo-ignored,system/{systemd,systemd-user,sudoers.d,modprobe.d,apt},tunnel/{cloudflared,ngrok},MANIFEST}
: > "$IN_PLACE"

log()  { printf '  %s\n' "$*"; }
sect() { printf '\n== %s ==\n' "$*"; }
gap()  { # what   (named once, however often it is met)
  if [ -n "${NAMED[$*]:-}" ]; then return 0; fi
  NAMED[$*]=1; GAPS+=("$*"); log "! NOT SAVED: $*"
}
closed() { [ -d "$1" ] && ! { [ -r "$1" ] && [ -x "$1" ]; }; }   # we may not look into it
closed_gap() { gap "$1 (no permission to open this folder; run this with sudo)"; }
wet()  { [ "$DRY" -eq 0 ]; }

# safe.directory: root may read a repository it does not own. No optional locks: a mere
# status must not write to the index while somebody is working in it.
git_() { GIT_OPTIONAL_LOCKS=0 git -c safe.directory='*' -C "$REPO" "$@"; }

# sudo helper: use -n (never prompt-hang in a defensive script); if a privileged
# read is denied we say so and continue rather than abort the whole backup.
SUDO=""
if wet && [ "$(id -u)" -ne 0 ]; then
  if   sudo -n true 2>/dev/null; then SUDO="sudo -n"          # creds already cached
  elif sudo -v     2>/dev/null; then SUDO="sudo -n"          # prompt once, then cached
  else log "note: no sudo — files only root may read will be skipped"; fi
fi

# Copy a possibly-root-owned file if present; never fail the run.
priv_copy() { # src  destdir   (-f: idempotent even if an earlier copy left dest 0400)
  local src="$1" dst="$2"
  if [ ! -e "$src" ]; then                       # not there, or nobody let us look?
    closed "$(dirname "$src")" || return 0
    if [ -z "$SUDO" ]; then closed_gap "$(dirname "$src")"; return 0; fi
    $SUDO test -e "$src" || return 0
  fi
  if ! wet; then
    if [ -r "$src" ]; then log "+ ${src}"; else log "+ ${src} (needs sudo)"; fi
    return 0
  fi
  if [ -r "$src" ] && cp -af "$src" "$dst/" 2>/dev/null; then log "+ ${src}"; return 0; fi
  if [ -n "$SUDO" ] && $SUDO cp -af "$src" "$dst/" 2>/dev/null; then
    $SUDO chown "$(id -u):$(id -g)" "$dst/$(basename "$src")" 2>/dev/null || true
    log "+ ${src} (via sudo)"; return 0
  fi
  gap "$src (no permission to read it; run this with sudo)"
}
copy_glob() { # destdir  glob...   (dedupes repeated matches within the call)
  local dst="$1"; shift
  local g f key
  local -A seen=()
  for g in "$@"; do
    if closed "${g%/*}"; then closed_gap "${g%/*}"; continue; fi
    for f in $g; do
      [ -e "$f" ] || continue
      key="$(readlink -f "$f" 2>/dev/null || echo "$f")"
      [ -n "${seen[$key]:-}" ] && continue
      seen[$key]=1
      priv_copy "$f" "$dst"
    done
  done
}

# What is listed in IN_PLACE below <path> lands in <new place> of the archive.
lands_in() { # path  new-place
  local pat new
  pat="$(printf '%s' "${1#/}" | sed 's/[][\\.*+?(){}^$|]/\\&/g')"
  new="$(printf '%s' "$NAME/$2" | sed 's/[\\&|]/\\&/g')"
  RENAME+=(--transform "s|^${pat}(/.*)?\$|${new}\\1|x")
}
add_tree() { # path  new-place
  printf '%s\0' "${1#/}" >> "$IN_PLACE"
  lands_in "$1" "$2"
  log "+ $1 ($(du -sh "$1" 2>/dev/null | cut -f1))"
}
count_z() { tr -cd '\0' < "$1" | wc -c; }

# The files that are not in git: new ones, or with --ignored those .gitignore names. Git
# leaves out a folder it may not open and still reports success, so its warnings count.
SKIP='^(venv/|\.pio/|esp32/\.pio/)|(^|/)__pycache__/|\.pyc$|(^|/)\.vuln-[^/]*$|(^|/)sentinel-backup-[^/]*\.tar\.gz'
others() { # what  list  [--ignored]
  local what="$1" list="$2" dir; shift 2
  git_ ls-files --others --exclude-standard -z "$@" > "$list" 2> "$STAGE/git.err" \
    || gap "$what (git could not list them)"
  while IFS= read -r dir; do closed_gap "$REPO/${dir%/}"; done \
    < <(sed -n "s/^warning: could not open directory '\(.*\)': .*/\1/p" "$STAGE/git.err" \
        | grep -Ev "$SKIP")
}

# Name what tar could not save. A file that is gone by now, like the temporary one of a
# save that has finished, is not missing.
tar_gaps() { # what  messages
  local line n=0
  if ! grep -qE ': (Cannot|Read error)' "$2"; then gap "$1: $(head -1 "$2")"; return 0; fi
  while IFS= read -r line; do
    n=$((n + 1))
    if [ "$n" -le 20 ]; then gap "$line"; fi
  done < <(sed -nE 's/^([^ :]*\/)?tar: (.*: (Cannot|Read error).*)/\2/p' "$2" \
           | grep -v ': No such file or directory$')
  if [ "$n" -gt 20 ]; then gap "$((n - 20)) more like these"; fi
}

# ---------------------------------------------------------------------------- #
sect "repository: every commit, also the ones never pushed"
if git_ rev-parse -q --verify HEAD >/dev/null 2>&1; then
  log "+ $(git_ rev-list --count --all) commits, $(git_ rev-list --count --all --not --remotes) of them on no remote"
  if wet && ! { git_ bundle create -q "$ROOT/repo/sentinel.bundle" --all \
                && git_ bundle verify -q "$ROOT/repo/sentinel.bundle"; } >/dev/null 2>&1; then
    rm -f "$ROOT/repo/sentinel.bundle"
    gap "the commit history (git bundle failed)"
  fi
  if ! git_ diff --quiet HEAD; then
    log "+ uncommitted changes to $(git_ diff --name-only HEAD | wc -l) file(s)"
    if wet; then git_ diff --binary HEAD > "$ROOT/repo/uncommitted.patch"; fi
  fi
  # Work in progress in another checkout of this repository is not part of this one.
  while read -r key other; do
    if [ "$key" = worktree ] && [ "$other" != "$REPO" ] && [ -d "$other" ] \
       && [ -n "$(REPO="$other"; git_ status --porcelain 2>/dev/null | head -1)" ]; then
      gap "uncommitted work in $other (commit it, or run its own deploy/backup.sh)"
    fi
  done < <(git_ worktree list --porcelain 2>/dev/null)
else
  gap "the commit history (no git repository in $REPO)"
fi
others "the new files that are not in git yet" "$STAGE/untracked.list"
if [ -s "$STAGE/untracked.list" ]; then
  log "+ $(count_z "$STAGE/untracked.list") new file(s) that are not in git yet"
  if wet && ! { tar -C "$REPO" --null -T "$STAGE/untracked.list" -cf - \
                | tar -C "$ROOT/repo/untracked" -xf -; } 2> "$STAGE/tar.err"; then
    tar_gaps "some of the new files that are not in git yet" "$STAGE/tar.err"
  fi
fi

# ---------------------------------------------------------------------------- #
sect "git-ignored files: run history, secrets, settings, state"
if [ "$FEEDS" -eq 0 ]; then
  SKIP="$SKIP|^data/state/(vuln\.sqlite|suricata-rules/|nuclei-templates|makers\.txt$)"
  log "left out: the CVE, IDS and template data (sentinel feeds --update)"
fi
others "the git-ignored files" "$STAGE/all-ignored.list" --ignored
grep -zEv "$SKIP" "$STAGE/all-ignored.list" > "$STAGE/ignored.list" || true
# Keep the BUILT firmware image (lives under the excluded .pio/ tree) so the ESP
# can be re-flashed without a rebuild.
shopt -s nullglob
for fw in "$REPO"/esp32/.pio/build/*/firmware*.bin; do
  printf '%s\0' "${fw#"$REPO"/}" >> "$STAGE/ignored.list"
done
shopt -u nullglob
n=0
while IFS= read -r -d '' rel; do
  if [ -r "$REPO/$rel" ] || [ -L "$REPO/$rel" ]; then      # a link is saved as a link
    printf '%s\0' "${REPO#/}/$rel" >> "$IN_PLACE"
    n=$((n + 1))
  elif [ -e "$REPO/$rel" ]; then                 # e.g. written by a service run as root
    if wet; then mkdir -p "$ROOT/repo-ignored/$(dirname "$rel")"; fi
    priv_copy "$REPO/$rel" "$ROOT/repo-ignored/$(dirname "$rel")"
  fi
done < "$STAGE/ignored.list"
lands_in "$REPO" repo-ignored
log "+ $n git-ignored file(s)"

# ---------------------------------------------------------------------------- #
sect "system files"
# systemd units (sentinel-* of every kind, plus the cloudflared unit)
copy_glob "$ROOT/system/systemd" \
  "$SYS/etc/systemd/system/sentinel-*.service" \
  "$SYS/etc/systemd/system/sentinel-*.socket" \
  "$SYS/etc/systemd/system/sentinel-*.timer" \
  "$SYS/etc/systemd/system/cloudflared.service"
copy_glob "$ROOT/system/systemd-user" "$HOME_DIR/.config/systemd/user/*.service" \
  "$HOME_DIR/.config/systemd/user/*.timer"
# scoped sudoers + rtl8188 modprobe blacklist
priv_copy "$SYS/etc/sudoers.d/sentinel-wifi" "$ROOT/system/sudoers.d"
copy_glob "$ROOT/system/modprobe.d" "$SYS/etc/modprobe.d/*rtl8188*" "$SYS/etc/modprobe.d/*8188*"
# where Zeek and Kismet are installed from: Debian does not carry them
copy_glob "$ROOT/system/apt" "$SYS/etc/apt/sources.list.d/*.list" \
  "$SYS/etc/apt/sources.list.d/*.sources" "$SYS/etc/apt/keyrings/*"

sect "tunnels (config + credentials — filenames only are shown)"
# cloudflared: parse the live config for the exact credentials-file + grab cert.
CF_ETC="$SYS/etc/cloudflared/config.yml"
CF_HOME="$HOME_DIR/.cloudflared/config.yml"
priv_copy "$CF_ETC"  "$ROOT/tunnel/cloudflared"   # lands as config.yml
[ -e "$CF_ETC" ] && [ -e "$ROOT/tunnel/cloudflared/config.yml" ] \
  && mv "$ROOT/tunnel/cloudflared/config.yml" "$ROOT/tunnel/cloudflared/etc-config.yml"
priv_copy "$CF_HOME" "$ROOT/tunnel/cloudflared"
[ -e "$CF_HOME" ] && [ -e "$ROOT/tunnel/cloudflared/config.yml" ] \
  && mv "$ROOT/tunnel/cloudflared/config.yml" "$ROOT/tunnel/cloudflared/home-config.yml"
# the credentials JSON named inside whichever config exists (grounded, not a glob)
CREDS=""
for cfg in "$CF_ETC" "$CF_HOME"; do
  if [ -r "$cfg" ]; then
    c="$(awk -F': *' '/^[[:space:]]*credentials-file:/{print $2; exit}' "$cfg" 2>/dev/null || true)"
    [ -n "$c" ] && CREDS="$c" && break
  fi
done
# plus any tunnel-credential JSON in ~/.cloudflared and the origin cert
copy_glob "$ROOT/tunnel/cloudflared" "$CREDS" "$HOME_DIR/.cloudflared/*.json" \
  "$HOME_DIR/.cloudflared/cert.pem"
# ngrok: the agent config (holds the authtoken)
copy_glob "$ROOT/tunnel/ngrok" "$HOME_DIR/.config/ngrok/ngrok.yml" "$HOME_DIR/.ngrok2/ngrok.yml"

# ---------------------------------------------------------------------------- #
sect "tools"
if [ -d "$HOME_DIR/pentest-tools" ]; then
  add_tree "$HOME_DIR/pentest-tools" pentest-tools
fi
# The *_PATH settings, and nothing else of that file: other lines can hold secrets.
tool_settings() {
  sed -nE "s/^[[:space:]]*(export[[:space:]]+)?(SENTINEL_[A-Z0-9_]+_PATH)[[:space:]]*=[[:space:]]*[\"']?([^\"']*)[\"']?[[:space:]]*\$/\2 \3/p" \
    "$REPO/deploy/sentinel.env" 2>/dev/null || true
}
declare -A TAKEN=([pentest-tools]=1)
while read -r setting path; do
  case "$path" in
    "$REPO"/*)     continue ;;                    # in the repository, saved above
    "$HOME_DIR"/*) ;;
    *)             continue ;;                    # a package: MANIFEST/tools.txt names it
  esac
  rel="${path#"$HOME_DIR"/}"
  # ~/pd-tools/nuclei stands for all of ~/pd-tools. A file in a hidden folder such as
  # ~/.local/bin stands for itself: those folders hold much that is not ours.
  item="${rel%%/*}"
  case "$item" in .*) item="$rel" ;; esac
  if [ -n "${TAKEN[$item]:-}" ]; then continue; fi
  TAKEN[$item]=1
  if [ ! -e "$HOME_DIR/$item" ]; then
    log "note: $setting points at $path, which does not exist"
  elif [ "$TOOLS" -eq 1 ]; then
    add_tree "$HOME_DIR/$item" "tools/$item"
  else
    log "left out: $HOME_DIR/$item"
  fi
done < <(tool_settings)

# ---------------------------------------------------------------------------- #
manifests() {
  local M="$ROOT/MANIFEST" p b setting path
  {
    echo "# Sentinel backup manifest"
    echo "generated: $(date -Is)"
    echo "host:      $(hostname -f 2>/dev/null || hostname)"
    echo "archive:   ${NAME}.tar.gz"
    echo "home:      $HOME_DIR"
    echo "groups:    $(id -nG "$OWNER" 2>/dev/null || true)"
  } > "$M/SUMMARY.txt"
  {
    echo "# git remote / branch / commit — restore with: git checkout <SHA>"
    git_ remote -v 2>/dev/null || true
    echo "branch: $(git_ rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
    echo "commit: $(git_ rev-parse HEAD 2>/dev/null || echo '?')"
    echo "describe: $(git_ describe --always --dirty 2>/dev/null || echo '?')"
    echo "status (uncommitted at backup time):"
    git_ status --porcelain 2>/dev/null || true
  } > "$M/git-remote.txt"
  git_ rev-parse HEAD > "$M/commit.txt" 2>/dev/null || echo "unknown" > "$M/commit.txt"
  # venv pip freeze (exact Python deps)
  if [ -x "$REPO/venv/bin/pip" ]; then
    "$REPO/venv/bin/pip" freeze > "$M/pip-freeze.txt" 2>/dev/null || true
  else
    echo "venv/bin/pip not found" > "$M/pip-freeze.txt"
  fi
  # apt: the key deps (best-effort) + the full selection list (source of truth)
  {
    echo "# key packages (package, version, status)"
    for p in nmap tshark aircrack-ng iw rfkill network-manager dkms build-essential \
             python3-venv git linux-headers-rpi-v8 suricata suricata-update kismet \
             ieee-data python3-spidev python3-gpiozero python3-lgpio; do
      dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' "$p" 2>/dev/null || echo "$p	MISSING"
    done
    dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' 'zeek-*' 2>/dev/null || true
    echo
    echo "# kernel header packages present:"
    dpkg -l 'linux-headers*' '*kernel-headers*' 2>/dev/null | awk '/^ii/{print $2"\t"$3}' || true
    echo
    echo "# manual (non-apt) binaries:"
    for b in cloudflared ngrok; do
      if command -v "$b" >/dev/null 2>&1; then echo "$b	$(command -v "$b")"; fi
    done
  } > "$M/apt-selections.txt"
  dpkg --get-selections > "$M/dpkg-selections.txt" 2>/dev/null || true
  {
    echo "# the tool paths in deploy/sentinel.env, and where each comes from"
    while read -r setting path; do
      if   [ ! -e "$path" ]; then echo "$setting	$path	(does not exist)"
      elif [ "${path#"$HOME_DIR"/}" != "$path" ]; then echo "$setting	$path	tools/ in this archive, or download it again"
      else echo "$setting	$path	package $(dpkg -S "$path" 2>/dev/null | cut -d: -f1 | head -1)"; fi
    done < <(tool_settings)
  } > "$M/tools.txt"
  {
    echo "# file capabilities that let the sensors capture without root; run as root:"
    getcap -r /usr/bin /usr/sbin /usr/local /opt 2>/dev/null \
      | awk '/cap_net_raw/{print "setcap " $2 " " $1}' || true
  } > "$M/file-capabilities.txt"
  uname -a > "$M/uname.txt" 2>/dev/null || true
  cat /etc/os-release > "$M/os-release.txt" 2>/dev/null || true
  lsusb > "$M/lsusb.txt" 2>/dev/null || echo "lsusb unavailable" > "$M/lsusb.txt"
  {
    echo "# enabled/disabled Sentinel + tunnel units at backup time"
    systemctl list-unit-files 'sentinel-*' 'cloudflared*' 2>/dev/null || true
  } > "$M/enabled-units.txt"
  cat > "$M/REBUILD.txt" <<'EOF'
How to rebuild Sentinel from this archive, in short. deploy/RESTORE.md, which is in the
code (step 1), says more. A = the extracted archive folder.

1. The code, with every commit (no network, and also what was never pushed to GitHub):
     git clone "$A/repo/sentinel.bundle" /home/sentinel/sentinel
     cd /home/sentinel/sentinel && git checkout "$(cat "$A/MANIFEST/commit.txt")"
     [ -s "$A/repo/uncommitted.patch" ] && git apply "$A/repo/uncommitted.patch"
     cp -a "$A/repo/untracked/." .
     git remote set-url origin <the address in MANIFEST/git-remote.txt>
2. The package sources of Zeek and Kismet, then the packages in MANIFEST/apt-selections.txt:
     sudo cp "$A"/system/apt/*.asc /etc/apt/keyrings/
     sudo cp "$A"/system/apt/{security-zeek,kismet}.list /etc/apt/sources.list.d/
     sudo apt update
   The kernel headers of a Raspberry Pi 4 (64 bit) are in linux-headers-rpi-v8.
3. The groups in MANIFEST/SUMMARY.txt:  sudo usermod -aG <group,group,...> sentinel
4. The scanners deploy/sentinel.env points at: copy the content of $A/tools/ back to the home
   directory. When it is missing, see MANIFEST/tools.txt for what to download.
5. The commands in MANIFEST/file-capabilities.txt, as root. Without them Zeek, Suricata
   and Kismet report that they may not capture.
6. Fresh CVE, IDS and template data:  sentinel feeds --update
7. The units in $A/system/systemd-user go to ~/.config/systemd/user/.
8. Check:  sentinel modules   (every module says what it is missing)
EOF
}

sect "manifests: packages, Python versions, tool paths, capabilities, groups, units"
if wet; then manifests; log "+ MANIFEST/ ($(find "$ROOT/MANIFEST" -type f | wc -l) files)"; fi

# ---------------------------------------------------------------------------- #
size_kb="$( (cd / && { du -skc --files0-from="$IN_PLACE" 2>/dev/null || true; }) | tail -1 | cut -f1)"
size_kb="${size_kb:-0}"
size() { awk -v kb="$1" 'BEGIN{ if (kb >= 1048576) printf "%.1f GB", kb/1048576; else printf "%.0f MB", kb/1024 }'; }

if ! wet; then
  sect "dry run"
  log "about $(size "$size_kb") before compression, to $ARCHIVE"
  log "nothing was written"
  exit 0
fi

sect "packaging"
size_kb=$((size_kb + $(du -sk "$ROOT" | cut -f1)))
free_kb="$(df -Pk "$OUT_DIR" | awk 'NR==2{print $4}')"
if [ "$free_kb" -lt "$size_kb" ]; then
  echo "error: $(size "$size_kb") to save, $(size "$free_kb") free in $OUT_DIR" >&2
  echo "       try --no-tools or --no-feeds, or point SENTINEL_BACKUP_DIR elsewhere" >&2
  exit 1
fi
# tar: 1 = a file changed while it was read (a log, on a running system) and was saved as
# far as it went; 2 = something could not be read at all, or the archive not be written.
rc=0
tar -czf "$ARCHIVE.partial" "${RENAME[@]}" -C "$STAGE" "$NAME" \
    -C / --null -T "$IN_PLACE" 2> "$STAGE/tar.err" || rc=$?
if ! tar -tzf "$ARCHIVE.partial" > "$STAGE/contents.list" 2>/dev/null; then
  echo "error: the archive could not be written:" >&2
  tail -3 "$STAGE/tar.err" >&2
  exit 1
fi
if [ "$rc" -gt 1 ]; then tar_gaps "something that tar did not name" "$STAGE/tar.err"; fi
chmod 600 "$ARCHIVE.partial"
if [ "$(id -u)" -eq 0 ]; then chown "$OWNER" "$ARCHIVE.partial"; fi     # or they cannot fetch it
mv "$ARCHIVE.partial" "$ARCHIVE"
log "read back: $(grep -vc '/$' "$STAGE/contents.list") files"

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
VERDICT="COMPLETE"
if [ "${#GAPS[@]}" -gt 0 ]; then VERDICT="WRITTEN, BUT NOT COMPLETE"; fi
cat <<EOF

========================================================================
  BACKUP $VERDICT
  archive : $ARCHIVE
  size    : $(du -h "$ARCHIVE" | cut -f1)   (perms: $(stat -c '%a' "$ARCHIVE" 2>/dev/null))
========================================================================
EOF
if [ "${#GAPS[@]}" -gt 0 ]; then
  echo "  Not in it:"
  printf '    - %s\n' "${GAPS[@]}"
  echo
fi
cat <<EOF
  This archive contains SECRETS. Copy it OFF the Pi and store it securely.
  From a laptop on the same LAN, run:

    scp ${OWNER}@${LAN_IP:-<pi-lan-ip>}:$ARCHIVE .

  Restore: MANIFEST/REBUILD.txt in the archive; deploy/RESTORE.md says more
========================================================================
EOF
[ "${#GAPS[@]}" -eq 0 ]
