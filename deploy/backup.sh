#!/usr/bin/env bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
#
# BACKUP — one dated archive that rebuilds Sentinel on this Pi or on a fresh one, even when
# GitHub is out of date or gone. deploy/install.sh puts it back; deploy/RESTORE.md says how,
# MANIFEST/REBUILD.txt inside the archive the same in short.
#
# Two sizes: the full one, and --small, which leaves out everything install.sh downloads
# again, what the radio features noted by themselves, and the plan of the home. The small
# one is what deploy/publish-backup.sh uploads, where everybody can read it.
#
# What it holds:
#   repo/          sentinel.bundle: every commit of every branch, also those never pushed
#                  (with --this-branch only of the one that is checked out);
#                  uncommitted.patch and untracked/: work that is in no commit yet.
#   repo-ignored/  all git-ignored files: run history, secrets, settings, state, caches,
#                  esp32/config.h and the built firmware image. Left out: what is rebuilt
#                  anyway (venv/, .pio/, __pycache__/).
#   system/        the Sentinel, tunnel and user units, the sudoers rule, the Wi-Fi driver
#                  blacklist, the package sources with their keys, the settings in /etc that
#                  come with no package (udev, sysctl, language, time zone, ...), the boot
#                  settings, the saved networks, cron, the source of self-built drivers, and
#                  the commands in /usr/local/bin that no package has.
#   home/          the owner's shell and git settings, and who may log in with a key.
#   tunnel/        configuration + credentials of both tunnels.
#   pentest-tools/ ~/pentest-tools (hand-built, painful to recreate).
#   tools/         the scanner folders deploy/sentinel.env points at (~/pd-tools, ...).
#   MANIFEST/      what else to install: packages, exact versions, tool paths, file
#                  capabilities, groups, the state of every unit; and install.sh itself.
#
# Never in it: private SSH keys, git credentials, the Claude sign-in. SQLite files are copied
# by SQLite itself, so they are whole even while a service writes to them.
#
# SECURITY: the archive holds secrets, so it is only ever readable by its owner. Nothing
# but file names, counts and sizes is printed, never a value. What is there but could not
# be saved is named again at the end, and the exit status is then 1.
set -euo pipefail
umask 077
export LC_ALL=C                 # what git and tar could not read is found in their messages

usage() {
  cat <<'EOF'
Usage: deploy/backup.sh [--small] [--this-branch] [--dry-run] [--no-tools] [--no-feeds]

  --small      only what cannot be downloaded again, packed tighter (.tar.zst). Leaves out
               what --no-tools and --no-feeds do, the leftovers of compiling, exported
               assistant sessions, what the radio features noted by themselves, and the plan of
               the home. deploy/install.sh downloads the rest
  --this-branch
               only the commits of the branch that is checked out: for a backup that others can
               read, when another branch holds something that they should not
  --dry-run    only list what would be saved: no archive is written, sudo is never used
  --no-tools   leave out the scanner folders deploy/sentinel.env points at (they can be
               downloaded again; MANIFEST/tools.txt names them)
  --no-feeds   leave out the CVE, IDS and template data (`sentinel feeds --update`
               fetches it again)

The archive goes to the home directory of the repository's owner, or to
$SENTINEL_BACKUP_DIR. It contains secrets: copy it off the Pi and keep it safe.
EOF
}

DRY=0; TOOLS=1; FEEDS=1; SMALL=0; REFS=(--all)
for arg in "$@"; do
  case "$arg" in
    -n|--dry-run) DRY=1 ;;
    --small)      SMALL=1; TOOLS=0; FEEDS=0 ;;
    --this-branch) REFS=(HEAD) ;;
    --no-tools)   TOOLS=0 ;;
    --no-feeds)   FEEDS=0 ;;
    -h|--help)    usage; exit 0 ;;
    *) printf 'unknown option: %s\n\n' "$arg" >&2; usage >&2; exit 2 ;;
  esac
done

# --- where everything is -------------------------------------------------------
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"          # getcap is not on a user's PATH
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "${SENTINEL_BACKUP_REPO:-$SCRIPT_DIR/..}" && pwd)"      # or another one than ours
OWNER="$(stat -c %U "$REPO")"
# The home of whoever owns the repository, not $HOME: under sudo that is /root, where
# neither the tools nor the tunnel credentials are.
HOME_DIR="$(getent passwd "$OWNER" 2>/dev/null | cut -d: -f6 || true)"
HOME_DIR="${HOME_DIR:-${HOME:-/home/sentinel}}"
SYS="${SENTINEL_BACKUP_SYSROOT:-}"                     # the tests bring their own /etc

HOST="$(hostname -s 2>/dev/null || hostname)"
NAME="sentinel-backup-${HOST}-$(date +%Y%m%d-%H%M)"
OUT_DIR="${SENTINEL_BACKUP_DIR:-$HOME_DIR}"            # default: OUTSIDE the repo
KIND=tar.gz
if [ "$SMALL" -eq 1 ]; then NAME="$NAME-small"; KIND=tar.zst; fi
ARCHIVE="${OUT_DIR%/}/${NAME}.${KIND}"
if [ ! -d "$OUT_DIR" ]; then echo "error: no such folder: $OUT_DIR" >&2; exit 2; fi
if [ "$SMALL" -eq 1 ] && ! command -v zstd >/dev/null; then
  echo "error: --small needs zstd (sudo apt install zstd)" >&2; exit 2
fi

# Only small things are collected here (/tmp is memory on this Pi). Whatever is big is
# archived from where it is: IN_PLACE lists it, RENAME puts it in the right folder.
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-backup.XXXXXX")"
ROOT="$STAGE/$NAME"
IN_PLACE="$STAGE/in-place.list"
# Copies of databases can be big, and the owner has to write them: they go next to the archive.
WORK="${ARCHIVE%/*}/.$NAME.work"
RENAME=(); EXCLUDE=(); GAPS=(); LEFT=()
declare -A NAMED=()
cleanup() { rm -rf "$STAGE" "$WORK" "$ARCHIVE.partial"; }
trap cleanup EXIT
mkdir -p "$ROOT"/{repo/untracked,repo-ignored,home,MANIFEST} "$ROOT"/tunnel/{cloudflared,ngrok} \
  "$ROOT"/system/{systemd,systemd-user,sudoers.d,modprobe.d,apt,etc,boot,cron,dkms,local-bin} \
  "$ROOT"/system/network/{system-connections,netplan}
: > "$IN_PLACE"

log()  { printf '  %s\n' "$*"; }
sect() { printf '\n== %s ==\n' "$*"; }
gap()  { # what   (named once, however often it is met)
  if [ -n "${NAMED[$*]:-}" ]; then return 0; fi
  NAMED[$*]=1; GAPS+=("$*"); log "! NOT SAVED: $*"
}
left() { LEFT+=("$*"); log "left out: $*"; }                     # on purpose, so not a gap
closed() { [ -d "$1" ] && ! { [ -r "$1" ] && [ -x "$1" ]; }; }   # we may not look into it
closed_gap() { gap "$1 (no permission to open this folder; run this with sudo)"; }
wet()  { [ "$DRY" -eq 0 ]; }

# safe.directory: root may read a repository it does not own. No optional locks: a mere
# status must not write to the index while somebody is working in it.
git_() { GIT_OPTIONAL_LOCKS=0 git -c safe.directory='*' -C "$REPO" "$@"; }

# For what would leave files behind that the owner may then not write.
as_owner() { if [ "$(id -u)" -eq 0 ]; then runuser -u "$OWNER" -- "$@"; else "$@"; fi; }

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

# The files of a folder whose very names are private (a saved network is named after
# itself): only how many there are is said.
copy_quietly() { # what  folder  destdir
  local f n=0 bad=0
  if closed "$2" && [ -z "$SUDO" ]; then closed_gap "$2"; return 0; fi
  while IFS= read -r -d '' f; do
    n=$((n + 1))
    if ! wet; then continue; fi
    if [ -r "$f" ] && cp -f "$f" "$3/" 2>/dev/null; then continue; fi
    if [ -n "$SUDO" ] && $SUDO cp -f "$f" "$3/" 2>/dev/null \
       && $SUDO chown "$(id -u):$(id -g)" "$3/$(basename "$f")"; then continue; fi
    bad=$((bad + 1))
  done < <($SUDO find "$2" -maxdepth 1 -type f -print0 2>/dev/null)
  if [ "$n" -gt "$bad" ]; then log "+ $2: $((n - bad)) $1"; fi
  if [ "$bad" -gt 0 ]; then gap "$bad $1 in $2 (no permission to read; run this with sudo)"; fi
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
without() { # path  pattern   (what is below path; a * also stands for folders)
  EXCLUDE+=(--exclude "$(printf '%s' "${1#/}" | sed 's/[][\\*?]/\\&/g')/$2")
}
count_z() { tr -cd '\0' < "$1" | wc -c; }

# The files that are not in git: new ones, or with --ignored those .gitignore names. Git
# leaves out a folder it may not open and still reports success, so its warnings count.
TOKEN='(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50}|sk-ant-[A-Za-z0-9_-]{20})'
SKIP='^(venv/|\.pio/|esp32/\.pio/)|(^|/)__pycache__/|\.pyc$|(^|/)\.vuln-[^/]*$|(^|/)\.?sentinel-backup-[^/]*\.(tar\.(gz|zst)|work/)'
others() { # what  list  [--ignored]
  local what="$1" list="$2" dir; shift 2
  git_ ls-files --others --exclude-standard -z "$@" > "$list" 2> "$STAGE/git.err" \
    || gap "$what (git could not list them)"
  while IFS= read -r dir; do closed_gap "$REPO/${dir%/}"; done \
    < <(sed -n "s/^warning: could not open directory '\(.*\)': .*/\1/p" "$STAGE/git.err" \
        | grep -Ev "$SKIP")
}

# A small backup is made to be uploaded to GitHub. The files with a token of GitHub or Claude
# in them are taken out of the list.
no_tokens() { # list
  if [ "$SMALL" -eq 0 ]; then return 0; fi
  { grep -zv '^esp32/' "$1" || true; } \
    | (cd "$REPO" && xargs -0 -r grep -lZE "$TOKEN" 2>/dev/null) > "$STAGE/token.list" || true
  if [ ! -s "$STAGE/token.list" ]; then return 0; fi
  while IFS= read -r -d '' rel; do left "$REPO/$rel (there is a GitHub token in it)"; done \
    < "$STAGE/token.list"
  grep -zvxFf <(tr '\0' '\n' < "$STAGE/token.list") "$1" > "$STAGE/rest.list" || true
  mv "$STAGE/rest.list" "$1"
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
  if [ "${REFS[0]}" = HEAD ]; then
    this="$(git_ symbolic-ref -q --short HEAD || true)"
    if [ -n "$this" ]; then REFS=(HEAD "refs/heads/$this"); fi
    left "the other branches (--this-branch)"
  fi
  log "+ $(git_ rev-list --count "${REFS[@]}") commits, $(git_ rev-list --count "${REFS[@]}" --not --remotes) of them on no remote"
  if wet && ! { git_ bundle create -q "$ROOT/repo/sentinel.bundle" "${REFS[@]}" \
                && git_ bundle verify -q "$ROOT/repo/sentinel.bundle"; } >/dev/null 2>&1; then
    rm -f "$ROOT/repo/sentinel.bundle"
    gap "the commit history (git bundle failed)"
  fi
  if ! git_ diff --quiet HEAD; then
    if [ "$SMALL" -eq 1 ] && grep -qE "$TOKEN" <(git_ diff HEAD -- . ':(exclude)esp32'); then
      gap "the uncommitted changes (there is a GitHub token in them: take it out)"
    else
      log "+ uncommitted changes to $(git_ diff --name-only HEAD | wc -l) file(s)"
      if wet; then git_ diff --binary HEAD > "$ROOT/repo/uncommitted.patch"; fi
    fi
  fi
  # Work in progress in another checkout of this repository is not part of this one.
  while read -r key other; do
    if [ "$key" = worktree ] && [ "$other" != "$REPO" ] && [ -d "$other" ] \
       && [ -n "$(GIT_OPTIONAL_LOCKS=0 git -c safe.directory='*' -C "$other" \
                  status --porcelain 2>/dev/null | head -1)" ]; then
      if [ "$SMALL" -eq 1 ]; then left "uncommitted work in $other"
      else gap "uncommitted work in $other (commit it, or run its own deploy/backup.sh)"; fi
    fi
  done < <(git_ worktree list --porcelain 2>/dev/null)
else
  gap "the commit history (no git repository in $REPO)"
fi
others "the new files that are not in git yet" "$STAGE/untracked.list"
no_tokens "$STAGE/untracked.list"
if [ -s "$STAGE/untracked.list" ]; then
  log "+ $(count_z "$STAGE/untracked.list") new file(s) that are not in git yet"
  if wet && ! { tar -C "$REPO" --null -T "$STAGE/untracked.list" -cf - \
                | tar -C "$ROOT/repo/untracked" -xf -; } 2> "$STAGE/tar.err"; then
    tar_gaps "some of the new files that are not in git yet" "$STAGE/tar.err"
  fi
fi

# ---------------------------------------------------------------------------- #
sect "git-ignored files: run history, secrets, settings, state"
SKIP="$SKIP|^data/state/wifi_choice\.json\$"          # which networks are in reach right now
if [ "$FEEDS" -eq 0 ]; then
  SKIP="$SKIP|^data/state/(vuln\.sqlite|suricata-rules/|nuclei-templates|makers\.txt$|updates/)"
  left "the CVE, IDS and template data (sentinel feeds --update downloads it)"
fi
if [ "$SMALL" -eq 1 ]; then
  SKIP="$SKIP|^\.pytest_cache/|^[^/]*\.egg-info/|^[0-9]{4}(-[0-9]{2}){2}-[^/]*\.txt\$"
  left "exported assistant sessions, and what tests and pip leave behind"
  # A list that could not be read any more is kept beside the new one, and the one before the last
  # change as well: both are for this box only.
  SKIP="$SKIP|^data/state/(.*/)?[^/]*(\.damaged(-[^/]*)?|\.last\.json)\$"
fi
others "the git-ignored files" "$STAGE/all-ignored.list" --ignored
# -wal and -shm belong to a database in use: the copy of it has what is in them.
SKIP="$SKIP|\.(sqlite3?|db3?|kismet)-(wal|shm|journal)\$"
# A recording of the air is for the owner's own look at it, and big: it stays on the box.
SKIP="$SKIP|^data/state/radio/air/recordings/"
if [ -e "$REPO/data/state/radio/air/recordings" ]; then
  left "the recordings of the live picture"
fi
grep -zEv "$SKIP" "$STAGE/all-ignored.list" > "$STAGE/ignored.list" || true
# Of the radio features a small backup has what a person made. What the box noted by itself it
# learns again. This names what stays, so a new file is left out until somebody adds it here.
# Two things that a person made must NOT be named here, because everybody can read this backup:
# the plan of the home (floor-plan.json), and the walks through its rooms (walks/).
if [ "$SMALL" -eq 1 ]; then
  mv "$STAGE/ignored.list" "$STAGE/both.list"
  { grep -zEv '^data/state/(radio|esp_link)/' "$STAGE/both.list" || true
    grep -zE '^data/state/radio/(settings\.json$|places\.json$|rooms\.json$|air/)' "$STAGE/both.list" || true
    grep -zE '^data/state/radio/motion-(watch|teach|place|records|stands|more)\.json$' "$STAGE/both.list" || true
    # The extra ears of the radar: without their keys each one would have to be set up again.
    grep -zE '^data/state/radio/outposts\.json$' "$STAGE/both.list" || true
  } > "$STAGE/ignored.list"
  if [ -e "$REPO/data/state/radio" ]; then
    left "what the radio features noted by themselves (new devices, attacks, walks, hours, the radar's days)"
  fi
  if [ -e "$REPO/data/state/radio/floor-plan.json" ] || [ -e "$REPO/data/state/radio/walks" ]; then
    left "the plan of the home, and the walks through its rooms (a full backup has them)"
  fi
  if [ -e "$REPO/data/state/radio/radar/saved" ]; then
    left "the records you saved of the radar (a full backup has them)"
  fi
  if [ -e "$REPO/data/state/esp_link" ]; then left "the raw lines of the sensor board"; fi
  # Of the Tripwire as well: what was switched, and who may do what. The cases tell what the
  # devices of a home did.
  mv "$STAGE/ignored.list" "$STAGE/both.list"
  { grep -zEv '^data/state/tripwire/' "$STAGE/both.list" || true
    grep -zE '^data/state/tripwire/settings\.json$' "$STAGE/both.list" || true
  } > "$STAGE/ignored.list"
  if [ -e "$REPO/data/state/tripwire" ]; then left "the cases of the Tripwire"; fi
fi
no_tokens "$STAGE/ignored.list"
# Keep the BUILT firmware image (lives under the excluded .pio/ tree) so the ESP
# can be re-flashed without a rebuild.
shopt -s nullglob
for fw in "$REPO"/esp32/.pio/build/*/firmware*.bin; do
  printf '%s\0' "${fw#"$REPO"/}" >> "$STAGE/ignored.list"
done
shopt -u nullglob
# A database that a service may be writing to is copied by SQLite: a plain copy could hold
# half a change. As its owner: root would leave files that the service may not write to.
is_sqlite() { [ "$(head -c 15 "$1" 2>/dev/null | tr -d '\0')" = "SQLite format 3" ]; }
save_database() { # relative-path
  local to="$WORK/$NAME/repo-ignored/$1"
  as_owner mkdir -p "$(dirname "$to")" 2>/dev/null \
    && as_owner python3 -I - "$REPO/$1" "$to" 2>/dev/null <<'PY'
import sqlite3, sys, urllib.parse
source = sqlite3.connect(f"file:{urllib.parse.quote(sys.argv[1])}?mode=ro", uri=True, timeout=30)
copy = sqlite3.connect(sys.argv[2])
source.backup(copy)
copy.execute("PRAGMA journal_mode=DELETE")
copy.close()
PY
}
if wet; then
  mkdir -p "$WORK/$NAME"
  if [ "$(id -u)" -eq 0 ]; then chown -R "$OWNER" "$WORK"; fi
fi
n=0
while IFS= read -r -d '' rel; do
  case "$rel" in
    *.sqlite|*.sqlite3|*.db|*.db3|*.kismet)
      if wet && [ -r "$REPO/$rel" ] && [ ! -L "$REPO/$rel" ] && is_sqlite "$REPO/$rel"; then
        if save_database "$rel"; then n=$((n + 1)); continue; fi
        rm -f "$WORK/$NAME/repo-ignored/$rel"
        gap "a sure copy of $REPO/$rel (SQLite could not make one: the file was saved as it is)"
      fi ;;
  esac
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
# systemd units (sentinel-* of every kind, plus those of cloudflared)
copy_glob "$ROOT/system/systemd" \
  "$SYS/etc/systemd/system/sentinel-*.service" \
  "$SYS/etc/systemd/system/sentinel-*.socket" \
  "$SYS/etc/systemd/system/sentinel-*.timer" \
  "$SYS/etc/systemd/system/cloudflared*.service" \
  "$SYS/etc/systemd/system/cloudflared*.timer"
copy_glob "$ROOT/system/systemd-user" "$HOME_DIR/.config/systemd/user/*.service" \
  "$HOME_DIR/.config/systemd/user/*.timer"
# scoped sudoers + rtl8188 modprobe blacklist
priv_copy "$SYS/etc/sudoers.d/sentinel-wifi" "$ROOT/system/sudoers.d"
copy_glob "$ROOT/system/modprobe.d" "$SYS/etc/modprobe.d/*rtl8188*" "$SYS/etc/modprobe.d/*8188*"
# where Zeek and Kismet are installed from: Debian does not carry them
copy_glob "$ROOT/system/apt" "$SYS/etc/apt/sources.list.d/*.list" \
  "$SYS/etc/apt/sources.list.d/*.sources" "$SYS/etc/apt/keyrings/*"
while IFS= read -r key; do priv_copy "$SYS$key" "$ROOT/system/apt"; done \
  < <(sed -nE 's/^deb .*signed-by=([^] ,]+).*/\1/p' "$SYS"/etc/apt/sources.list.d/*.list \
        2>/dev/null | grep -v '^/etc/apt/keyrings/' | sort -u)

sect "settings in /etc that no package brought, or that were changed"
etc_copy() { # path below /etc
  local to; to="$ROOT/system/etc/$(dirname "$1")"
  if [ -e "$SYS/etc/$1" ] || closed "$(dirname "$SYS/etc/$1")"; then
    mkdir -p "$to"
    priv_copy "$SYS/etc/$1" "$to"
  fi
}
# default/locale is only a link to locale.conf on Debian 13
for f in hostname hosts timezone locale.gen locale.conf default/locale default/keyboard; do
  etc_copy "$f"
done
extra=(); dropins=()                              # those are what "systemctl edit" writes
for d in "$SYS"/etc/systemd/system/*.d; do
  if [ -d "$d" ]; then dropins+=("${d#"$SYS/etc/"}"); fi
done
for d in udev/rules.d modprobe.d modules-load.d sysctl.d systemd/network tmpfiles.d cron.d \
         NetworkManager/conf.d NetworkManager/dispatcher.d polkit-1/rules.d \
         security/limits.d apt/apt.conf.d apt/preferences.d sudoers.d "${dropins[@]}"; do
  if closed "$SYS/etc/$d" && [ -z "$SUDO" ]; then closed_gap "$SYS/etc/$d"; continue; fi
  while IFS= read -r -d '' f; do extra+=("$f"); done \
    < <($SUDO find "$SYS/etc/$d" -maxdepth 1 \( -type f -o -type l \) -print0 2>/dev/null | sort -z)
done
if [ "${#extra[@]}" -gt 0 ]; then
  dpkg -S "${extra[@]#"$SYS"}" 2>/dev/null | sed 's/^[^/]*: //' > "$STAGE/packaged.list" || true
  for f in "${extra[@]}"; do
    case "$f" in */modprobe.d/*8188*|*/sudoers.d/sentinel-wifi) continue ;; esac       # above
    if ! grep -qxF "${f#"$SYS"}" "$STAGE/packaged.list"; then etc_copy "${f#"$SYS/etc/"}"; fi
  done
fi
# What a package brought and somebody changed. To read: install.sh does not put it back.
while IFS= read -r f; do
  printf '%s\n' "$f" >> "$ROOT/MANIFEST/changed-settings.txt"
  etc_copy "${f#/etc/}"
done < <({ dpkg-query -W -f='${Conffiles}\n' 2>/dev/null || true; } \
         | awk -v s="$SYS" 'NF == 2 && $1 ~ "^/etc/" {print $2 "  " s $1}' \
         | { $SUDO md5sum -c 2>/dev/null || true; } \
         | sed -n 's/: FAILED$//p' | while IFS= read -r f; do printf '%s\n' "${f#"$SYS"}"; done)

sect "boot settings, saved networks, cron, and drivers and commands without a package"
copy_glob "$ROOT/system/boot" "$SYS/boot/firmware/config.txt" "$SYS/boot/firmware/cmdline.txt"
copy_quietly "saved network(s)" "$SYS/etc/NetworkManager/system-connections" \
  "$ROOT/system/network/system-connections"
copy_quietly "saved network(s)" "$SYS/etc/netplan" "$ROOT/system/network/netplan"
if wet; then
  as_owner crontab -l > "$ROOT/system/cron/owner" 2>/dev/null || rm -f "$ROOT/system/cron/owner"
  if [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; then
    $SUDO crontab -l > "$ROOT/system/cron/root" 2>/dev/null || rm -f "$ROOT/system/cron/root"
  elif [ -d "$SYS/var/spool/cron/crontabs" ]; then
    gap "the cron table of root, if it has one (run this with sudo)"
  fi
fi
for f in "$SYS"/usr/src/*/dkms.conf; do
  if [ ! -e "$f" ] || dpkg -S "${f#"$SYS"}" >/dev/null 2>&1; then continue; fi
  d="${f%/dkms.conf}"
  add_tree "$d" "system/dkms/${d##*/}"
  # compiled again on the new Pi
  for p in '*.o' '*.ko' '*.cmd' '*.mod' '*.mod.c' '.git'; do without "$d" "$p"; done
done
for f in "$SYS"/usr/local/bin/* "$SYS"/usr/local/sbin/*; do
  case "${f##*/}" in
    '*') ;;
    cloudflared|ngrok) left "$f (install.sh downloads it)" ;;
    *) priv_copy "$f" "$ROOT/system/local-bin" ;;
  esac
done

sect "the owner's home: shell and git settings, keys that may log in"
for f in .bashrc .bash_aliases .profile .gitconfig .tmux.conf .vimrc .nanorc .ssh/authorized_keys; do
  if [ ! -s "$HOME_DIR/$f" ]; then continue; fi
  if grep -qE "$TOKEN|://[^/ ]*:[^/ ]*@" "$HOME_DIR/$f" 2>/dev/null; then
    left "$HOME_DIR/$f (there are credentials in it)"; continue
  fi
  if wet; then mkdir -p "$ROOT/home/$(dirname "$f")"; fi
  priv_copy "$HOME_DIR/$f" "$ROOT/home/$(dirname "$f")"
done
for f in "$HOME_DIR"/.ssh/id_*; do
  case "$f" in *.pub|*'*') ;; *) left "$f (a private key: make a new one)" ;; esac
done
if [ -d "$HOME_DIR/sentinel-board" ]; then
  left "$HOME_DIR/sentinel-board (a copy of the board's memory: keep it private, on your own computer)"
fi
if [ -e "$HOME_DIR/.claude" ]; then left "the Claude sign-in and its conversations"; fi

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
  if [ "$SMALL" -eq 1 ]; then            # what compiling left behind, and unpacked archives
    for f in '*.o' '*.log' '*.tar.gz' hostapd-mana/build 'beef/vendor/bundle/ruby/*/cache'; do
      without "$HOME_DIR/pentest-tools" "$f"
    done
  fi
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
    left "$HOME_DIR/$item (install.sh downloads it)"
  fi
done < <(tool_settings)

# ---------------------------------------------------------------------------- #
manifests() {
  local M="$ROOT/MANIFEST" p b setting path
  {
    echo "# Sentinel backup manifest"
    echo "generated: $(date -Is)"
    echo "host:      $(hostname -f 2>/dev/null || hostname)"
    echo "archive:   ${NAME}.${KIND}"
    echo "owner:     $OWNER"
    echo "home:      $HOME_DIR"
    echo "groups:    $(id -nG "$OWNER" 2>/dev/null || true)"
  } > "$M/SUMMARY.txt"
  {
    echo "# git remote / branch / commit — restore with: git checkout <SHA>"
    git_ remote -v 2>/dev/null | sed -E 's|://[^/@ ]*@|://|' || true       # no credentials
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
  apt-mark showmanual > "$M/packages-manual.txt" 2>/dev/null || true
  dpkg-query -W -f='${binary:Package}\t${Version}\n' > "$M/package-versions.txt" 2>/dev/null || true
  {
    echo "# tools that are no package, and their versions"
    as_owner mkdir -p "$WORK/home"
    while read -r setting path; do
      p="$(basename "$path")"
      case "$p" in nuclei|httpx|tlsx) ;; *) continue ;; esac
      # A home of its own: they write their settings there at every start.
      echo "$p	$(HOME="$WORK/home" as_owner timeout 20 "$path" -duc -version 2>&1 \
                   | sed -nE 's/.*[Vv]ersion: v?([0-9][0-9.]*).*/\1/p' | head -1)"
    done < <(tool_settings)
    for b in cloudflared ngrok; do
      if command -v "$b" >/dev/null 2>&1; then
        echo "$b	$("$b" --version 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)"
      fi
    done
    for p in exploitdb airgeddon pentest-tools/beef pentest-tools/hostapd-mana; do
      if [ -d "$HOME_DIR/$p/.git" ]; then
        echo "$p	$(git -c safe.directory='*' -C "$HOME_DIR/$p" rev-parse HEAD 2>/dev/null || true)"
      fi
    done
  } > "$M/tool-versions.txt"
  {
    echo "model:     $(tr -d '\0' 2>/dev/null < /proc/device-tree/model || true)"
    echo "timezone:  $(readlink "$SYS/etc/localtime" 2>/dev/null | sed 's|.*/zoneinfo/||' || true)"
    echo "wifi:      $(sed -nE 's/.*ieee80211_regdom=([A-Z]{2}).*/\1/p' "$SYS/boot/firmware/cmdline.txt" 2>/dev/null || true)"
    echo "python:    $(python3 --version 2>/dev/null || true)"
    echo "linger:    $(if [ -e "$SYS/var/lib/systemd/linger/$OWNER" ]; then echo yes; else echo no; fi)"
  } > "$M/settings.txt"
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
  systemctl list-unit-files --no-legend --no-pager --state=enabled,disabled,masked 2>/dev/null \
    | awk '{print $1 "\t" $2}' > "$M/units.txt" || true
  # Those of the user: under sudo there is no one to ask, but an enabled unit is a link.
  find "$HOME_DIR/.config/systemd/user" -path '*.wants/*' -type l -printf '%f\n' 2>/dev/null \
    | sort -u > "$M/user-units.txt" || true
  printf '%s\n' "${LEFT[@]:-nothing}" > "$M/left-out.txt"
  if [ -f "$SCRIPT_DIR/install.sh" ]; then cp "$SCRIPT_DIR/install.sh" "$M/install.sh"; fi
  cat > "$M/REBUILD.txt" <<'EOF'
How to rebuild Sentinel from this archive. On a fresh Raspberry Pi OS Lite (64-bit)

     sudo bash MANIFEST/install.sh --backup <this archive file>

does all of it, and asks what to install. By hand, in short (deploy/RESTORE.md, which is in
the code of step 1, says more; A = the extracted archive folder):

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
pack=(gzip); unpack=(gzip -d)
if [ "$SMALL" -eq 1 ]; then pack=(zstd -q -T2 -12 --long=27); unpack=(zstd -q -d --long=27); fi
rm -rf "${WORK:?}/home"
rc=0
{ tar -c "${RENAME[@]}" --anchored --wildcards "${EXCLUDE[@]}" -C "$STAGE" "$NAME" \
      -C "$WORK" "$NAME" -C / --null -T "$IN_PLACE" 2> "$STAGE/tar.err" \
    || echo $? > "$STAGE/tar.rc"; } | "${pack[@]}" > "$ARCHIVE.partial" 2> "$STAGE/pack.err" || rc=3
if [ "$rc" -eq 0 ] && [ -s "$STAGE/tar.rc" ]; then rc="$(cat "$STAGE/tar.rc")"; fi
if [ "$rc" -eq 3 ] || ! "${unpack[@]}" < "$ARCHIVE.partial" 2>/dev/null \
                        | tar -t > "$STAGE/contents.list" 2>/dev/null; then
  echo "error: the archive could not be written:" >&2
  tail -q -n 3 "$STAGE/tar.err" "$STAGE/pack.err" >&2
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
if [ "${#LEFT[@]}" -gt 0 ]; then
  echo "  Left out on purpose:"
  printf '    - %s\n' "${LEFT[@]}"
  echo
fi
cat <<EOF
  This archive contains SECRETS. Copy it OFF the Pi and store it securely.
  From a laptop on the same LAN, run:

    scp ${OWNER}@${LAN_IP:-<pi-lan-ip>}:$ARCHIVE .

  Upload it as a release:   deploy/publish-backup.sh <archive>
  Restore it on a new Pi:   deploy/install.sh (deploy/RESTORE.md says how)
========================================================================
EOF
[ "${#GAPS[@]}" -eq 0 ]
