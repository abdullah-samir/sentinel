#!/usr/bin/env bash
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
#
# PUBLISH A BACKUP — uploads an archive of deploy/backup.sh as a release of the repository on
# GitHub, with its checksum. deploy/install.sh on a new Pi takes the newest one by itself.
#
#   deploy/backup.sh --small                    # with sudo, so that nothing is missing
#   deploy/publish-backup.sh ~/sentinel-backup-<host>-<stamp>-small.tar.zst
#
# It asks for a GitHub token that may write to the repository ("Contents: read and write").
# For a run without questions the token can be in the environment variable GITHUB_TOKEN. It
# is never an argument, never printed, and never written to a file: curl gets it through a
# pipe.
#
# GitHub takes files of up to 2 GB. A larger archive goes up in parts, which install.sh puts
# together again. The release is a draft, seen by nobody else, until every file has arrived;
# if something fails before that, it is deleted again.
set -euo pipefail

GITHUB_REPO="${SENTINEL_BACKUP_GITHUB:-abdullah-samir/sentinel}"
API="${SENTINEL_BACKUP_API:-https://api.github.com}"
PART_MB="${SENTINEL_BACKUP_PART_MB:-1900}"
SUMS="sentinel-backup.sha256"                       # install.sh looks for this name

usage() {
  cat <<EOF
Usage: deploy/publish-backup.sh [--yes] [--public] [--dry-run] <archive>

  --yes       do not ask before it is uploaded
  --public    with --yes: also when everybody can download it there. Whoever has the archive
              can sign in to the dashboard, use the tunnel and join the saved networks
  --dry-run   only say what would be uploaded: no token, no network

Uploads the archive as a release of github.com/$GITHUB_REPO.
The token is asked for, or taken from the environment variable GITHUB_TOKEN.
EOF
}
stop() { printf 'STOPPED: %s\n' "$1" >&2; shift; if [ $# -gt 0 ]; then printf '  %s\n' "$@" >&2; fi; exit 1; }
log()  { printf '  %s\n' "$*"; }

YES=0; DRY=0; PUBLIC=0; ARCHIVE=""
for arg in "$@"; do
  case "$arg" in
    -y|--yes)     YES=1 ;;
    --public)     PUBLIC=1 ;;
    -n|--dry-run) DRY=1 ;;
    -h|--help)    usage; exit 0 ;;
    gh[pousr]_*|github_pat_*)
      stop "a token does not belong on the command line, where others can read it." \
           "Better make a new one now, and type it when this script asks for it." ;;
    -*) printf 'unknown option: %s\n\n' "$arg" >&2; usage >&2; exit 2 ;;
    *)  if [ -n "$ARCHIVE" ]; then usage >&2; exit 2; fi; ARCHIVE="$arg" ;;
  esac
done
if [ -z "$ARCHIVE" ]; then usage >&2; exit 2; fi
if [ ! -r "$ARCHIVE" ]; then stop "there is no file $ARCHIVE, or it may not be read."; fi
FILE="$(basename "$ARCHIVE")"
# Only a small one was searched for the tokens of GitHub and Claude when it was made.
if [[ ! "$FILE" =~ ^sentinel-backup-[A-Za-z0-9._-]+-small\.tar\.zst$ ]]; then
  stop "$FILE is not the name of a small backup." "Make one with: sudo deploy/backup.sh --small"
fi
if ! zstd -q -t --long=27 < "$ARCHIVE" 2>/dev/null; then stop "$ARCHIVE is damaged: it cannot be unpacked."; fi

# --- what goes up ----------------------------------------------------------------
TMP="$(mktemp -d)"; RELEASE=""; DONE=0
cleanup() {
  if [ -n "$RELEASE" ] && [ "$DONE" -eq 0 ]; then
    if api DELETE "$API/repos/$GITHUB_REPO/releases/$RELEASE" > /dev/null; then echo "  the unfinished release was deleted again" >&2
    else echo "  an unfinished draft is left on GitHub: delete it there" >&2; fi
  fi
  rm -rf "$TMP" ${PARTS:+"$PARTS"}
}
trap cleanup EXIT
PARTS=""; FILES=()
size="$(stat -c %s "$ARCHIVE")"
if [ "$size" -gt $((PART_MB * 1000000)) ]; then
  # /tmp is memory on a Pi, and this is big: next to the archive.
  free="$(df -Pk "$(dirname "$ARCHIVE")" | awk 'NR==2{print $4}')"
  if [ "$free" -lt $((size / 1024)) ]; then
    stop "it has to be cut into parts, and there is no room for them next to $ARCHIVE."
  fi
  PARTS="$(mktemp -d "$(dirname "$ARCHIVE")/.publish.XXXXXX")"
  split -b "$((PART_MB * 1000000))" -d -a 2 "$ARCHIVE" "$PARTS/$FILE.part"
  FILES=("$PARTS/$FILE".part*)
else
  FILES=("$ARCHIVE")
fi
for f in "${FILES[@]}"; do
  printf '%s  %s\n' "$(sha256sum < "$f" | cut -c1-64)" "$(basename "$f")"
done > "$TMP/$SUMS"
FILES+=("$TMP/$SUMS")                               # last: it makes the release a backup

echo "To upload to github.com/$GITHUB_REPO, as a new release:"
for f in "${FILES[@]}"; do log "$(basename "$f")  ($(du -h "$f" | cut -f1))"; done
if [ "$DRY" -eq 1 ]; then log "dry run: nothing was uploaded"; exit 0; fi

# --- GitHub ----------------------------------------------------------------------
TOKEN="${GITHUB_TOKEN:-}"; unset GITHUB_TOKEN       # no other program needs it
if [ -z "$TOKEN" ]; then
  if ! { : < /dev/tty; } 2>/dev/null; then stop "no token: there is no terminal to ask at, and GITHUB_TOKEN is empty."; fi
  printf 'GitHub token (it is not shown): ' > /dev/tty
  IFS= read -rs TOKEN < /dev/tty; printf '\n' > /dev/tty
fi
if [[ ! "$TOKEN" =~ ^[A-Za-z0-9_]+$ ]]; then stop "that is not a GitHub token."; fi

# printf is part of bash, so the token is in no list of processes either.
api() { # method  address  [curl options]
  local method="$1" url="$2"; shift 2
  curl -sS --http1.1 --connect-timeout 30 -X "$method" \
    -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' \
    -K <(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN") \
    -o "$TMP/answer" -w '%{http_code}' "$@" "$url" > "$TMP/code" 2> "$TMP/error" \
    && case "$(cat "$TMP/code")" in 2??) cat "$TMP/answer" ;; *) return 1 ;; esac
}
value() { # name   (of the outermost object of the answer)
  python3 -I -c 'import json, sys; v = json.load(sys.stdin).get(sys.argv[1]); print("" if v is None else str(v).lower() if isinstance(v, bool) else v)' "$1"
}
why() {
  local code; code="$(cat "$TMP/code" 2>/dev/null || true)"
  case "$code" in
    401) echo "GitHub does not know this token (or it has expired)." ;;
    403|404) echo "GitHub answers $code: the token may not write to $GITHUB_REPO (it needs \"Contents: read and write\")." ;;
    000|"") echo "GitHub cannot be reached: $(head -c 200 "$TMP/error" 2>/dev/null)" ;;
    *) echo "GitHub answers $code: $(value message < "$TMP/answer" 2>/dev/null || true)" ;;
  esac
}

OPEN=0
api GET "$API/repos/$GITHUB_REPO" > "$TMP/repo" || stop "$(why)"
if [ "$(value private < "$TMP/repo")" = false ]; then
  echo
  log "THIS REPOSITORY IS PUBLIC. Everybody can download the archive, also years from now. What is"
  log "in it lets a stranger sign in to the dashboard without the password, take over the"
  log "tunnel, join the saved Wi-Fi networks, and read every scan result and where your devices"
  log "stand."
  if [ "$YES" -eq 1 ] && [ "$PUBLIC" -eq 0 ]; then
    stop "nothing was uploaded: the repository is public." \
         "Upload it to a private one (SENTINEL_BACKUP_GITHUB=owner/name), or add --public."
  fi
  OPEN=1
fi
if [ "$YES" -eq 0 ]; then
  if ! { : < /dev/tty; } 2>/dev/null; then stop "nobody to ask: add --yes to upload it."; fi
  if [ "$OPEN" -eq 1 ]; then printf 'To upload it all the same, type the word public: ' > /dev/tty
  else printf 'Upload? [y/N] ' > /dev/tty; fi
  read -r answer < /dev/tty
  case "$OPEN$answer" in 1public|0[yY]*) ;; *) echo "Nothing was uploaded."; exit 0 ;; esac
fi

tag="backup-$(date +%Y%m%d-%H%M%S)"
python3 -I - "$tag" "$FILE" > "$TMP/new" <<'EOF'
import json, sys
tag, name = sys.argv[1:]
print(json.dumps({
    "tag_name": tag, "name": f"Backup {tag[7:15]}", "draft": True, "prerelease": False,
    "body": f"`{name}`, made by deploy/backup.sh. On a fresh Raspberry Pi OS Lite (64-bit) "
            "deploy/install.sh takes the newest backup by itself; deploy/RESTORE.md says how."}))
EOF
api POST "$API/repos/$GITHUB_REPO/releases" --data-binary "@$TMP/new" > "$TMP/release" || stop "$(why)"
RELEASE="$(value id < "$TMP/release")"
UPLOAD="$(value upload_url < "$TMP/release")"; UPLOAD="${UPLOAD%%\{*}"
if [ -z "$RELEASE" ] || [ -z "$UPLOAD" ]; then stop "GitHub's answer makes no sense."; fi

for f in "${FILES[@]}"; do
  name="$(basename "$f")"; sent=0
  for try in 1 2 3; do
    log "uploading $name ..."
    # -T reads the file bit by bit; --data-binary would need it in memory as a whole.
    if api POST "$UPLOAD?name=$name" -H 'Content-Type: application/octet-stream' -T "$f" > "$TMP/asset" \
       && [ "$(value size < "$TMP/asset")" = "$(stat -c %s "$f")" ]; then sent=1; break; fi
    log "$(why)"
    # Half a file keeps its name taken: remove it before the next try.
    if api GET "$API/repos/$GITHUB_REPO/releases/$RELEASE/assets" > "$TMP/assets"; then
      half="$(python3 -I -c 'import json, sys; print(*[a["id"] for a in json.load(sys.stdin) if a["name"] == sys.argv[1]])' "$name" < "$TMP/assets")"
      for id in $half; do api DELETE "$API/repos/$GITHUB_REPO/releases/assets/$id" > /dev/null || true; done
    fi
    if [ "$try" -lt 3 ]; then sleep "${SENTINEL_BACKUP_PAUSE:-10}"; fi
  done
  if [ "$sent" -eq 0 ]; then stop "$name could not be uploaded."; fi
done
api PATCH "$API/repos/$GITHUB_REPO/releases/$RELEASE" --data-binary '{"draft": false, "make_latest": "true"}' \
  > "$TMP/release" || stop "$(why)"
DONE=1
echo "Uploaded: $(value html_url < "$TMP/release")"
log "install.sh on a new Pi finds it by itself. Older backups can be deleted on that page."
