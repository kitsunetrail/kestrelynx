#!/usr/bin/env bash
# simulate.sh CASE — runs the selection recorded in cases/CASE/selection.json
# through the real apk, the way the work container does, and stores what apk
# printed: apk-add.out for the packages to keep (when there are any) on the
# image's own two files, apk-del.out for the removal on the world with the
# kept packages added.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/cases/$1"
img=$(python3 -c 'import json,sys; print({"2":"alpine:3.22","3":"alpine:3.23"}[json.load(open(sys.argv[1]))["apk"]])' "$dir/case.json")
mapfile -t remove < <(python3 -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1]))["remove"]))' "$dir/selection.json")
mapfile -t keep < <(python3 -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1]))["keep"]))' "$dir/selection.json")
tmp=$(mktemp -d); trap 'chmod -R u+w "$tmp"; find "$tmp" -type f -delete; find "$tmp" -depth -type d -empty -delete' EXIT
mkdir -p "$tmp/a" "$tmp/d"
cp "$dir/installed" "$tmp/a/installed"; cp "$dir/world" "$tmp/a/world"
cp "$dir/installed" "$tmp/d/installed"
# The world the removal runs on: the image's bytes as they are, a line break
# added only when the file does not end in one, then the kept names.
cp "$dir/world" "$tmp/d/world"
if [ "${#keep[@]}" -gt 0 ] && [ -n "${keep[0]}" ]; then
  if [ -s "$tmp/d/world" ] && [ -n "$(tail -c1 "$tmp/d/world")" ]; then printf '\n' >> "$tmp/d/world"; fi
  printf '%s\n' "${keep[@]}" >> "$tmp/d/world"
fi
chmod -R a+rX "$tmp"
run() { # run SUBDIR ARGS...
  local sub=$1; shift
  docker run --rm --network none --read-only --tmpfs /tmp --user 65532:65532 --cap-drop ALL -v "$tmp/$sub":/in:ro "$img" \
    sh -c 'mkdir -p /tmp/r/lib/apk/db /tmp/r/etc/apk && cp /in/installed /tmp/r/lib/apk/db/ && cp /in/world /tmp/r/etc/apk/ && apk --root /tmp/r --no-network --simulate "$@"' sh "$@"
}
rm -f "$dir/apk-add.out"
if [ "${#keep[@]}" -gt 0 ] && [ -n "${keep[0]}" ]; then run a add "${keep[@]}" > "$dir/apk-add.out" 2>&1; fi
run d del "${remove[@]}" > "$dir/apk-del.out" 2>&1
docker run --rm "$img" apk --version > "$dir/apk-version.out"
echo "$1: $(grep -c Purging "$dir/apk-del.out") purged ($(cat "$dir/apk-version.out"))"
