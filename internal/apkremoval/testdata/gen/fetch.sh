#!/usr/bin/env bash
# fetch.sh CASE IMAGE — copies the apk database and the world file out of an
# image into cases/CASE, and records what the paths of the database are in the
# image when they are not regular files: l(ink), d(irectory), o(ther),
# m(issing).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/cases/$1"; img=$2
mkdir -p "$dir"
docker pull -q "$img" >/dev/null
cid=$(docker create "$img" true 2>/dev/null || docker create "$img")
trap 'docker rm "$cid" >/dev/null' EXIT
docker cp -L "$cid:/lib/apk/db/installed" "$dir/installed"
docker cp -L "$cid:/etc/apk/world" "$dir/world"
chmod 0644 "$dir/installed" "$dir/world"
# The kind of every path the database lists, as the image's own lstat sees it.
# Regular files are left out: they are the rule.
python3 - "$dir" > "$dir/.paths" <<'PY'
import sys
cur = ''
for line in open(sys.argv[1] + '/installed', encoding='utf-8'):
    line = line.rstrip('\n')
    if line.startswith('F:'): cur = line[2:]
    elif line.startswith('R:'): print((cur + '/' if cur else '') + line[2:])
PY
docker run --rm -i --network none --entrypoint /bin/sh "$img" -c '
  while IFS= read -r p; do
    if [ -L "/$p" ]; then echo "l $p"
    elif [ -f "/$p" ]; then :
    elif [ -d "/$p" ]; then echo "d $p"
    elif [ -e "/$p" ]; then echo "o $p"
    else echo "m $p"
    fi
  done' < "$dir/.paths" > "$dir/kinds"
rm "$dir/.paths"
echo "$1: $(grep -c '^P:' "$dir/installed") packages, $(wc -l < "$dir/kinds") paths that are not regular files"
