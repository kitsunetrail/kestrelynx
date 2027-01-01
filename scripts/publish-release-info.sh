#!/usr/bin/env bash
# Publishes the newest release of the checked-out repository as an OCI artifact
# with no content:
#   publish-release-info.sh <image repository> <repository:tag> <source URL>
# The version (X.Y.Z), the commit and the time of the commit are its
# annotations, which internal/releasecheck reads. Needs oras, logged in.
#
# Only tags that are exactly vX.Y.Z count as releases, each number without a
# leading zero and at most six digits long: the form the program reads. A
# release whose image is not published (its build is still running, or failed)
# is passed over, so nobody is told of a release that cannot be pulled. Any
# other answer about the image stops the script and leaves what is published.
set -euo pipefail

image=$1
target=$2
source_url=$3

num='(0|[1-9][0-9]{0,5})'
tags=$(git tag --list 'v*' | { grep -E "^v${num}\.${num}\.${num}\$" || true; } | sort -rV)
tag=
for t in $tags; do
  if answer=$(oras resolve "${image}:${t#v}" 2>&1); then
    tag=$t
    break
  fi
  case "$answer" in
    *": not found"*) echo "${t}: no image is published" ;;
    *) printf '%s: cannot tell whether its image is published: %s\n' "$t" "$answer" >&2; exit 1 ;;
  esac
done
if [ -z "$tag" ]; then
  echo "no release (a vX.Y.Z tag with a published image) in this repository" >&2
  exit 1
fi
commit=$(git rev-parse "${tag}^{commit}")
created=$(TZ=UTC git show -s --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd "$commit")
echo "newest release: ${tag} (${commit}, ${created})"

digest=$(oras push "$target" \
  --artifact-type application/vnd.kestrelynx.release.v1 \
  --annotation "org.opencontainers.image.version=${tag#v}" \
  --annotation "org.opencontainers.image.revision=${commit}" \
  --annotation "org.opencontainers.image.created=${created}" \
  --annotation "org.opencontainers.image.source=${source_url}" \
  --format go-template='{{.digest}}')
echo "digest: ${digest}"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "digest=${digest}" >> "$GITHUB_OUTPUT"
fi
