#!/usr/bin/env bash
# Prints the release the checked-out commit was built from, for the image
# build to hand to the program (KESTRELYNX_RELEASE): the release tag alone
# (v0.3.0) on the commit of a release, otherwise the nearest release before
# it and the distance from it (v0.3.0-5-g9423492). Prints an empty line when
# no release tag is reachable.
#
# Only tags that are exactly vX.Y.Z count, each number without a leading zero
# and at most six digits long: the form the program reads. Any other tag
# (v0.4.0-rc.1, v0.4.0+build.1, edge, sha-9423492) is passed over, so a build
# past such a tag still names the release before it.
set -euo pipefail

num='(0|[1-9][0-9]{0,5})'
args=()
while IFS= read -r tag; do
  args+=(--match "$tag")
done < <(git tag --list 'v*' | grep -E "^v${num}\.${num}\.${num}\$" || true)

release=""
if [ "${#args[@]}" -gt 0 ]; then
  release=$(git describe --tags "${args[@]}" 2>/dev/null || true)
fi
printf '%s\n' "$release"
