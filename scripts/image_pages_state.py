#!/usr/bin/env python3
"""Moves the data of the image comparison pages between a directory and GHCR.

The scan of the images (tools/imagepages) reads and writes one directory. This
script keeps that directory in a GHCR repository as OCI artifacts, with oras:

  tag state    everything a scan starts from: results.tar.gz (the directory
               data/) and one inventory-<name>.tar for each image (the
               directory inventory/<name>/)
  tag results  results.tar.gz alone, for building the pages
  tag init     a note the first run stores, so that the repository exists

  pull  fetch the state into the directory, before a scan; with --first, start
        from nothing, which the script does only when the repository answers
        that it holds no state
  push  store the directory, after a scan

The state is one artifact, so a push replaces all of it or nothing: a scan
never starts from the results of one run and the image contents of another.
The archives are written the same way every time, so the content of an image
that did not change is the same blob and is not sent again.

A state that should be there and cannot be fetched ends the script: a scan
that started from less than what is stored would store less in its turn.
"""

import argparse
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

STATE_TAG = "state"
INIT_TAG = "init"
RESULTS_TAG = "results"
RESULTS_FILE = "results.tar.gz"
INVENTORY_RE = re.compile(r"^inventory-([a-z0-9][a-z0-9._-]*)\.tar$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
# What a registry answers for a tag that is not there. An answer about access
# says nothing about it.
ABSENT_MARKERS = ("not found", "manifest unknown", "name unknown")


class Failure(Exception):
    pass


def run_oras(args, cwd=None):
    try:
        return subprocess.run(["oras"] + args, cwd=cwd, capture_output=True, text=True)
    except OSError as error:
        raise Failure("cannot run oras: %s" % error)


def holds_state(repository, run=run_oras):
    """Whether the repository holds a state; fails when it cannot tell."""
    result = run(["manifest", "fetch", "%s:%s" % (repository, STATE_TAG)])
    if result.returncode == 0:
        return True
    answer = result.stderr.strip()
    if any(marker in answer.lower() for marker in ABSENT_MARKERS):
        return False
    raise Failure("cannot tell whether the repository holds a state: %s" % answer)


def image_names(state):
    """The images the results name."""
    path = os.path.join(state, "data", "index.json")
    try:
        with open(path, encoding="utf-8") as f:
            names = [image["name"] for image in json.load(f)["images"]]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise Failure("cannot read %s: %s" % (path, error))
    for name in names:
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise Failure("%s names the image %r, which cannot be part of a file name" % (path, name))
    return names


def archive(root, directory):
    """The files below root/directory as a tar that depends on nothing but them."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(os.listdir(os.path.join(root, directory))):
            path = os.path.join(root, directory, name)
            if not os.path.isfile(path):
                raise Failure("%s is not a file" % path)
            info = tarfile.TarInfo(directory + "/" + name)
            info.size = os.path.getsize(path)
            info.mode = 0o644
            with open(path, "rb") as f:
                tar.addfile(info, f)
    return out.getvalue()


def write_archives(state, directory):
    """Write the archives of the state into directory and return their names."""
    names = image_names(state)
    if not names:
        raise Failure("the scan left no results")
    shutil.rmtree(directory, ignore_errors=True)
    os.makedirs(directory)
    with open(os.path.join(directory, RESULTS_FILE), "wb") as f:
        with gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as packed:
            packed.write(archive(state, "data"))
    files = [RESULTS_FILE]
    for name in sorted(set(names)):
        inventory = os.path.join("inventory", name)
        if not os.path.isdir(os.path.join(state, inventory)) or not os.listdir(os.path.join(state, inventory)):
            continue
        file = "inventory-%s.tar" % name
        with open(os.path.join(directory, file), "wb") as f:
            f.write(archive(state, inventory))
        files.append(file)
    return files


def unpack(state, directory):
    """Unpack the archives in directory into the state directory."""
    files = sorted(os.listdir(directory))
    if RESULTS_FILE not in files:
        raise Failure("the state has no %s" % RESULTS_FILE)
    for file in files:
        if file != RESULTS_FILE and not INVENTORY_RE.match(file):
            raise Failure("the state has the unexpected file %r" % file)
        try:
            with tarfile.open(os.path.join(directory, file)) as tar:
                tar.extractall(state, filter="data")
        except (OSError, tarfile.TarError) as error:
            raise Failure("cannot unpack %s: %s" % (file, error))
    return len(files) - 1


def create_repository(repository, state, run=run_oras):
    """Store a note under its own tag. A registry may answer about access for
    a repository that does not exist yet; afterwards it answers about the tag."""
    directory = os.path.join(state, ".init")
    os.makedirs(directory)
    with open(os.path.join(directory, "first-run.txt"), "w", encoding="utf-8") as f:
        f.write("The first run of the image scan started here.\n")
    result = run(["push", "%s:%s" % (repository, INIT_TAG), "first-run.txt"], cwd=directory)
    if result.returncode != 0:
        raise Failure("cannot store in the repository: %s" % result.stderr.strip())
    shutil.rmtree(directory)


def pull(repository, state, first, run=run_oras):
    if os.path.exists(state) and os.listdir(state):
        raise Failure("%s is not empty" % state)
    os.makedirs(state, exist_ok=True)
    if first:
        create_repository(repository, state, run)
    held = holds_state(repository, run)
    if first:
        if held:
            raise Failure("the repository already holds a state; run without the first run option")
        print("starting without stored data")
        return
    if not held:
        raise Failure("the repository holds no state; the first run has to be started with its option")
    fetched = os.path.join(state, ".fetched")
    result = run(["pull", "%s:%s" % (repository, STATE_TAG), "--output", fetched])
    if result.returncode != 0:
        raise Failure("cannot fetch the state: %s" % result.stderr.strip())
    images = unpack(state, fetched)
    shutil.rmtree(fetched)
    image_names(state)
    print("fetched the results and the stored content of %d images" % images)


def push(repository, state, run=run_oras):
    directory = os.path.join(state, ".archives")
    files = write_archives(state, directory)
    for tag, content in ((STATE_TAG, files), (RESULTS_TAG, [RESULTS_FILE])):
        result = run(["push", "%s:%s" % (repository, tag)] + content, cwd=directory)
        if result.returncode != 0:
            raise Failure("cannot store %s: %s" % (tag, result.stderr.strip()))
        print("stored %s (%d files)" % (tag, len(content)))
    shutil.rmtree(directory)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("pull", "push"):
        command = commands.add_parser(name)
        command.add_argument("--repository", required=True, help="GHCR repository, without a tag")
        command.add_argument("--state", required=True, help="state directory of the scan")
        if name == "pull":
            command.add_argument("--first", action="store_true", help="start from nothing (first run only)")
    args = parser.parse_args(argv)
    try:
        if args.command == "pull":
            pull(args.repository, args.state, args.first)
        else:
            push(args.repository, args.state)
    except Failure as failure:
        print("error: %s" % failure, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
