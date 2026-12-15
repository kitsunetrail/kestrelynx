#!/usr/bin/env python3
"""Checks a built image for secrets before it is published.

  scan_image_secrets.py --platforms linux/amd64,linux/arm64 IMAGE.tar

IMAGE.tar is what `docker buildx build --output type=oci,dest=IMAGE.tar` writes.
The script unpacks, for the image of each platform, every layer into a
directory of its own, so a file a later layer removes or replaces is read too,
and puts beside them the configuration of the image (environment, labels and
the commands of the build history) and the statements of the attestations
BuildKit adds (they can hold build arguments and details of the run that built
the image). The secret scanner of Trivy, in the version the final stage of the
Dockerfile is built on, then reads all of it in one run. Trivy is not given the
image itself, because it leaves the layers it takes for a base image out of its
secret scan.

The script ends with a non-zero status when a secret is found, when the images
in the file are not exactly the platforms named, and when the same run misses
one of the tokens planted among the files: a scanner that reads nothing is not
taken for a clean image.

A finding is printed as where it lies (platform and layer, configuration or
attestation) and its rule. File names, the matched text and the scanner's own
messages are never printed, since the log of a public repository is public.
"""

import argparse
import collections
import json
import os
import re
import secrets
import string
import subprocess
import sys
import tarfile
import tempfile

INDEX_TYPES = ("application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json")
ATTESTATION = "attestation-manifest"   # vnd.docker.reference.type of a BuildKit attestation
TRIVY_FROM = re.compile(r"^FROM\s+(aquasec/trivy:[^\s@]+)\s*$", re.MULTILINE)
MOUNT = "/w"
DOCKER_OWN_STATUS = (125, 126, 127)    # docker run could not start the container


class Failure(Exception):
    pass


def trivy_image(dockerfile):
    with open(dockerfile, encoding="utf-8") as f:
        found = TRIVY_FROM.findall(f.read())
    if len(found) != 1:
        raise Failure(f"{dockerfile}: expected one `FROM aquasec/trivy:<version>` line, found {len(found)}")
    return found[0]


def blob_path(layout, digest):
    algorithm, _, value = digest.partition(":")
    if algorithm != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise Failure("a digest in the file is not a sha256 digest")
    return os.path.join(layout, "blobs", algorithm, value)


def read_blob(layout, digest):
    with open(blob_path(layout, digest), "rb") as f:
        return f.read()


def manifests(layout):
    """The image and attestation manifests of a layout, through any nested index."""
    with open(os.path.join(layout, "index.json"), encoding="utf-8") as f:
        pending = list(json.load(f)["manifests"])
    images, attestations = [], []
    while pending:
        desc = pending.pop(0)
        if desc.get("mediaType") in INDEX_TYPES:
            pending.extend(json.loads(read_blob(layout, desc["digest"]))["manifests"])
        elif (desc.get("annotations") or {}).get("vnd.docker.reference.type") == ATTESTATION:
            attestations.append(desc)
        else:
            images.append(desc)
    return images, attestations


def platform_name(config):
    name = f"{config.get('os')}/{config.get('architecture')}"
    return name + (f"/{config['variant']}" if config.get("variant") else "")


class Tree:
    """The directory Trivy reads: one numbered directory for each place a secret can lie in."""

    def __init__(self, root):
        self.root = root
        self.places = []      # what directory number i holds, in words
        self.planted = set()  # the directories that hold a planted token

    def add(self, place, planted=False):
        path = os.path.join(self.root, str(len(self.places)))
        os.mkdir(path)
        if planted:
            self.planted.add(len(self.places))
        self.places.append(place)
        return path

    def add_file(self, place, name, data, planted=False):
        with open(os.path.join(self.add(place, planted), name), "wb") as f:
            f.write(data)


def unpack_layer(blob, dest):
    """Write the regular files of a layer under dest; returns how many."""
    count = 0
    with tarfile.open(blob) as tar:
        for member in tar:
            if not member.isreg():
                continue
            # Rejects a name that would land outside dest.
            member = tarfile.data_filter(member, dest)
            path = os.path.join(dest, member.name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with tar.extractfile(member) as src, open(path, "wb") as out:
                while chunk := src.read(1 << 20):
                    out.write(chunk)
            count += 1
    return count


def add_images(tree, layout):
    """Put every image of the layout into the tree; returns the platforms found."""
    platforms = []
    for desc in manifests(layout)[0]:
        manifest = json.loads(read_blob(layout, desc["digest"]))
        config = read_blob(layout, manifest["config"]["digest"])
        platform = platform_name(desc.get("platform") or json.loads(config))
        if platform in platforms:
            raise Failure(f"the file holds two images for {platform}")
        layers = manifest.get("layers") or []
        files = 0
        for number, layer in enumerate(layers, 1):
            place = f"{platform}, layer {number} of {len(layers)}"
            try:
                files += unpack_layer(blob_path(layout, layer["digest"]), tree.add(place))
            except (OSError, tarfile.TarError) as err:
                # The message of the error could name a file of the image.
                raise Failure(f"{place} could not be unpacked ({type(err).__name__})") from None
        if not files:
            raise Failure(f"the image for {platform} holds no files")
        tree.add_file(f"{platform}, image configuration", "config.json", config)
        platforms.append(platform)
    return platforms


def add_attestations(tree, layout):
    """Put the statements of the attestations into the tree; returns how many."""
    count = 0
    for desc in manifests(layout)[1]:
        for layer in json.loads(read_blob(layout, desc["digest"])).get("layers") or []:
            count += 1
            tree.add_file(f"attestation {count}", "statement.json", read_blob(layout, layer["digest"]))
    return count


def planted_token():
    """A random string in the form of a GitHub token: no real token, and never printed."""
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def add_planted(tree):
    """A token in a file as a layer would hold it, and one in JSON as a configuration would."""
    tree.add_file("planted file", "app.env", f"GITHUB_TOKEN={planted_token()}\n".encode(), planted=True)
    tree.add_file("planted configuration", "config.json",
                  json.dumps({"config": {"Env": [f"GITHUB_TOKEN={planted_token()}"]}}).encode(), planted=True)


def run_docker(*args):
    """Run docker and return what it printed; only docker's own messages reach the log."""
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=900)
    if done.returncode == 0:
        return done.stdout
    if args[0] != "run" or done.returncode in DOCKER_OWN_STATUS:
        raise Failure(f"docker {args[0]} ended with status {done.returncode}: {done.stderr.strip()[-400:]}")
    raise Failure(f"the scanner ended with status {done.returncode}; run the script on the same file "
                  "on your own machine to read its messages")


def scan(tree, image):
    """Run Trivy over the tree once; returns the findings as {(directory number, rule): count}."""
    run_docker("pull", "--quiet", image)
    out = run_docker("run", "--rm", "-v", f"{tree.root}:{MOUNT}:ro", image, "fs", "--quiet",
                     "--skip-version-check", "--scanners", "secret", "--format", "json", MOUNT)
    try:
        report = json.loads(out)
    except ValueError:
        raise Failure("the scanner printed no report") from None
    found = collections.Counter()
    for result in report.get("Results") or []:
        target = str(result.get("Target", ""))
        target = target[len(MOUNT):] if target.startswith(MOUNT + "/") else target
        first = target.strip("/").split("/", 1)[0]
        number = int(first) if first.isdigit() and int(first) < len(tree.places) else -1
        for secret in result.get("Secrets") or []:
            rule = str(secret.get("RuleID", ""))
            found[(number, rule if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", rule) else "unnamed rule")] += 1
    return found


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Check a built image for secrets before it is published.")
    ap.add_argument("archive", help="the file `docker buildx build --output type=oci,dest=...` wrote")
    ap.add_argument("--platforms", required=True,
                    help="the platforms the file has to hold an image for, separated by commas")
    ap.add_argument("--dockerfile", default=os.path.join(here, "..", "Dockerfile"),
                    help="the Dockerfile whose final stage names the Trivy version (default: the repository's)")
    opts = ap.parse_args()
    want = sorted(p.strip() for p in opts.platforms.split(",") if p.strip())
    try:
        image = trivy_image(opts.dockerfile)
        with tempfile.TemporaryDirectory() as work:
            layout = os.path.join(work, "layout")
            os.mkdir(layout)
            try:
                with tarfile.open(opts.archive) as tar:
                    tar.extractall(layout, filter="data")
            except (OSError, tarfile.TarError) as err:
                raise Failure(f"{opts.archive} could not be read ({type(err).__name__})") from None
            # The scanner runs in a container, which has to be able to read the tree.
            os.chmod(work, 0o755)
            tree = Tree(os.path.join(work, "tree"))
            os.mkdir(tree.root)
            add_planted(tree)
            platforms = sorted(add_images(tree, layout))
            if platforms != want:
                raise Failure(f"the file holds images for {platforms}, not for {want}")
            statements = add_attestations(tree, layout)
            found = scan(tree, image)
    except (Failure, KeyError, ValueError, subprocess.SubprocessError) as err:
        shown = err if isinstance(err, Failure) else type(err).__name__
        print(f"scan_image_secrets: {shown}", file=sys.stderr)
        return 2
    missed = [tree.places[n] for n in sorted(tree.planted) if not any(number == n for number, _ in found)]
    if missed:
        print(f"scan_image_secrets: the scanner did not find the token in the {' and the '.join(missed)}; "
              "nothing it reports can be trusted", file=sys.stderr)
        return 2
    real = sorted((number, rule, count) for (number, rule), count in found.items() if number not in tree.planted)
    for number, rule, count in real:
        place = tree.places[number] if number >= 0 else "a place the script does not know"
        print(f"secret found: {place}: {rule}" + (f" ({count} times)" if count > 1 else ""))
    layers = sum(1 for place in tree.places if ", layer " in place)
    print(f"read with {image}: {', '.join(want)} ({layers} layers, {len(want)} image configuration(s)), "
          f"{statements} attestation statement(s)")
    if real:
        print("scan_image_secrets: secrets were found; the image must not be published", file=sys.stderr)
        return 1
    print("no secrets found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
