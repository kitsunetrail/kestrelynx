#!/usr/bin/env python3
"""Update internal/worker/runtimes.json from the official Node.js, Python, Go, Gradle, Rust, Ruby, Composer and Alpine images.

The update containers run in the official images the table pins by digest. This
script moves the pins forward and checks that the new images are still safe to
use. It needs the docker CLI (with buildx); Trivy runs from its container image.

  resolve      follow each series tag to its image index, run the image for both
               platforms to read the exact versions, read the image configuration,
               scan the final filesystem for what the job user could write, run
               Trivy, refresh the support dates, and write the candidate table
               and a report (the body of the pull request); it also adds a row
               for each newer series that endoflife.date lists as released and in
               support and whose official image tag exists, through the same
               checks
               The Gradle rows (one for each pair of a Gradle version and a JDK
               the Gradle compatibility matrix allows) are made without pulling
               any layer: the versions come from services.gradle.org, and the
               tags, digests and image configuration from the registry's API.
               A row whose tag still has the digest it was resolved to is left
               as it is.
               The Rust row is made the same way: it is the newest stable
               release, which static.rust-lang.org names, and it is replaced
               when a newer one is out, its official image has both tags and
               endoflife.date lists its series.
               The Ruby rows (one for each series endoflife.date lists as in
               support) are made like the Node.js, Python and Go ones; the run
               also reads the RubyGems version, the places the work program
               fixes (the ruby executable, the default gem directory and the
               system configuration directory of RubyGems) and the sha256 of
               the system-wide gemrc, which may hold nothing but default
               arguments of the gem command.
               The Composer row is made from the image its tag (composer:2)
               points at: the run reads the Composer version, the PHP
               version and the plugin and runtime API versions of that Composer
               from the image itself, and the image's own versions must agree
               with them. The row has no support dates.
               The two apk rows are made from the official alpine image: apk3
               follows the series the tag alpine:latest points at, apk2 stays
               on 3.22, the last series with apk-tools 2. The run reads the
               Alpine version and the apk-tools version (its first number must
               be the series of the row); the rows have no support dates.
  mark-tested  record the manifest digest of a platform for the runtimes named
               with --only, the ones whose fixtures passed on it; no other row
               is recorded
  scan-tar     print what a filesystem tar holds that the job user could write

Any check that fails ends the script with a non-zero status and leaves the
table as it was.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request

TABLE = "internal/worker/runtimes.json"
JOB_UID = 10001
JOB_USER = "10001:10001"
PLATFORMS = ("linux/amd64", "linux/arm64")
TRIVY_IMAGE = "aquasec/trivy:0.71.2"
EOL_API = "https://endoflife.date/api/%s.json"
RUST_CHANNEL = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
HUB_TAG = "https://hub.docker.com/v2/repositories/library/%s/tags/%s"
# Per kind: the endoflife.date product, the official image and the tag of a series.
KINDS = {
    "node": {"product": "nodejs", "image": "node", "tag": "%s-trixie-slim", "prefix": ""},
    "python": {"product": "python", "image": "python", "tag": "%s-slim-trixie", "prefix": "3."},
    "golang": {"product": "go", "image": "golang", "tag": "%s-trixie", "prefix": "1."},
    "ruby": {"product": "ruby", "image": "ruby", "tag": "%s-slim-trixie", "prefix": ""},
}
# The environment variable of the image that holds the exact version.
VERSION_ENV = {"node": "NODE_VERSION", "python": "PYTHON_VERSION", "golang": "GOLANG_VERSION", "ruby": "RUBY_VERSION",
               "composer": "COMPOSER_VERSION"}
# The alpine image has no variable that holds its version.
# Paths the official images leave writable by everyone; a new row starts from
# them and the scan of the image has to agree.
STANDARD_COVERED_PATHS = ["/tmp", "/var/tmp", "/run/lock"]
# The Go image also leaves its GOPATH writable by everyone, and the Ruby images
# their gem directory.
EXTRA_COVERED_PATHS = {"golang": ["/go"], "ruby": ["/usr/local/bundle"]}
FIELD_ORDER = ["id", "kind", "series", "version", "jdk", "pip", "rubygems", "gemrc_sha256", "php", "composer_plugin_api", "composer_runtime_api", "image", "tag", "exact_tag", "index_digest", "platforms",
               "covered_paths", "volumes_empty", "volumes", "healthcheck", "support", "eol", "eol_month_only", "lts_from",
               "checked", "tested"]


class Failure(Exception):
    pass


class RateLimited(Failure):
    """The registry refused a request because of its limit on pulls."""


def run(*cmd, check=True, input=None):
    p = subprocess.run(cmd, capture_output=True, input=input)
    if check and p.returncode != 0:
        raise Failure("%s failed (%d): %s" % (" ".join(cmd), p.returncode, p.stderr.decode(errors="replace").strip()[-600:]))
    return p


def load(path):
    with open(path) as f:
        return json.load(f)


UPDATED_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def with_updated(table, updated):
    """The table with its keys in the order schema, updated, runtimes (then any others)."""
    out = {}
    for k in ("schema", "updated", "runtimes"):
        if k == "updated":
            if updated is not None:
                out[k] = updated
        elif k in table:
            out[k] = table[k]
    out.update({k: v for k, v in table.items() if k not in ("schema", "updated", "runtimes")})
    return out


def dump(table):
    return json.dumps(table, indent=2) + "\n"


def next_updated(previous, now):
    """The `updated` value for a table written at `now`; never earlier than the previous one."""
    stamp = now.astimezone(datetime.timezone.utc).replace(microsecond=0)
    if previous:
        last = datetime.datetime.strptime(previous, UPDATED_FORMAT).replace(tzinfo=datetime.timezone.utc)
        if stamp <= last:
            stamp = last + datetime.timedelta(seconds=1)
    return stamp.strftime(UPDATED_FORMAT)


def save(path, table):
    """Write the table; `updated` moves to the current time only when the content differs from the file."""
    previous = None
    try:
        with open(path) as f:
            on_disk = f.read()
        previous = json.loads(on_disk).get("updated")
    except FileNotFoundError:
        on_disk = None
    if previous is not None and not isinstance(previous, str):
        raise Failure("%s: updated is not a string" % path)
    if previous is not None and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", previous):
        raise Failure("%s: updated %r is not an RFC 3339 UTC time with seconds" % (path, previous))
    if on_disk is not None and dump(with_updated(table, previous)) == on_disk:
        return
    with open(path, "w") as f:
        f.write(dump(with_updated(table, next_updated(previous, now_utc()))))


# ---- the image index ----

def resolve_index(image, tag):
    """Return (index digest, {platform: manifest digest}) of image:tag."""
    ref = "%s:%s" % (image, tag)
    raw = run("docker", "buildx", "imagetools", "inspect", "--raw", ref).stdout
    index = json.loads(raw)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    found = {}
    for m in index.get("manifests", []):
        p = m.get("platform", {})
        plat = "%s/%s" % (p.get("os"), p.get("architecture"))
        if plat in PLATFORMS and "vnd.docker.reference.type" not in m.get("annotations", {}):
            if plat in found:
                raise Failure("%s lists %s twice" % (ref, plat))
            found[plat] = m["digest"]
    if set(found) != set(PLATFORMS):
        raise Failure("%s does not have both platforms: %s" % (ref, sorted(found)))
    return digest, found


# ---- running the image ----

def docker_run(pinned, platform, *args, user=None):
    """Run args[0] of the image with no network, as user ("uid:gid") when given."""
    who = ["--user", user] if user else []
    return run("docker", "run", "--rm", "--platform", platform, "--network", "none", *who, "--entrypoint", args[0], pinned, *args[1:]).stdout.decode().strip()


def exact_versions(row, pinned, platform):
    """Return (language version, pip version) the image reports for a platform;
    for a Ruby image the second is the RubyGems version, and for a Composer
    image the version is Composer's and the second is the tuple of the PHP
    version and the plugin and runtime API versions."""
    if row["kind"] == "node":
        out = docker_run(pinned, platform, "node", "--version")
        if not out.startswith("v"):
            raise Failure("node --version printed %r" % out)
        return out[1:], ""
    if row["kind"] == "golang":
        out = docker_run(pinned, platform, "go", "version")
        f = out.split()
        if len(f) != 4 or f[:2] != ["go", "version"] or not f[2].startswith("go") or f[3] != platform:
            raise Failure("go version printed %r" % out)
        return f[2][2:], ""
    if row["kind"] == "ruby":
        return ruby_versions(row, pinned, platform)
    if row["kind"] == "composer":
        return composer_versions(row, pinned, platform)
    if row["kind"] == "apk":
        return apk_versions(row, pinned, platform)
    if row["kind"] != "python":
        raise Failure("%s: no way to read the version of a %s image" % (row.get("id"), row["kind"]))
    py = "python" + row["series"]
    out = docker_run(pinned, platform, py, "--version")
    if not out.startswith("Python "):
        raise Failure("%s --version printed %r" % (py, out))
    pip = docker_run(pinned, platform, py, "-m", "pip", "--version").split()
    if len(pip) < 2 or pip[0] != "pip":
        raise Failure("pip --version printed %r" % " ".join(pip))
    return out.split()[1], pip[1]


# The apk of the official alpine image, which the work program starts by its
# absolute path.
APK_FILE = "/sbin/apk"
APK_VERSION_RE = re.compile(r"^(apk-tools ([0-9]+)\.[0-9][0-9A-Za-z._-]*), compiled for ")
ALPINE_RELEASE_RE = re.compile(r"^3\.[0-9]+\.[0-9]+$")


def apk_versions(row, pinned, platform):
    """Return (Alpine version, apk-tools version) the image reports for a
    platform; apk-tools must be of the series of the row. The architecture apk
    names after its version is left out: the platforms of one image are
    compared by what is returned."""
    release = docker_run(pinned, platform, "cat", "/etc/alpine-release")
    if not ALPINE_RELEASE_RE.match(release):
        raise Failure("%s %s: /etc/alpine-release holds %r" % (row["id"], platform, release))
    line = docker_run(pinned, platform, APK_FILE, "--version").split("\n")[0]
    m = APK_VERSION_RE.match(line)
    if not m or m.group(2) != row["series"]:
        raise Failure("%s %s: apk --version printed %r, not apk-tools %s" % (row["id"], platform, line, row["series"]))
    return release, m.group(1)


def follow_alpine_latest(row):
    """Move the apk3 row to the series alpine:latest is: its tag becomes 3.N
    and the digests are resolved again by resolve_row. Any other row is left."""
    if row["id"] != "apk3":
        return
    latest = resolve_index(row["image"], "latest")[0]
    plat = "linux/amd64"
    pinned = "%s@%s" % (row["image"], resolve_index(row["image"], "latest")[1][plat])
    run("docker", "pull", "--quiet", "--platform", plat, pinned)
    release = docker_run(pinned, plat, "cat", "/etc/alpine-release")
    if not ALPINE_RELEASE_RE.match(release):
        raise Failure("alpine:latest: /etc/alpine-release holds %r" % release)
    series_tag = ".".join(release.split(".")[:2])
    if resolve_index(row["image"], series_tag)[0] != latest:
        raise Failure("alpine:%s is not the image alpine:latest points at" % series_tag)
    row["tag"] = series_tag


# The places of the official ruby images the work program fixes: the ruby
# executable, the default gem directory of a series and the directory of
# RubyGems' system-wide gemrc.
RUBY_EXECUTABLE = "/usr/local/bin/ruby"
RUBY_DEFAULT_GEM_DIR = "/usr/local/lib/ruby/gems/%s.0"
RUBY_SYSCONFDIR = "/usr/local/etc"
RUBY_GEMRC = RUBY_SYSCONFDIR + "/gemrc"
RUBY_FACTS_SCRIPT = ('require "etc"; puts RUBY_VERSION; puts Gem::VERSION; puts RbConfig.ruby; '
                     'puts Gem.default_dir; puts Etc.sysconfdir; puts File.directory?(Gem.default_dir)')
# The work program reads the gemrc as the job user and hashes at most this many
# bytes of it.
GEMRC_MAX_BYTES = 32 << 20
# A system-wide gemrc is read as default arguments of the gem command only when
# it is one line, "gem:", with these flags: the others change where gems come
# from or go to.
GEMRC_FLAGS = ("--no-document", "--document", "--no-rdoc", "--no-ri")
GEMRC_LINE_RE = re.compile(r"^gem:[ \t]+(--[a-z-]+(?:[ \t]+--[a-z-]+)*)[ \t]*$")


def ruby_versions(row, pinned, platform):
    """Return (Ruby version, RubyGems version) the image reports for a
    platform, after checking the places the work program fixes."""
    out = docker_run(pinned, platform, RUBY_EXECUTABLE, "-e", RUBY_FACTS_SCRIPT, user=JOB_USER).split("\n")
    if len(out) != 6:
        raise Failure("ruby printed %r" % out)
    version, rubygems, exe, default_dir, sysconfdir, default_dir_exists = out
    if default_dir_exists != "true":
        raise Failure("%s %s: the default gem directory %s is not a directory" % (row["id"], platform, default_dir))
    want = (RUBY_EXECUTABLE, RUBY_DEFAULT_GEM_DIR % row["series"], RUBY_SYSCONFDIR)
    if (exe, default_dir, sysconfdir) != want:
        raise Failure("%s %s: the ruby executable, the default gem directory and the system configuration directory are %s, not %s"
                      % (row["id"], platform, (exe, default_dir, sysconfdir), want))
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", rubygems):
        raise Failure("ruby printed the versions %r and %r" % (version, rubygems))
    return version, rubygems


# The places of the official composer image the work program fixes: the php
# executable and the Composer file, which php runs directly.
COMPOSER_PHP = "/usr/local/bin/php"
COMPOSER_FILE = "/usr/bin/composer"
# The Composer file is loaded as a phar and its autoloader is required; no
# command of Composer runs. The path of the file is the first argument.
COMPOSER_FACTS_SCRIPT = ('Phar::loadPhar($argv[1], "composer.phar");\n'
                         'require "phar://composer.phar/vendor/autoload.php";\n'
                         'echo "php=", PHP_VERSION, "\\n";\n'
                         'echo "composer=", Composer\\Composer::VERSION, "\\n";\n'
                         'echo "plugin_api=", Composer\\Plugin\\PluginInterface::PLUGIN_API_VERSION, "\\n";\n'
                         'echo "runtime_api=", Composer\\Composer::RUNTIME_API_VERSION, "\\n";\n')
COMPOSER_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
def composer_versions(row, pinned, platform):
    """Return (Composer version, (PHP version, plugin API version, runtime API
    version)) the image reports for a platform, read from the constants of the
    Composer file by the image's own php."""
    out = docker_run(pinned, platform, COMPOSER_PHP, "-r", COMPOSER_FACTS_SCRIPT, COMPOSER_FILE, user=JOB_USER)
    facts = {}
    for line in out.split("\n"):
        key, sep, val = line.partition("=")
        if not sep or key in facts or key not in ("php", "composer", "plugin_api", "runtime_api"):
            raise Failure("%s %s: php printed %r" % (row["id"], platform, out))
        facts[key] = val
    if set(facts) != {"php", "composer", "plugin_api", "runtime_api"}:
        raise Failure("%s %s: php printed %r" % (row["id"], platform, out))
    for key, val in facts.items():
        if not COMPOSER_VERSION_RE.match(val):
            raise Failure("%s %s: php printed %r as %s" % (row["id"], platform, val, key))
    return facts["composer"], (facts["php"], facts["plugin_api"], facts["runtime_api"])


def check_gemrc(content):
    """Refuse a system-wide gemrc that holds more than default arguments of the
    gem command."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        raise Failure("the gemrc of the image is not UTF-8")
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = GEMRC_LINE_RE.match(line)
        if m is None:
            raise Failure("the gemrc of the image holds %r, which is not a default argument of the gem command" % line)
        bad = [f for f in m.group(1).split() if f not in GEMRC_FLAGS]
        if bad:
            raise Failure("the gemrc of the image holds the argument(s) %s the table does not allow" % bad)


# Run by the image's ruby as the job user: the path is looked at before it is
# opened, so a FIFO or a device is not read, and only a path that does not exist
# (ENOENT) is reported as absent; any other failure ends the script with an error.
GEMRC_READ_SCRIPT = (
    'f, max = ARGV[0], ARGV[1].to_i\n'
    'begin\n  st = File.lstat(f)\nrescue Errno::ENOENT\n  exit 4\nend\n'
    'puts "#{st.ftype}|#{st.nlink}|#{st.size}"\n'
    'exit 0 unless st.file?\n'
    'File.open(f, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) { |io| print io.read(max) }\n')


def gemrc_content(row, pinned, platform):
    """Return the bytes of the image's system-wide gemrc, or None when the
    path does not exist. The file has to be what the work program can read: a
    regular file with one link that the job user can read, within the size the
    program hashes. Its content is checked too."""
    rid = row["id"]
    probe = run("docker", "run", "--rm", "--platform", platform, "--network", "none", "--user", JOB_USER,
                "--entrypoint", RUBY_EXECUTABLE, pinned, "-e", GEMRC_READ_SCRIPT, RUBY_GEMRC, str(GEMRC_MAX_BYTES + 1), check=False)
    if probe.returncode == 4:
        return None
    if probe.returncode != 0:
        raise Failure("%s %s: %s cannot be looked at or read by the job user (%d)" % (rid, platform, RUBY_GEMRC, probe.returncode))
    head, _, content = probe.stdout.partition(b"\n")
    fields = head.decode(errors="replace").split("|")
    if len(fields) != 3 or fields[0] != "file":
        raise Failure("%s %s: %s is not a regular file (%s)" % (rid, platform, RUBY_GEMRC, head.decode(errors="replace")))
    if fields[1] != "1":
        raise Failure("%s %s: %s has %s links, not one" % (rid, platform, RUBY_GEMRC, fields[1]))
    if not fields[2].isdigit() or int(fields[2]) > GEMRC_MAX_BYTES or len(content) != int(fields[2]):
        raise Failure("%s %s: %s is larger than %d bytes or changed while it was read" % (rid, platform, RUBY_GEMRC, GEMRC_MAX_BYTES))
    check_gemrc(content)
    return content


def gemrc_sha256(row, pinned, platform):
    """Return the sha256 of the image's system-wide gemrc, or "" when it has
    none."""
    content = gemrc_content(row, pinned, platform)
    return "" if content is None else hashlib.sha256(content).hexdigest()


def image_config(pinned, platform):
    """Return the image configuration of pinned, a single-platform manifest
    reference, after checking that the image is of that platform."""
    info = json.loads(run("docker", "image", "inspect", "--format", "{{json .}}", pinned).stdout)
    got = "%s/%s" % (info.get("Os"), info.get("Architecture"))
    if got != platform:
        raise Failure("%s: docker image inspect gave the %s image, not %s" % (pinned, got, platform))
    return info.get("Config") or {}


# ---- the final filesystem ----

def writable_by_job(member):
    """Whether the job user could write the entry, from the tar header alone."""
    if member.issym():
        return member.uid == JOB_UID
    if member.uid == JOB_UID:
        return True
    if member.mode & 0o002:
        return True
    if member.gid == JOB_UID and member.mode & 0o020:
        return True
    acl = member.pax_headers.get("SCHILY.acl.access", "")
    return any(("user:%d:" % JOB_UID) in e and "w" in e.split(":")[-1] for e in acl.split(",") if e)


def scan_stream(fileobj):
    """Return the entries of a filesystem tar the job user could write."""
    found = []
    with tarfile.open(fileobj=fileobj, mode="r|") as tf:
        for m in tf:
            if writable_by_job(m):
                name = m.name[2:] if m.name.startswith("./") else m.name
                found.append("/" + name.rstrip("/"))
    return found


# The engine mounts these when it starts a container; their contents are not
# part of the image.
ENGINE_PATHS = ("/proc", "/sys", "/dev")


def top_paths(paths):
    """Keep the entries not below another entry of the list, and leave out the
    engine's own mount points."""
    out = []
    for p in sorted(set(paths)):
        if any(p == e or p.startswith(e + "/") for e in ENGINE_PATHS):
            continue
        if not any(p == q or p.startswith(q + "/") for q in out):
            out.append(p)
    return out


def scan_image(pinned, platform):
    cid = run("docker", "create", "--platform", platform, pinned).stdout.decode().strip()
    try:
        exp = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        found = scan_stream(exp.stdout)
        exp.stdout.close()
        if exp.wait() != 0:
            raise Failure("docker export failed")
    finally:
        run("docker", "rm", "-f", cid, check=False)
    return top_paths(found)


# ---- Trivy ----

def trivy(pinned, platform):
    """Return the findings Trivy reports for the image. A scan that cannot be
    made or read is a Failure: an image that was not checked is not pinned."""
    p = run("docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock", TRIVY_IMAGE, "image", "--quiet",
            "--platform", platform, "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--format", "json", pinned,
            check=False)
    if p.returncode != 0:
        raise Failure("Trivy could not scan %s (%d): %s" % (pinned, p.returncode, p.stderr.decode(errors="replace").strip()[-300:]))
    try:
        results = json.loads(p.stdout).get("Results") or []
    except (ValueError, AttributeError) as e:
        raise Failure("Trivy's report for %s cannot be read: %s" % (pinned, e))
    findings = []
    for r in results:
        for v in r.get("Vulnerabilities") or []:
            findings.append((v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion", ""), v.get("FixedVersion", ""), v.get("Severity", "")))
    return findings


# ---- support dates and new series ----

def fetch_json(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def cycles_of(kind):
    """Return {series: entry} of the release cycles endoflife.date lists."""
    return {str(c["cycle"]): c for c in fetch_json(EOL_API % KINDS[kind]["product"])}


DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


def is_date(v):
    """Whether v is a calendar date written YYYY-MM-DD."""
    if not isinstance(v, str) or not DATE_RE.match(v):
        return False
    try:
        datetime.date.fromisoformat(v)
    except ValueError:
        return False
    return True


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def today_utc(now=None):
    """Today's date in UTC, the zone the build judges the end of support in."""
    now = now or now_utc()
    return now.astimezone(datetime.timezone.utc).date().isoformat()


def support_state(kind, entry, today):
    """The maintenance state of a cycle on the date today (ISO date)."""
    if is_date(entry.get("eol")) and entry["eol"] < today:
        return "end_of_life"
    if kind in ("golang", "rust", "ruby"):
        # Go supports a series until two newer ones are released, Rust
        # supports the newest release only, and Ruby supports a series until
        # the date endoflife.date gives as its end.
        return "supported"
    if kind == "node":
        in_support = is_date(entry.get("support")) and today < entry["support"]
        if not is_date(entry.get("lts")):
            # A series that never enters long-term support.
            return "current" if in_support else "maintenance"
        if today < entry["lts"]:
            return "current"
        return "lts" if in_support else "maintenance"
    if is_date(entry.get("support")) and today < entry["support"]:
        return "bugfix"
    return "security"


def optional_date(entry, key):
    """Return the date an optional field of a cycle holds, or None when the
    field is absent or false (endoflife.date's way to say there is none). Any
    other value that is not a calendar date, an explicit null included, is a
    Failure: it is not read as "none"."""
    if key not in entry:
        return None
    v = entry[key]
    if v is False:
        return None
    if is_date(v):
        return v
    raise Failure("endoflife.date gives %r as %s of %s" % (v, key, entry.get("cycle")))


def with_estimated_eol(kind, entry):
    """endoflife.date gives a Go series that is still supported no end date
    (false), because it ends when the second newer series is released. The end
    is then taken to be one year after the release, the interval of two
    six-monthly releases; it is replaced by the published date when there is
    one. A Rust release is supported until the next one, which comes six weeks
    after it, and the newest has no end date either; its end is taken to be
    six weeks after the release."""
    released = entry.get("releaseDate")
    if kind not in ("golang", "rust") or entry.get("eol") is not False or not is_date(released):
        return entry
    d = datetime.date.fromisoformat(released)
    if kind == "rust":
        return dict(entry, eol=(d + datetime.timedelta(weeks=RUST_RELEASE_WEEKS)).isoformat())
    try:
        end = d.replace(year=d.year + 1)
    except ValueError:
        end = d.replace(year=d.year + 1, day=28)
    return dict(entry, eol=end.isoformat())


def support_facts(kind, entry, today):
    """Return the fields of a row that endoflife.date decides for a cycle: the
    end of support, the start of long-term support (Node.js) and the state.
    The answer has to hold together: the release date and the end of support
    are dates, any other date is a date or false, and release <= start of
    long-term support <= end of support. Otherwise a Failure is raised and none
    of the cycle's answer is used."""
    entry = with_estimated_eol(kind, entry)
    cycle = entry.get("cycle")
    released, eol = entry.get("releaseDate"), entry.get("eol")
    if not is_date(released):
        raise Failure("endoflife.date gives %r as the release date of %s %s" % (released, kind, cycle))
    if not is_date(eol):
        raise Failure("endoflife.date gives %r as the end of support of %s %s" % (eol, kind, cycle))
    lts = optional_date(entry, "lts")
    if entry.get("support") is not True:
        optional_date(entry, "support")
    if released > eol:
        raise Failure("%s %s is released (%s) after its end of support (%s)" % (kind, cycle, released, eol))
    if lts and (lts < released or lts > eol):
        raise Failure("%s %s starts long-term support (%s) outside its release (%s) and end of support (%s)" % (kind, cycle, lts, released, eol))
    facts = {"eol": eol, "support": support_state(kind, entry, today)}
    if kind == "node" and lts:
        facts["lts_from"] = lts
    return facts


def kind_support_dates(kind, today, out):
    """Add the facts of every series of kind that endoflife.date lists to out."""
    k = KINDS[kind]
    for series, entry in cycles_of(kind).items():
        entry = with_estimated_eol(kind, entry)
        if series.startswith(k["prefix"]) and (kind != "node" or series.isdigit()) and entry.get("eol") is not None and not isinstance(entry["eol"], bool):
            try:
                out[kind + series] = support_facts(kind, entry, today)
            except Failure as e:
                print("support dates of %s%s skipped: %s" % (kind, series, e), file=sys.stderr)


def support_dates(today):
    """Return {runtime id: facts} from endoflife.date. The dates are refreshed
    when they can be read; a failure to read them is reported and leaves the
    rows as they are. Node.js, Python and Go are refreshed together: when any of
    them cannot be read none is. Ruby is read on its own, so a failure of one
    side leaves the other as it is."""
    out = {}
    try:
        for kind in KINDS:
            if kind != "ruby":
                kind_support_dates(kind, today, out)
    except Exception as e:
        print("support dates not refreshed: %s" % e, file=sys.stderr)
        out = {}
    ruby = {}
    try:
        kind_support_dates("ruby", today, ruby)
    except Exception as e:
        print("support dates of ruby not refreshed: %s" % e, file=sys.stderr)
        ruby = {}
    out.update(ruby)
    return out


def series_key(kind, series):
    """Order key of a series: 24 -> (24,), 3.15 -> (3, 15)."""
    return tuple(int(p) for p in series.split("."))


def tag_exists(kind, series):
    """Whether the official image has the series tag. Only a 404 means it has
    not; any other failure to ask is a Failure."""
    k = KINDS[kind]
    url = HUB_TAG % (k["image"], k["tag"] % series)
    try:
        with urllib.request.urlopen(url, timeout=30):
            return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise Failure("Docker Hub answered %d for %s" % (e.code, url))
    except OSError as e:
        raise Failure("Docker Hub could not be asked about %s: %s" % (url, e))


def new_series(table, kind, cycles, today, exists=None):
    """Return (series, facts) of the series newer than every series of the
    table that have been released, are in support, and have an official image
    tag, oldest first."""
    exists = exists or tag_exists
    have = [series_key(kind, r["series"]) for r in table["runtimes"] if r["kind"] == kind]
    top = max(have) if have else ()
    found = []
    for series, entry in cycles.items():
        k = KINDS[kind]
        if not series.startswith(k["prefix"]) or (kind == "node" and not series.isdigit()):
            continue
        if series_key(kind, series) <= top:
            continue
        released = entry.get("releaseDate")
        if not is_date(released) or released > today:
            continue
        entry = with_estimated_eol(kind, entry)
        if not is_date(entry.get("eol")) or entry["eol"] < today:
            continue
        try:
            facts = support_facts(kind, entry, today)
        except Failure as e:
            # An answer that does not hold together adds no row.
            print("%s%s not added: %s" % (kind, series, e), file=sys.stderr)
            continue
        if not exists(kind, series):
            continue
        found.append((series, facts))
    found.sort(key=lambda f: series_key(kind, f[0]))
    return found


def skeleton(kind, series, facts, today):
    """The row of a new series, before its image has been resolved."""
    k = KINDS[kind]
    row = {"id": kind + series, "kind": kind, "series": series, "image": k["image"], "tag": k["tag"] % series,
           "covered_paths": STANDARD_COVERED_PATHS + EXTRA_COVERED_PATHS.get(kind, []), "volumes_empty": True, "healthcheck": False,
           "checked": today, "tested": {}}
    row.update(facts)
    return row


def ordered(row):
    """The row with its fields in the order the table is written in."""
    extra = sorted(k for k in row if k not in FIELD_ORDER)
    return {k: row[k] for k in FIELD_ORDER + extra if k in row}


# ---- Gradle images ----
#
# One row for each pair of a Gradle version and a JDK. Nothing is pulled: the
# registry's API gives the index, the manifest of each platform and the image
# configuration, which is all a row records. The paths the job user could write
# are not scanned for these rows; the table records the ones found in the
# official images (GRADLE_COVERED_PATHS), and the configuration is required to
# declare no volume beyond GRADLE_VOLUMES.

GRADLE_VERSIONS = "https://services.gradle.org/versions/all"
GRADLE_IMAGE = "gradle"
GRADLE_MAJORS = ("8", "9")
# The lowest Gradle version that runs on a JDK, from Gradle's compatibility matrix.
GRADLE_MIN_VERSION = {"17": (8, 0), "21": (8, 5), "25": (9, 1, 0)}
GRADLE_JAVA_HOME = "/opt/java/openjdk"
GRADLE_VOLUMES = ["/home/gradle/.gradle"]
GRADLE_COVERED_PATHS = ["/home/gradle", "/home/gradle/.gradle", "/run/lock", "/tmp", "/var/lib/pebble/default", "/var/tmp"]
REGISTRY = "https://registry-1.docker.io"
REGISTRY_AUTH = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/%s:pull"
MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])
GRADLE_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def version_key(v):
    return tuple(int(p) for p in v.split("."))


def final_gradle_versions(entries):
    """The versions of the Gradle majors in GRADLE_MAJORS that are releases: not
    a snapshot, nightly, release candidate, milestone or broken release."""
    out = set()
    for e in entries:
        v = e.get("version", "")
        if not GRADLE_VERSION_RE.match(v) or v.split(".")[0] not in GRADLE_MAJORS:
            continue
        if any(e.get(k) for k in ("snapshot", "nightly", "releaseNightly", "broken", "activeRc", "rcFor", "milestoneFor")):
            continue
        out.add(v)
    return sorted(out, key=version_key)


def gradle_pairs(versions):
    """The (version, JDK) pairs on which the version of Gradle itself runs."""
    return [(v, jdk) for v in versions for jdk in GRADLE_MIN_VERSION if version_key(v) >= GRADLE_MIN_VERSION[jdk]]


def gradle_row_id(version, jdk):
    return "gradle%s-jdk%s" % (version, jdk)


def gradle_skeleton(version, jdk, today):
    tag = "%s-jdk%s" % (version, jdk)
    return {"id": gradle_row_id(version, jdk), "kind": "gradle", "series": version.split(".")[0], "version": version, "jdk": jdk,
            "image": GRADLE_IMAGE, "tag": tag, "exact_tag": tag,
            "covered_paths": list(GRADLE_COVERED_PATHS), "volumes": list(GRADLE_VOLUMES), "healthcheck": False,
            "checked": today, "tested": {}}


class NoRedirectAuth(urllib.request.HTTPRedirectHandler):
    """Follow redirects without the registry's token: the blob stores the
    registry redirects to take their own signature and refuse another."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


class Registry:
    """The part of the Docker registry API the Gradle rows need, for the
    official images of Docker Hub. A pull token is asked for once per
    repository; DOCKERHUB_USERNAME and DOCKERHUB_TOKEN, when set, are used to
    get it, which raises the limit on requests."""

    def __init__(self, opener=None):
        self.opener = opener or urllib.request.build_opener(NoRedirectAuth)
        self.tokens = {}

    def token(self, repo):
        if repo not in self.tokens:
            req = urllib.request.Request(REGISTRY_AUTH % repo)
            user, pw = os.environ.get("DOCKERHUB_USERNAME"), os.environ.get("DOCKERHUB_TOKEN")
            if user and pw:
                import base64
                req.add_header("Authorization", "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode())
            self.tokens[repo] = json.load(self.opener.open(req, timeout=30))["token"]
        return self.tokens[repo]

    def head(self, repo, tag):
        """Return the digest the tag of library/<repo> points at, or None when
        there is no such tag. A HEAD request is not counted against the limit
        on pulls."""
        req = urllib.request.Request("%s/v2/library/%s/manifests/%s" % (REGISTRY, repo, tag), method="HEAD")
        req.add_header("Authorization", "Bearer " + self.token(repo))
        req.add_header("Accept", MANIFEST_TYPES)
        try:
            with self.opener.open(req, timeout=30) as r:
                return r.headers.get("Docker-Content-Digest")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code == 429:
                raise RateLimited("Docker Hub's limit on requests was reached asking for the tag %s/%s" % (repo, tag))
            raise Failure("the registry answered %d for the tag %s/%s" % (e.code, repo, tag))
        except OSError as e:
            raise Failure("the registry could not be asked about the tag %s/%s: %s" % (repo, tag, e))

    def get(self, repo, kind, ref):
        """Return (status, headers, body) of a manifest (kind "manifests") or
        blob (kind "blobs") of library/<repo>. 404 is an answer; a limit on
        requests or any other failure is a Failure."""
        req = urllib.request.Request("%s/v2/library/%s/%s/%s" % (REGISTRY, repo, kind, ref))
        req.add_header("Authorization", "Bearer " + self.token(repo))
        req.add_header("Accept", MANIFEST_TYPES)
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, {}, b""
            if e.code == 429:
                raise RateLimited("Docker Hub's limit on requests was reached asking for %s/%s" % (repo, ref))
            raise Failure("the registry answered %d for %s/%s" % (e.code, repo, ref))
        except OSError as e:
            raise Failure("the registry could not be asked about %s/%s: %s" % (repo, ref, e))


def gradle_image(registry, tag):
    return official_image(registry, GRADLE_IMAGE, tag)


def official_image(registry, repo, tag):
    """Return (index digest, {platform: manifest digest}, {platform: image
    config}) of the official image repo:tag, or None when the tag does not
    exist. The image needs both platforms. The configuration of each is read
    from its config blob."""
    status, _, raw = registry.get(repo, "manifests", tag)
    if status == 404:
        return None
    index = json.loads(raw)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    found = {}
    for m in index.get("manifests", []):
        p = m.get("platform", {})
        plat = "%s/%s" % (p.get("os"), p.get("architecture"))
        if plat in PLATFORMS and "vnd.docker.reference.type" not in m.get("annotations", {}):
            if plat in found:
                raise Failure("%s:%s lists %s twice" % (repo, tag, plat))
            if not DIGEST_RE.match(m.get("digest", "")):
                raise Failure("%s:%s lists %s with the digest %r" % (repo, tag, plat, m.get("digest")))
            found[plat] = m["digest"]
    if set(found) != set(PLATFORMS):
        # A tag of one platform only is not a row: both are needed.
        return None
    configs = {}
    for plat, d in found.items():
        status, _, body = registry.get(repo, "manifests", d)
        if status != 200:
            raise Failure("%s:%s: the manifest %s of %s is not served (%d)" % (repo, tag, d, plat, status))
        if "sha256:" + hashlib.sha256(body).hexdigest() != d:
            raise Failure("%s:%s: the manifest of %s does not match its digest %s" % (repo, tag, plat, d))
        cfg_digest = json.loads(body).get("config", {}).get("digest", "")
        if not DIGEST_RE.match(cfg_digest):
            raise Failure("%s:%s: the manifest of %s has no config digest" % (repo, tag, plat))
        status, _, blob = registry.get(repo, "blobs", cfg_digest)
        if status != 200 or "sha256:" + hashlib.sha256(blob).hexdigest() != cfg_digest:
            raise Failure("%s:%s: the configuration of %s cannot be read or does not match its digest" % (repo, tag, plat))
        cfg = json.loads(blob)
        got = "%s/%s" % (cfg.get("os"), cfg.get("architecture"))
        if got != plat:
            raise Failure("%s:%s: the configuration of %s is of %s" % (repo, tag, plat, got))
        configs[plat] = cfg.get("config") or {}
    return digest, found, configs


def check_gradle_config(row, plat, cfg):
    """A Gradle image is a row only when its configuration says what the table
    records: the Gradle version and the JDK location in its environment, no
    health check, and no volume other than the one the table covers."""
    rid = row["id"]
    env = dict(e.split("=", 1) for e in cfg.get("Env") or [])
    if env.get("GRADLE_VERSION") != row["version"]:
        raise Failure("%s %s: GRADLE_VERSION is %r, the row is for %s" % (rid, plat, env.get("GRADLE_VERSION"), row["version"]))
    if env.get("JAVA_HOME") != GRADLE_JAVA_HOME:
        raise Failure("%s %s: JAVA_HOME is %r, not %s" % (rid, plat, env.get("JAVA_HOME"), GRADLE_JAVA_HOME))
    if not re.match(r"^jdk-%s[.+]" % row["jdk"], env.get("JAVA_VERSION", "")):
        raise Failure("%s %s: JAVA_VERSION is %r, the row is for JDK %s" % (rid, plat, env.get("JAVA_VERSION"), row["jdk"]))
    if cfg.get("Healthcheck"):
        raise Failure("%s %s declares a health check" % (rid, plat))
    extra = sorted(set(cfg.get("Volumes") or {}) - set(GRADLE_VOLUMES))
    if extra:
        raise Failure("%s %s declares volumes the table does not cover: %s" % (rid, plat, extra))


def resolve_gradle_row(registry, row, today, report):
    """Return the row as the registry has it now, or None when the tag does not
    exist (both platforms are needed). The row is kept as it is when the tag
    still points at its index digest."""
    rid = row["id"]
    if row.get("index_digest") and registry.head(GRADLE_IMAGE, row["tag"]) == row["index_digest"]:
        return dict(row, checked=today)
    found = gradle_image(registry, row["tag"])
    if found is None:
        report.append("- %s: no image for both platforms under the tag %s" % (rid, row["tag"]))
        return None
    index, manifests, configs = found
    if not row.get("index_digest"):
        # The tag of a release that later had patch releases (8.0, 8.1, 8.2)
        # points at the newest patch release: the image is not the exact
        # version of the row.
        for plat, cfg in configs.items():
            env = dict(e.split("=", 1) for e in cfg.get("Env") or [])
            if env.get("GRADLE_VERSION") != row["version"]:
                report.append("- %s: the tag %s is the image of Gradle %s, not of %s" % (rid, row["tag"], env.get("GRADLE_VERSION"), row["version"]))
                return None
    for plat, cfg in configs.items():
        check_gradle_config(row, plat, cfg)
    new = dict(row)
    new.update(index_digest=index, platforms=manifests, checked=today)
    if (index, manifests) != (row.get("index_digest"), row.get("platforms")):
        new["tested"] = {}
        report.append("- %s: %s" % (rid, ("added, " if "index_digest" not in row else "image changed, ") + index[:19]))
    return new


def cmd_resolve_gradle(table, only, today, report, registry=None, versions=None):
    """Add the Gradle rows that are missing and refresh the others. Returns
    whether the table changed. When the registry's limit on pulls is reached
    the rows done so far are kept and the pairs left are reported: the next run
    goes on from them, because a row whose tag still has its digest costs no
    pull. Any other failure ends the run with the table as it was."""
    registry = registry or Registry()
    if versions is None:
        versions = final_gradle_versions(fetch_json(GRADLE_VERSIONS))
    rows = table["runtimes"]
    by_id = {r["id"]: r for r in rows}
    changed = False
    for version, jdk in gradle_pairs(versions):
        rid = gradle_row_id(version, jdk)
        if only is not None and rid not in only:
            continue
        old = by_id.get(rid)
        row = old or gradle_skeleton(version, jdk, today)
        try:
            new = resolve_gradle_row(registry, row, today, report)
        except RateLimited as e:
            left = [gradle_row_id(*p) for p in gradle_pairs(versions) if (only is None or gradle_row_id(*p) in only)]
            left = left[left.index(rid):]
            report.append("- stopped at %s: %s; %d row(s) not looked at yet (set DOCKERHUB_USERNAME and DOCKERHUB_TOKEN, or run again later)" % (rid, e, len(left)))
            print("warning: " + report[-1], file=sys.stderr)
            break
        if new is None:
            continue
        if old is None:
            rows.append(ordered(new))
            by_id[rid] = rows[-1]
            changed = True
        else:
            if {k: v for k, v in new.items() if k != "checked"} != {k: v for k, v in old.items() if k != "checked"}:
                changed = True
            old.clear()
            old.update(ordered(new))
    return changed


# ---- Rust image ----
#
# One row, for the newest stable release of Rust, which is the only one Rust
# supports. Like the Gradle rows it is made without pulling a layer. The paths
# the job user could write are not scanned: the table records the three the
# official images leave writable by everyone, and the toolchain directories the
# Rust image also leaves writable are kept from the job by a read-only root
# filesystem, which the work program requires of a Rust container.

RUST_IMAGE = "rust"
RUST_TAG = "%s-slim-trixie"
RUST_RELEASE_WEEKS = 6
RUST_VERSION_RE = re.compile(r"^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
# The toolchain directories the work program finds cargo and rustc in; the
# absolute paths are made from them, so the image has to keep them there.
RUST_HOMES = {"RUSTUP_HOME": "/usr/local/rustup", "CARGO_HOME": "/usr/local/cargo"}


def rust_stable():
    """The version (1.100.0) static.rust-lang.org gives as the stable release."""
    try:
        with urllib.request.urlopen(RUST_CHANNEL, timeout=30) as r:
            version = tomllib.load(r)["pkg"]["rust"]["version"]
    except Exception as e:
        raise Failure("the stable release of Rust cannot be read from %s: %s" % (RUST_CHANNEL, e))
    v = version.split(" ")[0] if isinstance(version, str) else ""
    if not RUST_VERSION_RE.match(v):
        raise Failure("%s gives %r as the stable version of Rust" % (RUST_CHANNEL, version))
    return v


def rust_series(version):
    return ".".join(version.split(".")[:2])


def rust_facts(version, today):
    """The end of support and the state of the release series of version, from
    endoflife.date."""
    series = rust_series(version)
    try:
        entry = next((c for c in fetch_json(EOL_API % "rust") if str(c.get("cycle")) == series), None)
    except Exception as e:
        raise Failure("endoflife.date cannot be read for Rust %s: %s" % (series, e))
    if entry is None:
        raise Failure("endoflife.date lists no Rust %s" % series)
    return support_facts("rust", entry, today)


def rust_skeleton(version, facts, today):
    series = rust_series(version)
    tag = RUST_TAG % series
    row = {"id": "rust" + series, "kind": "rust", "series": series, "version": version, "image": RUST_IMAGE, "tag": tag,
           "exact_tag": RUST_TAG % version, "covered_paths": list(STANDARD_COVERED_PATHS), "volumes_empty": True, "healthcheck": False,
           "checked": today, "tested": {}}
    row.update(facts)
    return row


def check_rust_config(row, plat, cfg):
    """A Rust image is a row only when its configuration says what the work
    program relies on: the Rust version, the toolchain directories, no volume
    and no health check."""
    rid = row["id"]
    env = dict(e.split("=", 1) for e in cfg.get("Env") or [])
    if env.get("RUST_VERSION") != row["version"]:
        raise Failure("%s %s: RUST_VERSION is %r, the row is for %s" % (rid, plat, env.get("RUST_VERSION"), row["version"]))
    for k, want in RUST_HOMES.items():
        if env.get(k) != want:
            raise Failure("%s %s: %s is %r, not %s" % (rid, plat, k, env.get(k), want))
    if cfg.get("Volumes"):
        raise Failure("%s %s declares volumes: %s" % (rid, plat, sorted(cfg["Volumes"])))
    if cfg.get("Healthcheck"):
        raise Failure("%s %s declares a health check" % (rid, plat))


def cmd_resolve_rust(table, only, today, report, registry=None, stable=None, facts_of=None):
    """Make the Rust row the newest stable release: a newer release replaces
    the row, and a row whose tag still has its digest is left as it is. Nothing
    changes while the official image lacks the tags of the release, and a row
    is not replaced by one of a newer series while the support dates of that
    series cannot be read: endoflife.date lists a series some time after its
    first release. Returns whether the table changed."""
    # A run named to other rows does not ask the Rust channel, which could
    # otherwise stop it.
    if only is not None and not any(i.startswith("rust") for i in only):
        return False
    registry = registry or Registry()
    version = (stable or rust_stable)()
    rows = table["runtimes"]
    olds = [r for r in rows if r.get("kind") == "rust"]
    if len(olds) > 1:
        raise Failure("the table has %d Rust rows, not one" % len(olds))
    old = olds[0] if olds else None
    rid = "rust" + rust_series(version)
    if only is not None and rid not in only and not (old and old["id"] in only):
        return False
    if old and version_key(old["version"]) > version_key(version):
        raise Failure("the table has Rust %s, newer than the stable release %s" % (old["version"], version))
    row = rust_skeleton(version, {}, today)
    # The image is the release only when both its tags have the same index.
    exact, series = registry.head(RUST_IMAGE, row["exact_tag"]), registry.head(RUST_IMAGE, row["tag"])
    if exact is None or exact != series:
        report.append("- %s: Rust %s is stable but the image has not both of its tags yet%s" % (rid, version, "; the row stays" if old else ""))
        return False
    try:
        facts = (facts_of or rust_facts)(version, today)
    except Failure as e:
        if old is None:
            raise
        if old["id"] != rid:
            # The report is written only when a row changes, so the log of the
            # run says it too.
            print("%s does not replace %s: %s" % (rid, old["id"], e), file=sys.stderr)
            report.append("- %s: Rust %s is stable but its support dates cannot be read yet (%s); the row stays" % (rid, version, e))
            return False
        print("support dates of %s skipped: %s" % (rid, e), file=sys.stderr)
        facts = {k: old[k] for k in ("eol", "support")}
    if facts["support"] != "supported":
        raise Failure("%s is not the supported release: %s" % (rid, facts))
    row.update(facts)
    if old and old["id"] == rid and old.get("index_digest") == exact:
        new = dict(old, checked=today)
        new.update(facts)
    else:
        found = official_image(registry, RUST_IMAGE, row["exact_tag"])
        if found is None:
            raise Failure("rust:%s has not both platforms" % row["exact_tag"])
        index, manifests, configs = found
        if index != exact:
            raise Failure("rust:%s changed while it was read" % row["exact_tag"])
        for plat, cfg in configs.items():
            check_rust_config(row, plat, cfg)
        new = dict(row, index_digest=index, platforms=manifests)
        if old and (old["id"], old.get("index_digest"), old.get("platforms")) == (rid, index, manifests):
            new["tested"] = old.get("tested", {})
        report.append("- %s: %s %s, %s" % (rid, version, "added" if old is None else "replaces %s" % old["version"], index[:19]))
    new = ordered(new)
    if old is not None:
        changed = {k: v for k, v in new.items() if k != "checked"} != {k: v for k, v in old.items() if k != "checked"}
        old.clear()
        old.update(new)
        return changed
    after = max((i for i, r in enumerate(rows) if r.get("kind") != "gradle"), default=-1)
    rows.insert(after + 1, new)
    return True


# ---- the commands ----

IMAGE_FIELDS = ("version", "pip", "rubygems", "gemrc_sha256", "php", "composer_plugin_api", "composer_runtime_api", "exact_tag", "index_digest", "platforms")


def add_new_series(table, only, today, report):
    """Add a skeleton row for each newer series that is released, in support
    and has an official image tag. Returns whether a row was added."""
    added = False
    for kind in KINDS:
        try:
            cycles = cycles_of(kind)
        except Exception as e:
            print("new %s series not looked for: %s" % (kind, e), file=sys.stderr)
            continue
        for series, facts in new_series(table, kind, cycles, today):
            rid = kind + series
            if only and rid not in only:
                continue
            rows = table["runtimes"]
            last = max((i for i, r in enumerate(rows) if r["kind"] == kind), default=len(rows) - 1)
            rows.insert(last + 1, skeleton(kind, series, facts, today))
            report.append("- %s: added (end of support %s, %s)" % (rid, facts["eol"], facts["support"]))
            added = True
    return added


def refresh_facts(row, facts):
    """Set the support fields endoflife.date decides; a month-only date of
    an earlier table is replaced by the full date."""
    row.update(facts)
    row.pop("eol_month_only", None)
    if "lts_from" not in facts:
        row.pop("lts_from", None)


def resolve_row(row, facts, today, report):
    """Run every check on the image of a row and return the row as it is now."""
    rid = row["id"]
    index, manifests = resolve_index(row["image"], row["tag"])
    # Each platform is pulled, run and read by its own manifest digest: a
    # Docker engine without the containerd image store keeps one image per
    # reference, so the index digest cannot name both platforms locally.
    pinned = {plat: "%s@%s" % (row["image"], manifests[plat]) for plat in PLATFORMS}
    versions, gemrcs = set(), set()
    for plat in PLATFORMS:
        run("docker", "pull", "--quiet", "--platform", plat, pinned[plat])
        got = exact_versions(row, pinned[plat], plat)
        versions.add(got)
        cfg = image_config(pinned[plat], plat)
        if cfg.get("Volumes"):
            raise Failure("%s %s declares volumes: %s" % (rid, plat, sorted(cfg["Volumes"])))
        if cfg.get("Healthcheck"):
            raise Failure("%s %s declares a health check" % (rid, plat))
        env = dict(e.split("=", 1) for e in cfg.get("Env") or [])
        key = VERSION_ENV.get(row["kind"])
        if key and env.get(key) != next(iter(versions))[0]:
            raise Failure("%s %s: %s is %r, the executable reports %r" % (rid, plat, key, env.get(key), next(iter(versions))[0]))
        if row["kind"] == "ruby":
            gemrcs.add(gemrc_sha256(row, pinned[plat], plat))
        if row["kind"] == "composer" and env.get("PHP_VERSION") != got[1][0]:
            raise Failure("%s %s: PHP_VERSION is %r, php reports %r" % (rid, plat, env.get("PHP_VERSION"), got[1][0]))
        writable = scan_image(pinned[plat], plat)
        if sorted(writable) != sorted(row["covered_paths"]):
            raise Failure("%s %s: the job user could write %s, the table covers %s" % (rid, plat, writable, row["covered_paths"]))
    if len(versions) != 1:
        raise Failure("%s: the platforms report different versions: %s" % (rid, sorted(versions)))
    if len(gemrcs) > 1:
        raise Failure("%s: the platforms have different gemrc files: %s" % (rid, sorted(gemrcs)))
    version, pip = versions.pop()
    if row["kind"] in ("composer", "apk") and resolve_index(row["image"], version)[0] != index:
        # The exact tag of a Composer image is the version alone.
        raise Failure("%s:%s is not the image %s:%s points at" % (row["image"], version, row["image"], row["tag"]))
    findings = trivy(pinned["linux/amd64"], "linux/amd64")
    if row["kind"] == "composer":
        extra = "php %s, plugin API %s, runtime API %s" % pip
    elif row["kind"] == "apk":
        extra = pip
    else:
        extra = ("rubygems " if row["kind"] == "ruby" else "pip ") + (pip or "-")
    new = dict(row)
    new.update(version=version, index_digest=index, platforms=manifests, exact_tag=version if row["kind"] == "apk" else version + row["tag"][len(row["series"]):])
    if row["kind"] == "python":
        new["pip"] = pip
    if row["kind"] == "ruby":
        new["rubygems"], new["gemrc_sha256"] = pip, gemrcs.pop()
    if row["kind"] == "composer":
        new["php"], new["composer_plugin_api"], new["composer_runtime_api"] = pip
    if facts:
        refresh_facts(new, facts)
    image_changed = any(new.get(f) != row.get(f) for f in IMAGE_FIELDS)
    if image_changed:
        new["tested"] = {}
        report.append("- %s: %s (%s) %s -> %s" % (rid, version, extra, row.get("index_digest", "")[:19], index[:19]))
    elif new != row:
        report.append("- %s: support dates refreshed (end of support %s, %s)" % (rid, new["eol"], new["support"]))
    else:
        # The findings below belong to a row too when its image stays.
        report.append("- %s: unchanged, %s (%s)" % (rid, version, extra))
    new["checked"] = today
    report.append("  - Trivy (HIGH, CRITICAL, fixed): %d finding(s)%s" % (len(findings), "".join("\n    - %s %s %s -> %s" % (f[0], f[1], f[2], f[3]) for f in findings[:20])))
    return new


def cmd_resolve(args):
    table = load(args.table)
    today = today_utc()
    dates = support_dates(today)
    report = ["# Runtime table update", ""]
    changed = add_new_series(table, args.only, today, report)
    for row in table["runtimes"]:
        rid = row["id"]
        if row.get("kind") in ("gradle", "rust"):
            continue
        if args.only and rid not in args.only:
            continue
        if "image" not in row:
            if rid in dates and dates[rid]["eol"] != row["eol"]:
                report.append("- %s: end of support %s -> %s" % (rid, row["eol"], dates[rid]["eol"]))
                row["eol"], changed = dates[rid]["eol"], True
            continue
        follow_alpine_latest(row)
        new = resolve_row(row, dates.get(rid), today, report)
        if {k: v for k, v in new.items() if k != "checked"} != {k: v for k, v in row.items() if k != "checked"}:
            changed = True
        row.clear()
        row.update(ordered(new))
    if cmd_resolve_rust(table, args.only or None, today, report):
        changed = True
    if cmd_resolve_gradle(table, args.only or None, today, report):
        changed = True
        table["runtimes"].sort(key=lambda r: (1, version_key(r["version"]), int(r["jdk"])) if r["kind"] == "gradle" else (0, (), 0))
    if not changed:
        print("no change")
        return 0
    save(args.table, table)
    with open(args.report, "w") as f:
        f.write("\n".join(report) + "\n")
    print("\n".join(report))
    return 0


def cmd_mark_tested(args):
    table = load(args.table)
    for row in table["runtimes"]:
        if row.get("image") and row["id"] in args.only:
            row.setdefault("tested", {})[args.platform] = row["platforms"][args.platform]
    save(args.table, table)
    return 0


def cmd_scan_tar(args):
    with open(args.file, "rb") as f:
        print("\n".join(top_paths(scan_stream(f))))
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("resolve")
    r.add_argument("--table", default=TABLE)
    r.add_argument("--report", default="runtimes-report.md")
    r.add_argument("--only", nargs="*", help="update only these runtime ids")
    r.set_defaults(fn=cmd_resolve)
    m = sub.add_parser("mark-tested")
    m.add_argument("--table", default=TABLE)
    m.add_argument("--platform", default="linux/amd64", choices=PLATFORMS)
    m.add_argument("--only", nargs="+", required=True,
                   help="the runtimes whose fixtures were run; only these are recorded")
    m.set_defaults(fn=cmd_mark_tested)
    s = sub.add_parser("scan-tar")
    s.add_argument("file")
    s.set_defaults(fn=cmd_scan_tar)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except Failure as e:
        print("error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
