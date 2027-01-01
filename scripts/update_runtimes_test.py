import contextlib
import datetime
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request

import update_runtimes as u


# The tests run in the workflow that pulls the images of the table, and Docker
# Hub counts every manifest request of the runner against one limit on pulls,
# so no test may reach the network. A request raises at once; since the script
# turns some failures into a warning, every request is also recorded and the
# run fails at the end when there was one.
_network = {}
_requests = []


def _no_network(name):
    def refuse(*a, **k):
        _requests.append("%s%r" % (name, a))
        raise AssertionError("a unit test tried to reach the network; replace the function that does it")
    return refuse


def setUpModule():
    _network.update(urlopen=urllib.request.urlopen, build_opener=urllib.request.build_opener)
    urllib.request.urlopen = _no_network("urlopen")
    urllib.request.build_opener = _no_network("build_opener")


def tearDownModule():
    urllib.request.urlopen, urllib.request.build_opener = _network["urlopen"], _network["build_opener"]
    if _requests:
        raise AssertionError("unit tests tried to reach the network: %s" % "; ".join(_requests))


def tar_of(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, mode, uid, gid in entries:
            ti = tarfile.TarInfo(name)
            ti.mode, ti.uid, ti.gid = mode, uid, gid
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, "x"
            else:
                ti.size = 0
            tf.addfile(ti, io.BytesIO(b""))
    buf.seek(0)
    return buf


class ScanTest(unittest.TestCase):
    def scan(self, entries):
        return u.top_paths(u.scan_stream(tar_of(entries)))

    def test_world_writable_and_owned_entries_are_found(self):
        got = self.scan([
            ("tmp/", "dir", 0o1777, 0, 0),
            ("var/tmp/", "dir", 0o1777, 0, 0),
            ("var/tmp/x", "file", 0o666, 0, 0),
            ("run/lock/", "dir", 0o1777, 0, 0),
            ("usr/bin/node", "file", 0o755, 0, 0),
            ("home/u/", "dir", 0o755, u.JOB_UID, 0),
            ("srv/g/", "dir", 0o775, 0, u.JOB_UID),
            ("srv/ro/", "dir", 0o755, 0, u.JOB_UID),
        ])
        self.assertEqual(got, ["/home/u", "/run/lock", "/srv/g", "/tmp", "/var/tmp"])

    def test_dot_names_and_engine_paths(self):
        got = self.scan([
            (".dockerenv", "file", 0o666, 0, 0),
            ("./dev/shm/", "dir", 0o1777, 0, 0),
            ("proc/x", "file", 0o666, 0, 0),
        ])
        self.assertEqual(got, ["/.dockerenv"])

    def test_symlinks_count_only_by_owner(self):
        self.assertEqual(self.scan([("a", "sym", 0o777, 0, 0)]), [])
        self.assertEqual(self.scan([("b", "sym", 0o777, u.JOB_UID, 0)]), ["/b"])


class TableTest(unittest.TestCase):
    def test_mark_tested_records_the_platform_digest(self):
        table = {"schema": 1, "runtimes": [
            {"id": "node24", "image": "node", "platforms": {"linux/amd64": "sha256:a", "linux/arm64": "sha256:b"}, "tested": {}},
            {"id": "node20"},
        ]}
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            u.save(p, table)
            args = type("A", (), {"table": p, "platform": "linux/amd64", "only": ["node24"]})()
            u.cmd_mark_tested(args)
            got = u.load(p)
        self.assertEqual(got["runtimes"][0]["tested"], {"linux/amd64": "sha256:a"})
        self.assertNotIn("tested", got["runtimes"][1])

    def test_only_the_named_runtimes_are_recorded(self):
        table = {"schema": 1, "runtimes": [
            {"id": "node24", "image": "node", "platforms": {"linux/amd64": "sha256:a"}, "tested": {}},
            {"id": "node22", "image": "node", "platforms": {"linux/amd64": "sha256:b"}, "tested": {}},
        ]}
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            u.save(p, table)
            u.cmd_mark_tested(type("A", (), {"table": p, "platform": "linux/amd64", "only": ["node24"]})())
            got = u.load(p)
        self.assertEqual(got["runtimes"][1]["tested"], {})

    def test_mark_tested_needs_the_runtimes_named(self):
        with self.assertRaises(SystemExit):
            u.main(["mark-tested"])

    def test_the_shipped_table_round_trips(self):
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, "..", u.TABLE)
        with open(path) as f:
            raw = f.read()
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            with open(p, "w") as f:
                f.write(raw)
            u.save(p, json.loads(raw))
            with open(p) as f:
                self.assertEqual(f.read(), raw)


class UpdatedTest(unittest.TestCase):
    def at(self, stamp):
        return lambda: datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)

    def run_save(self, path, table, stamp):
        saved = u.now_utc
        u.now_utc = self.at(stamp)
        try:
            u.save(path, table)
        finally:
            u.now_utc = saved

    def raw(self, path):
        with open(path) as f:
            return f.read()

    def test_the_first_change_adds_updated(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            with open(p, "w") as f:
                json.dump({"schema": 1, "runtimes": [{"id": "a", "checked": "2026-11-01"}]}, f, indent=2)
                f.write("\n")
            table = u.load(p)
            table["runtimes"][0]["checked"] = "2026-11-02"
            self.run_save(p, table, "2026-11-16T11:58:54Z")
            self.assertEqual(u.load(p)["updated"], "2026-11-16T11:58:54Z")

    def test_a_table_without_updated_that_does_not_change_is_left_alone(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            raw = '{\n  "schema": 1,\n  "runtimes": []\n}\n'
            with open(p, "w") as f:
                f.write(raw)
            self.run_save(p, u.load(p), "2026-11-16T11:58:54Z")
            self.assertEqual(self.raw(p), raw)

    def test_a_change_of_checked_alone_moves_updated(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            self.run_save(p, {"schema": 1, "runtimes": [{"id": "a", "checked": "2026-11-01"}]}, "2026-11-10T00:00:00Z")
            table = u.load(p)
            table["runtimes"][0]["checked"] = "2026-11-17"
            self.run_save(p, table, "2026-11-17T03:23:00Z")
            self.assertEqual(u.load(p)["updated"], "2026-11-17T03:23:00Z")

    def test_nothing_changed_leaves_the_file_byte_identical(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            self.run_save(p, {"schema": 1, "runtimes": [{"id": "a"}]}, "2026-11-10T00:00:00Z")
            before = self.raw(p)
            self.run_save(p, u.load(p), "2026-12-01T00:00:00Z")
            self.assertEqual(self.raw(p), before)
            self.assertEqual(u.load(p)["updated"], "2026-11-10T00:00:00Z")

    def test_updated_never_goes_backwards(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            self.run_save(p, {"schema": 1, "runtimes": [{"id": "a"}]}, "2026-11-10T00:00:00Z")
            for stamp, want in (("2026-11-09T00:00:00Z", "2026-11-10T00:00:01Z"),
                                ("2026-11-10T00:00:01Z", "2026-11-10T00:00:02Z")):
                table = u.load(p)
                table["runtimes"].append({"id": want})
                self.run_save(p, table, stamp)
                self.assertEqual(u.load(p)["updated"], want)

    def test_key_order_is_schema_updated_runtimes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            self.run_save(p, {"runtimes": [], "schema": 1}, "2026-11-10T00:00:00Z")
            self.assertEqual(list(u.load(p)), ["schema", "updated", "runtimes"])
            table = u.load(p)
            table["runtimes"].append({"id": "a"})
            self.run_save(p, table, "2026-11-11T00:00:00Z")
            self.assertEqual(list(u.load(p)), ["schema", "updated", "runtimes"])

    def test_a_malformed_updated_on_disk_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            with open(p, "w") as f:
                f.write('{"schema": 1, "updated": "yesterday", "runtimes": []}\n')
            with self.assertRaises(u.Failure):
                u.save(p, {"schema": 1, "runtimes": [{"id": "a"}]})


NODE_CYCLES = {
    "27": {"cycle": "27", "releaseDate": "2027-04-20", "eol": "2030-04-30", "lts": "2027-10-26", "support": "2028-10-26"},
    "26": {"cycle": "26", "releaseDate": "2026-05-05", "eol": "2029-04-30", "lts": "2026-10-28", "support": "2027-10-27"},
    "25": {"cycle": "25", "releaseDate": "2025-10-15", "eol": "2026-06-01", "lts": False, "support": "2026-04-01"},
    "24": {"cycle": "24", "releaseDate": "2025-05-06", "eol": "2028-04-30", "lts": "2025-10-28", "support": "2026-10-20"},
    "3": {"cycle": "3", "releaseDate": "2015-01-01", "eol": False, "lts": False, "support": False},
}
PYTHON_CYCLES = {
    "3.16": {"cycle": "3.16", "releaseDate": "2027-10-06", "eol": "2032-10-31", "support": "2029-10-06"},
    "3.15": {"cycle": "3.15", "releaseDate": "2026-10-09", "eol": "2031-10-31", "support": "2028-10-09"},
    "3.14": {"cycle": "3.14", "releaseDate": "2025-10-07", "eol": "2030-10-31", "support": "2027-10-01"},
    "3.13": {"cycle": "3.13", "releaseDate": "2024-10-07", "eol": "2029-10-31", "support": "2026-10-01"},
}
GO_CYCLES = {
    "1.28": {"cycle": "1.28", "releaseDate": "2027-02-09", "eol": False},
    "1.27": {"cycle": "1.27", "releaseDate": "2026-08-19", "eol": False},
    "1.26": {"cycle": "1.26", "releaseDate": "2026-02-10", "eol": False},
    "1.25": {"cycle": "1.25", "releaseDate": "2025-08-12", "eol": "2026-08-19"},
}


def table_of(*rows):
    return {"schema": 1, "runtimes": [dict(r) for r in rows]}


class SupportTest(unittest.TestCase):
    def test_node_state_follows_the_lts_and_maintenance_dates(self):
        c = NODE_CYCLES["26"]
        self.assertEqual(u.support_state("node", c, "2026-10-27"), "current")
        self.assertEqual(u.support_state("node", c, "2026-10-28"), "lts")
        self.assertEqual(u.support_state("node", c, "2027-10-27"), "maintenance")
        self.assertEqual(u.support_state("node", c, "2029-05-01"), "end_of_life")
        self.assertEqual(u.support_state("node", NODE_CYCLES["25"], "2026-01-01"), "current")

    def test_python_state_follows_the_bugfix_end(self):
        c = PYTHON_CYCLES["3.13"]
        self.assertEqual(u.support_state("python", c, "2026-09-30"), "bugfix")
        self.assertEqual(u.support_state("python", c, "2026-10-01"), "security")
        self.assertEqual(u.support_state("python", c, "2029-11-01"), "end_of_life")

    def test_facts_carry_the_lts_date_only_for_node(self):
        self.assertEqual(u.support_facts("node", NODE_CYCLES["26"], "2026-10-13"),
                         {"eol": "2029-04-30", "support": "current", "lts_from": "2026-10-28"})
        self.assertEqual(u.support_facts("node", NODE_CYCLES["25"], "2026-01-01"), {"eol": "2026-06-01", "support": "current"})
        self.assertEqual(u.support_facts("python", PYTHON_CYCLES["3.15"], "2026-10-13"), {"eol": "2031-10-31", "support": "bugfix"})
        with self.assertRaises(u.Failure):
            u.support_facts("node", NODE_CYCLES["3"], "2026-10-13")

    def test_support_dates_come_from_endoflife_date(self):
        saved = u.fetch_json
        try:
            u.fetch_json = lambda url: list(NODE_CYCLES.values()) if "nodejs" in url else list(PYTHON_CYCLES.values())
            got = u.support_dates("2026-10-13")
        finally:
            u.fetch_json = saved
        self.assertEqual(got["node26"]["lts_from"], "2026-10-28")
        self.assertEqual(got["python3.13"], {"eol": "2029-10-31", "support": "security"})
        self.assertNotIn("node3", got)

    def test_dates_that_cannot_be_read_leave_the_rows_alone(self):
        saved = u.fetch_json
        try:
            def boom(url):
                raise OSError("offline")
            u.fetch_json = boom
            self.assertEqual(u.support_dates("2026-10-13"), {})
        finally:
            u.fetch_json = saved

    def dates_with(self, failing):
        saved = u.fetch_json
        err = io.StringIO()
        try:
            def fake(url):
                if any("/%s.json" % f in url for f in failing):
                    raise OSError("offline")
                if "nodejs" in url:
                    return list(NODE_CYCLES.values())
                if "/python.json" in url:
                    return list(PYTHON_CYCLES.values())
                if "/go.json" in url:
                    return list(GO_CYCLES.values())
                return list(RUBY_CYCLES.values())
            u.fetch_json = fake
            with contextlib.redirect_stderr(err):
                return u.support_dates("2026-12-05"), err.getvalue()
        finally:
            u.fetch_json = saved

    def test_node_python_and_go_are_refreshed_together_or_not_at_all(self):
        got, err = self.dates_with(["go"])
        self.assertFalse([k for k in got if not k.startswith("ruby")])
        self.assertIn("support dates not refreshed: offline", err)
        self.assertIn("ruby3.4", got)

    def test_a_ruby_failure_leaves_the_other_kinds_and_the_ruby_rows_alone(self):
        got, err = self.dates_with(["ruby"])
        self.assertEqual(got["node26"]["lts_from"], "2026-10-28")
        self.assertIn("python3.13", got)
        self.assertIn("golang1.26", got)
        self.assertFalse([k for k in got if k.startswith("ruby")])
        self.assertIn("support dates of ruby not refreshed: offline", err)

    def test_a_failure_of_the_other_kinds_does_not_stop_ruby(self):
        got, _ = self.dates_with(["nodejs", "python", "go"])
        self.assertEqual(sorted(got), ["ruby3.2", "ruby3.3", "ruby3.4", "ruby4.0", "ruby4.1"])

    def test_a_month_only_date_is_replaced_by_the_full_date(self):
        row = {"id": "python3.11", "eol": "2027-10-01", "eol_month_only": True, "support": "security"}
        u.refresh_facts(row, {"eol": "2027-10-31", "support": "security"})
        self.assertEqual(row, {"id": "python3.11", "eol": "2027-10-31", "support": "security"})
        node = {"id": "node22", "lts_from": "2024-10-29"}
        u.refresh_facts(node, {"eol": "2027-04-30", "support": "maintenance"})
        self.assertNotIn("lts_from", node)


class GoSeriesTest(unittest.TestCase):
    def test_a_supported_series_without_an_end_date_ends_a_year_after_its_release(self):
        facts = u.support_facts("golang", GO_CYCLES["1.26"], "2026-10-29")
        self.assertEqual(facts, {"eol": "2027-02-10", "support": "supported"})
        self.assertEqual(u.support_facts("golang", GO_CYCLES["1.25"], "2026-10-29")["support"], "end_of_life")

    def test_a_published_end_date_is_used_as_it_is(self):
        c = dict(GO_CYCLES["1.26"], eol="2027-02-16")
        self.assertEqual(u.support_facts("golang", c, "2026-10-29")["eol"], "2027-02-16")

    def test_only_a_go_series_gets_an_estimate(self):
        with self.assertRaises(u.Failure):
            u.support_facts("node", {"cycle": "26", "releaseDate": "2026-05-05", "eol": False}, "2026-10-29")

    def test_support_dates_list_the_go_series(self):
        saved = u.cycles_of
        try:
            u.cycles_of = lambda kind: GO_CYCLES if kind == "golang" else {}
            got = u.support_dates("2026-10-29")
        finally:
            u.cycles_of = saved
        self.assertEqual(sorted(got), ["golang1.25", "golang1.26", "golang1.27", "golang1.28"])

    def test_new_go_series_start_a_table_without_any(self):
        got = u.new_series(table_of(), "golang", GO_CYCLES, "2026-10-29", exists=lambda k, s: True)
        self.assertEqual([s for s, _ in got], ["1.26", "1.27"])  # 1.28 is not released, 1.25 has ended

    def test_a_go_row_also_covers_the_gopath(self):
        row = u.skeleton("golang", "1.26", {"eol": "2027-02-10", "support": "supported"}, "2026-10-29")
        self.assertEqual(row["image"], "golang")
        self.assertEqual(row["tag"], "1.26-trixie")
        self.assertEqual(row["covered_paths"], ["/tmp", "/var/tmp", "/run/lock", "/go"])

    def test_the_go_version_is_read_from_go_version(self):
        saved = u.docker_run
        try:
            u.docker_run = lambda pinned, plat, *a: "go version go1.26.10 linux/arm64" if a == ("go", "version") else ""
            self.assertEqual(u.exact_versions({"id": "golang1.26", "kind": "golang", "series": "1.26"}, "x", "linux/arm64"), ("1.26.10", ""))
            u.docker_run = lambda pinned, plat, *a: "go version go1.26.10 linux/amd64"
            with self.assertRaises(u.Failure):
                u.exact_versions({"id": "golang1.26", "kind": "golang", "series": "1.26"}, "x", "linux/arm64")
        finally:
            u.docker_run = saved


class NewSeriesTest(unittest.TestCase):
    def table(self):
        return table_of({"id": "node22", "kind": "node", "series": "22"}, {"id": "node24", "kind": "node", "series": "24"},
                        {"id": "python3.14", "kind": "python", "series": "3.14"}, {"id": "python3.13", "kind": "python", "series": "3.13"})

    def test_released_supported_series_with_an_image_are_found_oldest_first(self):
        got = u.new_series(self.table(), "node", NODE_CYCLES, "2027-05-01", exists=lambda k, s: True)
        self.assertEqual([s for s, _ in got], ["26", "27"])
        self.assertEqual(got[0][1]["support"], "lts")

    def test_a_series_that_is_not_released_ended_or_without_a_tag_is_left_out(self):
        got = u.new_series(self.table(), "node", NODE_CYCLES, "2026-10-13", exists=lambda k, s: True)
        self.assertEqual([s for s, _ in got], ["26"])  # 27 is not released, 25 has ended
        got = u.new_series(self.table(), "node", NODE_CYCLES, "2026-10-13", exists=lambda k, s: False)
        self.assertEqual(got, [])
        got = u.new_series(self.table(), "python", PYTHON_CYCLES, "2026-10-13", exists=lambda k, s: s == "3.15")
        self.assertEqual([s for s, _ in got], ["3.15"])

    def test_a_series_already_in_the_table_or_older_is_not_added(self):
        t = self.table()
        t["runtimes"].append({"id": "node26", "kind": "node", "series": "26"})
        self.assertEqual(u.new_series(t, "node", NODE_CYCLES, "2026-10-13", exists=lambda k, s: True), [])

    def test_the_tag_check_treats_only_a_404_as_absent(self):
        saved = u.urllib.request.urlopen
        try:
            def fake(code):
                def f(url, timeout=0):
                    self.assertEqual(url, "https://hub.docker.com/v2/repositories/library/node/tags/27-trixie-slim")
                    raise urllib.error.HTTPError(url, code, "x", {}, None)
                return f
            u.urllib.request.urlopen = fake(404)
            self.assertFalse(u.tag_exists("node", "27"))
            u.urllib.request.urlopen = fake(503)
            with self.assertRaises(u.Failure):
                u.tag_exists("node", "27")
        finally:
            u.urllib.request.urlopen = saved

    def test_a_new_row_starts_from_the_standard_safety_record_and_is_ordered(self):
        row = u.skeleton("python", "3.15", {"eol": "2031-10-31", "support": "bugfix"}, "2026-10-13")
        self.assertEqual(row["tag"], "3.15-slim-trixie")
        self.assertEqual(row["image"], "python")
        self.assertEqual(row["covered_paths"], ["/tmp", "/var/tmp", "/run/lock"])
        self.assertEqual(row["tested"], {})
        keys = list(u.ordered(dict(reversed(list(row.items())), version="3.15.0")))
        self.assertEqual(keys, [k for k in u.FIELD_ORDER if k in keys])

    def test_resolve_adds_the_row_after_the_last_of_its_kind_and_runs_the_checks(self):
        saved = (u.cycles_of, u.tag_exists, u.resolve_row, u.support_dates, u.cmd_resolve_gradle, u.cmd_resolve_rust)
        checked = []
        try:
            u.cycles_of = lambda kind: NODE_CYCLES if kind == "node" else PYTHON_CYCLES
            u.tag_exists = lambda kind, series: True
            u.support_dates = lambda today: {}
            u.cmd_resolve_gradle = lambda *a, **k: False
            u.cmd_resolve_rust = lambda *a, **k: False

            def fake_resolve(row, facts, today, report):
                checked.append(row["id"])
                new = dict(row, version=row["series"] + ".0")
                return new
            u.resolve_row = fake_resolve
            table = table_of(
                {"id": "node24", "kind": "node", "series": "24", "image": "node", "eol": "2028-04-30"},
                {"id": "python3.14", "kind": "python", "series": "3.14", "image": "python", "eol": "2030-10-31"},
            )
            with tempfile.TemporaryDirectory() as d:
                p, rep = os.path.join(d, "t.json"), os.path.join(d, "r.md")
                u.save(p, table)
                args = type("A", (), {"table": p, "report": rep, "only": ["node26"]})()
                with contextlib.redirect_stdout(io.StringIO()):
                    u.cmd_resolve(args)
                got = u.load(p)
                with open(rep) as f:
                    self.assertIn("node26: added", f.read())
        finally:
            u.cycles_of, u.tag_exists, u.resolve_row, u.support_dates, u.cmd_resolve_gradle, u.cmd_resolve_rust = saved
        self.assertEqual([r["id"] for r in got["runtimes"]], ["node24", "node26", "python3.14"])
        self.assertEqual(checked, ["node26"])
        self.assertEqual(got["runtimes"][1]["tested"], {})


def fake_process(code=0, out=b"", err=b""):
    return type("P", (), {"returncode": code, "stdout": out, "stderr": err})()


class ImageConfigTest(unittest.TestCase):
    def inspect(self, answer, platform="linux/arm64"):
        calls = []

        def fake_run(*cmd, check=True, input=None):
            calls.append(cmd)
            if check and answer.returncode != 0:
                raise u.Failure("failed")
            return answer
        saved = u.run
        u.run = fake_run
        try:
            return u.image_config("node@sha256:" + "b" * 64, platform), calls
        finally:
            u.run = saved

    def info(self, arch, **cfg):
        return json.dumps({"Os": "linux", "Architecture": arch, "Config": dict({"Env": ["NODE_VERSION=26.1.0"]}, **cfg)}).encode()

    def test_the_configuration_of_the_platform_is_returned(self):
        cfg, calls = self.inspect(fake_process(out=self.info("arm64", Volumes={"/data": {}})))
        self.assertEqual(cfg["Env"], ["NODE_VERSION=26.1.0"])
        self.assertEqual(cfg["Volumes"], {"/data": {}})
        self.assertNotIn("--platform", calls[0])

    def test_an_image_of_another_platform_is_a_failure(self):
        with self.assertRaises(u.Failure):
            self.inspect(fake_process(out=self.info("amd64")))

    def test_an_inspect_error_is_a_failure(self):
        with self.assertRaises(u.Failure):
            self.inspect(fake_process(code=1, err=b"Error: No such image"))


class ResolveRowTest(unittest.TestCase):
    def test_each_platform_is_handled_by_its_own_manifest_digest(self):
        index, amd, arm = "sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64
        refs = {"pull": [], "versions": [], "config": [], "scan": [], "trivy": []}
        names = ("resolve_index", "run", "exact_versions", "image_config", "scan_image", "trivy")
        saved = {n: getattr(u, n) for n in names}
        try:
            u.resolve_index = lambda image, tag: (index, {"linux/amd64": amd, "linux/arm64": arm})
            u.run = lambda *cmd, **kw: refs["pull"].append((cmd[-2], cmd[-1])) or fake_process()
            u.exact_versions = lambda row, ref, plat: refs["versions"].append((plat, ref)) or ("26.1.0", "")
            u.image_config = lambda ref, plat: refs["config"].append((plat, ref)) or {"Env": ["NODE_VERSION=26.1.0"]}
            u.scan_image = lambda ref, plat: refs["scan"].append((plat, ref)) or ["/tmp"]
            u.trivy = lambda ref, plat: refs["trivy"].append((plat, ref)) or []
            row = {"id": "node26", "kind": "node", "series": "26", "image": "node", "tag": "26-bookworm-slim", "covered_paths": ["/tmp"]}
            new = u.resolve_row(row, None, "2026-10-19", [])
        finally:
            for n, f in saved.items():
                setattr(u, n, f)
        want = [("linux/amd64", "node@" + amd), ("linux/arm64", "node@" + arm)]
        self.assertEqual(refs["pull"], want)
        for step in ("versions", "config", "scan"):
            self.assertEqual(refs[step], want, step)
        self.assertEqual(refs["trivy"], [want[0]])
        self.assertEqual(new["index_digest"], index)
        self.assertEqual(new["platforms"], {"linux/amd64": amd, "linux/arm64": arm})

    def test_an_unchanged_row_still_heads_its_findings(self):
        index, amd, arm = "sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64
        names = ("resolve_index", "run", "exact_versions", "image_config", "scan_image", "trivy")
        saved = {n: getattr(u, n) for n in names}
        report = []
        try:
            u.resolve_index = lambda image, tag: (index, {"linux/amd64": amd, "linux/arm64": arm})
            u.run = lambda *cmd, **kw: fake_process()
            u.exact_versions = lambda row, ref, plat: ("26.1.0", "")
            u.image_config = lambda ref, plat: {"Env": ["NODE_VERSION=26.1.0"]}
            u.scan_image = lambda ref, plat: ["/tmp"]
            u.trivy = lambda ref, plat: [("CVE-2026-1", "brace-expansion", "2.0.2", "2.0.3")]
            row = {"id": "node26", "kind": "node", "series": "26", "version": "26.1.0", "image": "node", "tag": "26-bookworm-slim",
                   "exact_tag": "26.1.0-bookworm-slim", "index_digest": index, "platforms": {"linux/amd64": amd, "linux/arm64": arm},
                   "covered_paths": ["/tmp"], "checked": "2026-10-12"}
            u.resolve_row(row, None, "2026-10-19", report)
        finally:
            for n, f in saved.items():
                setattr(u, n, f)
        self.assertEqual(report[0], "- node26: unchanged, 26.1.0 (pip -)")
        self.assertTrue(report[1].startswith("  - Trivy (HIGH, CRITICAL, fixed): 1 finding(s)"))


class DateTest(unittest.TestCase):
    def test_only_calendar_dates_are_dates(self):
        for v in ("2026-10-13", "2028-02-29"):
            self.assertTrue(u.is_date(v), v)
        for v in ("0000-00-00", "2026-13-01", "2026-02-30", "2027-02-29", "20261013", "2026-1-13", "2026-10-13T00:00", "", None, False, 20261013):
            self.assertFalse(u.is_date(v), v)

    def test_a_bad_release_date_adds_no_row(self):
        table = table_of({"id": "node24", "kind": "node", "series": "24"})
        for bad in ("0000-00-00", "2026-02-30", "soon", False, None):
            cycles = {"26": dict(NODE_CYCLES["26"], releaseDate=bad)}
            self.assertEqual(u.new_series(table, "node", cycles, "2026-10-13", exists=lambda k, s: True), [], bad)

    def test_dates_out_of_order_add_no_row(self):
        table = table_of({"id": "node24", "kind": "node", "series": "24"})
        for name, patch in (
            ("lts before the release", {"lts": "2026-01-01"}),
            ("lts after the end", {"lts": "2030-01-01"}),
            ("release after the end", {"releaseDate": "2029-05-01", "lts": False}),
            ("a bad lts date", {"lts": "2026-99-99"}),
        ):
            cycles = {"26": dict(NODE_CYCLES["26"], **patch)}
            got = u.new_series(table, "node", cycles, "2029-06-01" if "release after" in name else "2026-11-01", exists=lambda k, s: True)
            self.assertEqual(got, [], name)

    def test_an_lts_that_is_not_a_date_is_not_read_as_none(self):
        table = table_of({"id": "node24", "kind": "node", "series": "24"})
        for bad in ("2026-99-99", "soon", True, 20261028, None):
            cycles = {"26": dict(NODE_CYCLES["26"], lts=bad)}
            self.assertEqual(u.new_series(table, "node", cycles, "2026-11-01", exists=lambda k, s: True), [], bad)
            with self.assertRaises(u.Failure):
                u.support_facts("node", cycles["26"], "2026-11-01")
        # false and an absent key are the way to say there is none; an explicit
        # null is not.
        facts = u.support_facts("node", dict(NODE_CYCLES["26"], lts=False), "2026-11-01")
        self.assertNotIn("lts_from", facts)
        self.assertNotIn("lts_from", u.support_facts("node", {k: v for k, v in NODE_CYCLES["26"].items() if k != "lts"}, "2026-11-01"))

    def test_the_release_date_is_required(self):
        for bad in (None, False, "", "0000-00-00"):
            with self.assertRaises(u.Failure, msg=repr(bad)):
                u.support_facts("node", dict(NODE_CYCLES["26"], releaseDate=bad), "2026-11-01")
        with self.assertRaises(u.Failure):
            u.support_facts("node", {k: v for k, v in NODE_CYCLES["26"].items() if k != "releaseDate"}, "2026-11-01")

    def test_a_bad_support_date_is_a_failure(self):
        with self.assertRaises(u.Failure):
            u.support_facts("python", dict(PYTHON_CYCLES["3.15"], support="2028-13-01"), "2026-10-13")

    def test_existing_rows_keep_their_support_facts_when_the_answer_is_bad(self):
        saved = u.fetch_json
        try:
            for patch in ({"lts": "2026-99-99"}, {"lts": None}, {"support": None}, {"releaseDate": None}, {"eol": "2029-02-30"}):
                bad = dict(NODE_CYCLES["26"], **patch)
                u.fetch_json = lambda url, bad=bad: [bad, NODE_CYCLES["24"]] if "nodejs" in url else []
                with contextlib.redirect_stderr(io.StringIO()):
                    got = u.support_dates("2026-11-01")
                self.assertNotIn("node26", got, patch)
                self.assertIn("node24", got)
        finally:
            u.fetch_json = saved

    def test_support_dates_skip_an_entry_that_does_not_hold_together(self):
        saved = u.fetch_json
        bad = dict(NODE_CYCLES["26"], lts="2026-01-01")
        try:
            u.fetch_json = lambda url: [bad, NODE_CYCLES["24"]] if "nodejs" in url else []
            with contextlib.redirect_stderr(io.StringIO()):
                got = u.support_dates("2026-10-13")
        finally:
            u.fetch_json = saved
        self.assertNotIn("node26", got)
        self.assertIn("node24", got)

    def test_today_is_the_date_in_utc(self):
        jst = datetime.timezone(datetime.timedelta(hours=9))
        # 00:30 on the 14th in Japan is still the 13th in UTC.
        self.assertEqual(u.today_utc(datetime.datetime(2026, 10, 14, 0, 30, tzinfo=jst)), "2026-10-13")
        self.assertEqual(u.today_utc(datetime.datetime(2026, 10, 14, 9, 0, tzinfo=jst)), "2026-10-14")
        self.assertEqual(u.today_utc(datetime.datetime(2026, 10, 13, 15, 0, tzinfo=datetime.timezone.utc)), "2026-10-13")
        self.assertEqual(u.today_utc(datetime.datetime(2026, 10, 13, 15, 0)).count("-"), 2)

    def test_a_series_released_in_japan_today_is_not_released_yet_in_utc(self):
        jst = datetime.timezone(datetime.timedelta(hours=9))
        table = table_of({"id": "node24", "kind": "node", "series": "24"})
        cycles = {"26": dict(NODE_CYCLES["26"], releaseDate="2026-10-14")}
        early = u.today_utc(datetime.datetime(2026, 10, 14, 0, 30, tzinfo=jst))
        later = u.today_utc(datetime.datetime(2026, 10, 14, 9, 0, tzinfo=jst))
        self.assertEqual(u.new_series(table, "node", cycles, early, exists=lambda k, s: True), [])
        self.assertEqual([s for s, _ in u.new_series(table, "node", cycles, later, exists=lambda k, s: True)], ["26"])

    def test_resolve_uses_the_utc_date(self):
        saved = (u.now_utc, u.cycles_of, u.support_dates, u.resolve_row, u.cmd_resolve_gradle, u.cmd_resolve_rust)
        seen = []
        jst = datetime.timezone(datetime.timedelta(hours=9))
        try:
            u.now_utc = lambda: datetime.datetime(2026, 10, 14, 0, 30, tzinfo=jst)
            u.cycles_of = lambda kind: {}
            u.support_dates = lambda today: seen.append(today) or {}
            u.resolve_row = lambda row, facts, today, report: seen.append(today) or dict(row)
            u.cmd_resolve_gradle = lambda table, only, today, report: seen.append(today) or False
            u.cmd_resolve_rust = lambda table, only, today, report: seen.append(today) or False
            table = table_of({"id": "node24", "kind": "node", "series": "24", "image": "node", "eol": "2028-04-30"})
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "t.json")
                u.save(p, table)
                with contextlib.redirect_stdout(io.StringIO()):
                    u.cmd_resolve(type("A", (), {"table": p, "report": os.path.join(d, "r.md"), "only": None})())
        finally:
            u.now_utc, u.cycles_of, u.support_dates, u.resolve_row, u.cmd_resolve_gradle, u.cmd_resolve_rust = saved
        self.assertEqual(seen, ["2026-10-13"] * 4)


class TrivyTest(unittest.TestCase):
    def fake_run(self, rc, out=b"", err=b""):
        return lambda *cmd, **kw: type("P", (), {"returncode": rc, "stdout": out, "stderr": err})()

    def test_a_scan_that_cannot_be_made_is_a_failure(self):
        saved = u.run
        try:
            u.run = self.fake_run(1, err=b"boom")
            with self.assertRaises(u.Failure):
                u.trivy("node@sha256:x", "linux/amd64")
            u.run = self.fake_run(0, out=b"not json")
            with self.assertRaises(u.Failure):
                u.trivy("node@sha256:x", "linux/amd64")
        finally:
            u.run = saved

    def test_findings_are_returned_not_failures(self):
        saved = u.run
        try:
            report = json.dumps({"Results": [{"Vulnerabilities": [
                {"VulnerabilityID": "CVE-1", "PkgName": "libc", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"}]}]}).encode()
            u.run = self.fake_run(0, out=report)
            self.assertEqual(u.trivy("node@sha256:x", "linux/amd64"), [("CVE-1", "libc", "1", "2", "HIGH")])
            u.run = self.fake_run(0, out=b"{}")
            self.assertEqual(u.trivy("node@sha256:x", "linux/amd64"), [])
        finally:
            u.run = saved


def digest_of(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class FakeRegistry:
    """Serves the manifests and blobs of tags it is given, and counts the
    requests."""

    def __init__(self, env=None, volumes=None, healthcheck=None, platforms=("linux/amd64", "linux/arm64"), limit_after=None):
        self.tags, self.blobs, self.gets, self.heads = {}, {}, [], []
        self.env, self.volumes, self.healthcheck, self.platforms, self.limit_after = env, volumes, healthcheck, platforms, limit_after

    def add(self, tag, version, jdk, **over):
        env = self.env or ["GRADLE_VERSION=" + version, "JAVA_HOME=/opt/java/openjdk", "JAVA_VERSION=jdk-%s.0.1+1" % jdk]
        manifests, per = [], {}
        for plat in self.platforms:
            os_, arch = plat.split("/")
            cfg = {"os": os_, "architecture": arch, "config": {"Env": env, "Volumes": self.volumes if self.volumes is not None else {"/home/gradle/.gradle": {}}}}
            if self.healthcheck:
                cfg["config"]["Healthcheck"] = self.healthcheck
            cfg.update(over)
            blob = json.dumps(cfg).encode()
            self.blobs[digest_of(blob)] = blob
            man = json.dumps({"config": {"digest": digest_of(blob)}}).encode()
            self.blobs[digest_of(man)] = man
            per[plat] = digest_of(man)
            manifests.append({"digest": digest_of(man), "platform": {"os": os_, "architecture": arch}})
        manifests.append({"digest": "sha256:" + "9" * 64, "platform": {"os": "unknown", "architecture": "unknown"},
                          "annotations": {"vnd.docker.reference.type": "attestation-manifest"}})
        raw = json.dumps({"manifests": manifests}).encode()
        self.tags[tag] = raw
        return digest_of(raw), per

    def head(self, repo, tag):
        self.heads.append(tag)
        return digest_of(self.tags[tag]) if tag in self.tags else None

    def get(self, repo, kind, ref):
        self.gets.append((kind, ref))
        if self.limit_after is not None and len(self.gets) > self.limit_after:
            raise u.RateLimited("limit")
        if kind == "manifests" and ref in self.tags:
            return 200, {}, self.tags[ref]
        if ref in self.blobs:
            return 200, {}, self.blobs[ref]
        return 404, {}, b""


class GradleVersionsTest(unittest.TestCase):
    def test_only_final_releases_of_the_majors_are_kept(self):
        entries = [{"version": v} for v in ("9.8.2", "8.14", "8.0.2", "7.6.4", "10.0.0", "9.9.0-rc-1", "9.8.0-milestone-1", "9.10.0-20261102002359+0000")]
        entries += [dict(version="9.8.3", broken=True), dict(version="9.8.4", snapshot=True), dict(version="9.8.5", nightly=True),
                    dict(version="9.8.6", releaseNightly=True), dict(version="9.8.7", activeRc=True), dict(version="9.8.8", rcFor="9.8.8"),
                    dict(version="9.8.9", milestoneFor="9.8.9"), dict(version="9.8.2")]
        self.assertEqual(u.final_gradle_versions(entries), ["8.0.2", "8.14", "9.8.2"])

    def test_versions_are_ordered_by_number(self):
        got = u.final_gradle_versions([{"version": v} for v in ("8.9", "8.10", "8.2.1", "8.14.6", "8.14")])
        self.assertEqual(got, ["8.2.1", "8.9", "8.10", "8.14", "8.14.6"])

    def test_a_jdk_is_paired_with_the_versions_that_run_on_it(self):
        pairs = u.gradle_pairs(["8.0.2", "8.4", "8.5", "8.14.6", "9.0.0", "9.1.0", "9.8.2"])
        by_jdk = {}
        for v, jdk in pairs:
            by_jdk.setdefault(jdk, []).append(v)
        self.assertEqual(by_jdk["17"], ["8.0.2", "8.4", "8.5", "8.14.6", "9.0.0", "9.1.0", "9.8.2"])
        self.assertEqual(by_jdk["21"], ["8.5", "8.14.6", "9.0.0", "9.1.0", "9.8.2"])
        self.assertEqual(by_jdk["25"], ["9.1.0", "9.8.2"])
        self.assertEqual(u.gradle_row_id("9.8.2", "21"), "gradle9.8.2-jdk21")

    def test_the_row_of_a_pair_names_the_exact_tag(self):
        row = u.gradle_skeleton("8.14", "17", "2026-11-02")
        self.assertEqual((row["id"], row["series"], row["tag"], row["exact_tag"]), ("gradle8.14-jdk17", "8", "8.14-jdk17", "8.14-jdk17"))
        self.assertEqual(row["volumes"], ["/home/gradle/.gradle"])
        self.assertIn("/home/gradle/.gradle", row["covered_paths"])
        self.assertNotIn("volumes_empty", row)


class GradleImageTest(unittest.TestCase):
    def test_the_index_and_the_platforms_are_read_without_pulling_layers(self):
        reg = FakeRegistry()
        index, per = reg.add("9.8.2-jdk21", "9.8.2", "21")
        got_index, got_per, configs = u.gradle_image(reg, "9.8.2-jdk21")
        self.assertEqual((got_index, got_per), (index, per))
        self.assertEqual(set(configs), set(u.PLATFORMS))
        self.assertEqual(configs["linux/arm64"]["Volumes"], {"/home/gradle/.gradle": {}})
        # The index, then the manifest and the config blob of each platform: no layer.
        self.assertEqual([k for k, _ in reg.gets], ["manifests"] + ["manifests", "blobs"] * 2)

    def test_a_missing_tag_and_a_tag_of_one_platform_are_not_rows(self):
        self.assertIsNone(u.gradle_image(FakeRegistry(), "1.0-jdk17"))
        reg = FakeRegistry(platforms=("linux/amd64",))
        reg.add("9.8.2-jdk21", "9.8.2", "21")
        self.assertIsNone(u.gradle_image(reg, "9.8.2-jdk21"))

    def test_a_config_blob_that_does_not_match_its_digest_is_a_failure(self):
        reg = FakeRegistry()
        reg.add("9.8.2-jdk21", "9.8.2", "21")
        blob = next(d for d, b in reg.blobs.items() if b"architecture" in b)
        reg.blobs[blob] = reg.blobs[blob] + b" "
        with self.assertRaises(u.Failure):
            u.gradle_image(reg, "9.8.2-jdk21")

    def test_a_platform_manifest_that_does_not_match_its_digest_is_a_failure(self):
        reg = FakeRegistry()
        _, per = reg.add("9.8.2-jdk21", "9.8.2", "21")
        reg.blobs[per["linux/arm64"]] = reg.blobs[per["linux/arm64"]] + b" "
        with self.assertRaisesRegex(u.Failure, "does not match its digest"):
            u.gradle_image(reg, "9.8.2-jdk21")

    def test_a_config_of_another_platform_is_a_failure(self):
        reg = FakeRegistry()
        reg.add("9.8.2-jdk21", "9.8.2", "21", architecture="s390x")
        with self.assertRaises(u.Failure):
            u.gradle_image(reg, "9.8.2-jdk21")


class GradleRowTest(unittest.TestCase):
    def resolve(self, reg, version="9.8.2", jdk="21", row=None):
        report = []
        return u.resolve_gradle_row(reg, row or u.gradle_skeleton(version, jdk, "2026-11-02"), "2026-11-02", report), report

    def test_a_new_row_gets_the_digests_and_no_test_record(self):
        reg = FakeRegistry()
        index, per = reg.add("9.8.2-jdk21", "9.8.2", "21")
        row, report = self.resolve(reg)
        self.assertEqual((row["index_digest"], row["platforms"], row["tested"]), (index, per, {}))
        self.assertEqual(report, ["- gradle9.8.2-jdk21: added, " + index[:19]])

    def test_the_configuration_has_to_say_what_the_table_records(self):
        for name, kw in {
            "version": dict(env=["GRADLE_VERSION=9.8.1", "JAVA_HOME=/opt/java/openjdk", "JAVA_VERSION=jdk-21.0.1+1"]),
            "java home": dict(env=["GRADLE_VERSION=9.8.2", "JAVA_HOME=/usr/lib/jvm/x", "JAVA_VERSION=jdk-21.0.1+1"]),
            "jdk": dict(env=["GRADLE_VERSION=9.8.2", "JAVA_HOME=/opt/java/openjdk", "JAVA_VERSION=jdk-17.0.1+1"]),
            "volume": dict(volumes={"/home/gradle/.gradle": {}, "/data": {}}),
            "health check": dict(healthcheck={"Test": ["CMD", "true"]}),
        }.items():
            reg = FakeRegistry(**kw)
            reg.add("9.8.2-jdk21", "9.8.2", "21")
            # An existing row is not skipped for a tag that moved to this image.
            old = u.gradle_skeleton("9.8.2", "21", "2026-10-01")
            old["index_digest"] = "sha256:" + "0" * 64
            with self.assertRaises(u.Failure, msg=name):
                self.resolve(reg, row=old)

    def test_a_tag_that_is_an_older_alias_is_not_a_row_of_that_version(self):
        reg = FakeRegistry(env=["GRADLE_VERSION=8.0.2", "JAVA_HOME=/opt/java/openjdk", "JAVA_VERSION=jdk-17.0.1+1"])
        reg.add("8.0-jdk17", "8.0", "17")
        row, report = self.resolve(reg, "8.0", "17")
        self.assertIsNone(row)
        self.assertIn("is the image of Gradle 8.0.2, not of 8.0", report[0])

    def test_a_row_whose_tag_still_has_its_digest_costs_no_pull(self):
        reg = FakeRegistry()
        index, per = reg.add("9.8.2-jdk21", "9.8.2", "21")
        old = dict(u.gradle_skeleton("9.8.2", "21", "2026-10-01"), index_digest=index, platforms=per, tested={"linux/amd64": per["linux/amd64"]})
        row, report = self.resolve(reg, row=old)
        self.assertEqual((reg.gets, report), ([], []))
        self.assertEqual((row["checked"], row["tested"]), ("2026-11-02", old["tested"]))

    def test_a_moved_tag_resets_the_test_record(self):
        reg = FakeRegistry()
        index, per = reg.add("9.8.2-jdk21", "9.8.2", "21")
        old = dict(u.gradle_skeleton("9.8.2", "21", "2026-10-01"), index_digest="sha256:" + "0" * 64, platforms=per,
                   tested={"linux/amd64": per["linux/amd64"]})
        row, report = self.resolve(reg, row=old)
        self.assertEqual((row["index_digest"], row["tested"]), (index, {}))
        self.assertIn("image changed", report[0])


class GradleTableTest(unittest.TestCase):
    def table(self):
        return {"schema": 1, "runtimes": [{"id": "node24", "kind": "node", "series": "24"}]}

    def test_missing_rows_are_added_and_the_other_kinds_are_left_alone(self):
        reg = FakeRegistry()
        for v, jdk in u.gradle_pairs(["8.14.6", "9.8.2"]):
            reg.add("%s-jdk%s" % (v, jdk), v, jdk)
        table, report = self.table(), []
        changed = u.cmd_resolve_gradle(table, None, "2026-11-02", report, registry=reg, versions=["8.14.6", "9.8.2"])
        self.assertTrue(changed)
        self.assertEqual([r["id"] for r in table["runtimes"]], ["node24", "gradle8.14.6-jdk17", "gradle8.14.6-jdk21", "gradle9.8.2-jdk17", "gradle9.8.2-jdk21", "gradle9.8.2-jdk25"])
        self.assertEqual(table["runtimes"][0], {"id": "node24", "kind": "node", "series": "24"})
        # A second run changes nothing and pulls nothing.
        reg.gets.clear()
        self.assertFalse(u.cmd_resolve_gradle(table, None, "2026-11-03", [], registry=reg, versions=["8.14.6", "9.8.2"]))
        self.assertEqual(reg.gets, [])

    def test_only_names_the_rows_to_look_at(self):
        reg = FakeRegistry()
        for v, jdk in u.gradle_pairs(["9.8.2"]):
            reg.add("%s-jdk%s" % (v, jdk), v, jdk)
        table = self.table()
        u.cmd_resolve_gradle(table, ["gradle9.8.2-jdk21"], "2026-11-02", [], registry=reg, versions=["9.8.2"])
        self.assertEqual([r["id"] for r in table["runtimes"]], ["node24", "gradle9.8.2-jdk21"])
        self.assertEqual(reg.heads, [])

    def test_the_limit_on_pulls_keeps_the_rows_done_and_reports_the_rest(self):
        reg = FakeRegistry(limit_after=5)
        for v, jdk in u.gradle_pairs(["9.8.2"]):
            reg.add("%s-jdk%s" % (v, jdk), v, jdk)
        table, report = self.table(), []
        with contextlib.redirect_stderr(io.StringIO()):
            changed = u.cmd_resolve_gradle(table, None, "2026-11-02", report, registry=reg, versions=["9.8.2"])
        self.assertTrue(changed)
        self.assertEqual([r["id"] for r in table["runtimes"]], ["node24", "gradle9.8.2-jdk17"])
        self.assertIn("stopped at gradle9.8.2-jdk21", report[-1])
        self.assertIn("2 row(s) not looked at yet", report[-1])

    def test_another_failure_ends_the_run(self):
        reg = FakeRegistry()
        reg.add("9.8.2-jdk17", "9.8.2", "17", architecture="s390x")
        with self.assertRaises(u.Failure):
            u.cmd_resolve_gradle(self.table(), None, "2026-11-02", [], registry=reg, versions=["9.8.2"])

    def test_resolve_leaves_gradle_rows_to_their_own_path(self):
        table = {"schema": 1, "runtimes": [{"id": "gradle9.8.2-jdk21", "kind": "gradle", "image": "gradle"}]}
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            u.save(p, table)
            saved = u.cmd_resolve_gradle, u.cmd_resolve_rust, u.support_dates, u.add_new_series
            u.cmd_resolve_gradle = lambda *a, **k: False
            u.cmd_resolve_rust = lambda *a, **k: False
            u.support_dates = lambda today: {}
            u.add_new_series = lambda *a, **k: False
            try:
                args = type("A", (), {"table": p, "report": os.path.join(d, "r.md"), "only": None})()
                self.assertEqual(u.cmd_resolve(args), 0)  # no docker command ran for the Gradle row
            finally:
                u.cmd_resolve_gradle, u.cmd_resolve_rust, u.support_dates, u.add_new_series = saved

    def test_mark_tested_records_a_gradle_row_like_any_other(self):
        table = {"schema": 1, "runtimes": [{"id": "gradle9.8.2-jdk21", "kind": "gradle", "image": "gradle", "platforms": {"linux/amd64": "sha256:a"}, "tested": {}}]}
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            u.save(p, table)
            u.cmd_mark_tested(type("A", (), {"table": p, "platform": "linux/amd64", "only": ["gradle9.8.2-jdk21"]})())
            self.assertEqual(u.load(p)["runtimes"][0]["tested"], {"linux/amd64": "sha256:a"})

    def test_fields_are_written_in_the_table_order(self):
        row = u.ordered(u.gradle_skeleton("9.8.2", "21", "2026-11-02"))
        self.assertEqual(list(row)[:6], ["id", "kind", "series", "version", "jdk", "image"])
        self.assertLess(list(row).index("volumes"), list(row).index("healthcheck"))


RUST_CYCLES = [
    {"cycle": "1.100", "releaseDate": "2026-11-12", "eol": False, "latest": "1.100.0"},
    {"cycle": "1.99", "releaseDate": "2026-10-01", "eol": "2026-11-12", "latest": "1.99.1"},
]
RUST_ENV = ["RUST_VERSION=1.100.0", "RUSTUP_HOME=/usr/local/rustup", "CARGO_HOME=/usr/local/cargo"]


def rust_registry(version="1.100.0", env=None, **kw):
    """A registry that has the two tags of the Rust image of a version."""
    reg = FakeRegistry(env=env or ["RUST_VERSION=" + version, "RUSTUP_HOME=/usr/local/rustup", "CARGO_HOME=/usr/local/cargo"],
                       volumes=kw.pop("volumes", {}), **kw)
    index, per = reg.add(version + "-slim-trixie", version, "0")
    reg.tags["-".join([".".join(version.split(".")[:2]), "slim-trixie"])] = reg.tags[version + "-slim-trixie"]
    return reg, index, per


def facts_100(version, today):
    return {"eol": "2026-12-24", "support": "supported"}


class RustTest(unittest.TestCase):
    def resolve(self, table, reg, version="1.100.0", only=None, facts=facts_100):
        report = []
        changed = u.cmd_resolve_rust(table, only, "2026-11-26", report, registry=reg, stable=lambda: version, facts_of=facts)
        return changed, report

    def old_row(self, version="1.99.1", **over):
        row = u.rust_skeleton(version, {"eol": "2026-11-12", "support": "supported"}, "2026-11-20")
        row.update(index_digest="sha256:" + "0" * 64, platforms={"linux/amd64": "sha256:" + "1" * 64, "linux/arm64": "sha256:" + "2" * 64},
                   tested={"linux/amd64": "sha256:" + "1" * 64})
        row.update(over)
        return row

    def test_the_stable_version_is_read_from_the_channel(self):
        toml = b'manifest-version = "2"\ndate = "2026-11-12"\n\n[pkg.cargo]\nversion = "0.101.0 (3acc79c0c 2026-11-05)"\n\n[pkg.rust]\nversion = "1.100.0 (0ef1bc386 2026-11-12)"\n'
        saved = urllib.request.urlopen
        urllib.request.urlopen = lambda url, timeout=None: io.BytesIO(toml)
        try:
            self.assertEqual(u.rust_stable(), "1.100.0")
            urllib.request.urlopen = lambda url, timeout=None: io.BytesIO(toml.replace(b"1.100.0 (", b"nightly ("))
            with self.assertRaises(u.Failure):
                u.rust_stable()
            urllib.request.urlopen = lambda url, timeout=None: io.BytesIO(b"not toml [")
            with self.assertRaises(u.Failure):
                u.rust_stable()
        finally:
            urllib.request.urlopen = saved

    def test_the_support_facts_end_six_weeks_after_the_release(self):
        saved = u.fetch_json
        u.fetch_json = lambda url: RUST_CYCLES
        try:
            self.assertEqual(u.rust_facts("1.100.0", "2026-11-26"), {"eol": "2026-12-24", "support": "supported"})
            self.assertEqual(u.rust_facts("1.100.3", "2026-11-26")["eol"], "2026-12-24")
            # A release that endoflife.date has ended is not the supported one.
            self.assertEqual(u.rust_facts("1.99.1", "2026-11-26"), {"eol": "2026-11-12", "support": "end_of_life"})
            with self.assertRaises(u.Failure):
                u.rust_facts("1.101.0", "2026-11-26")
        finally:
            u.fetch_json = saved

    def test_a_new_row_is_added_after_the_other_languages_and_before_gradle(self):
        reg, index, per = rust_registry()
        table = table_of({"id": "node24", "kind": "node"}, {"id": "gradle9.8.2-jdk21", "kind": "gradle"})
        changed, report = self.resolve(table, reg)
        self.assertTrue(changed)
        self.assertEqual([r["id"] for r in table["runtimes"]], ["node24", "rust1.100", "gradle9.8.2-jdk21"])
        row = table["runtimes"][1]
        self.assertEqual((row["version"], row["series"], row["tag"], row["exact_tag"], row["image"]),
                         ("1.100.0", "1.100", "1.100-slim-trixie", "1.100.0-slim-trixie", "rust"))
        self.assertEqual((row["index_digest"], row["platforms"], row["tested"]), (index, per, {}))
        self.assertEqual((row["covered_paths"], row["volumes_empty"], row["healthcheck"], row["support"], row["eol"], row["checked"]),
                         (["/tmp", "/var/tmp", "/run/lock"], True, False, "supported", "2026-12-24", "2026-11-26"))
        self.assertEqual(list(row)[:4], ["id", "kind", "series", "version"])
        self.assertEqual(report, ["- rust1.100: 1.100.0 added, " + index[:19]])

    def test_a_newer_release_replaces_the_row_and_its_test_record(self):
        reg, index, per = rust_registry("1.100.0")
        table = table_of({"id": "node24", "kind": "node"}, self.old_row(), {"id": "gradle9.8.2-jdk21", "kind": "gradle"})
        changed, report = self.resolve(table, reg)
        self.assertTrue(changed)
        self.assertEqual([r["id"] for r in table["runtimes"]], ["node24", "rust1.100", "gradle9.8.2-jdk21"])
        self.assertEqual((table["runtimes"][1]["tested"], table["runtimes"][1]["eol"]), ({}, "2026-12-24"))
        self.assertIn("1.100.0 replaces 1.99.1", report[0])

    def test_a_patch_release_keeps_the_id_and_resets_the_test_record(self):
        reg, index, per = rust_registry("1.100.1")
        old = self.old_row("1.100.0", id="rust1.100", series="1.100", tag="1.100-slim-trixie", exact_tag="1.100.0-slim-trixie")
        table = table_of(old)
        changed, _ = self.resolve(table, reg, version="1.100.1")
        self.assertTrue(changed)
        self.assertEqual((table["runtimes"][0]["id"], table["runtimes"][0]["version"], table["runtimes"][0]["tested"]), ("rust1.100", "1.100.1", {}))

    def test_a_row_whose_tags_still_have_its_digest_costs_no_pull_and_keeps_the_record(self):
        reg, index, per = rust_registry()
        old = dict(u.rust_skeleton("1.100.0", {"eol": "2026-12-24", "support": "supported"}, "2026-11-20"), index_digest=index, platforms=per,
                   tested={"linux/amd64": per["linux/amd64"]})
        table = table_of(old)
        changed, report = self.resolve(table, reg)
        self.assertFalse(changed)
        self.assertEqual((reg.gets, report), ([], []))
        self.assertEqual((table["runtimes"][0]["checked"], table["runtimes"][0]["tested"]), ("2026-11-26", old["tested"]))

    def test_unreadable_support_dates_leave_an_unchanged_row_as_it_is(self):
        reg, index, per = rust_registry()
        old = dict(u.rust_skeleton("1.100.0", {"eol": "2026-12-24", "support": "supported"}, "2026-11-20"), index_digest=index, platforms=per)

        def broken(version, today):
            raise u.Failure("endoflife.date is down")
        table = table_of(old)
        with contextlib.redirect_stderr(io.StringIO()):
            changed, _ = self.resolve(table, reg, facts=broken)
        self.assertFalse(changed)
        # A row that has to be made has no dates to keep.
        with self.assertRaises(u.Failure):
            self.resolve(table_of(), reg, facts=broken)

    def test_nothing_changes_while_the_image_lacks_the_tags(self):
        reg, index, per = rust_registry()
        del reg.tags["1.100-slim-trixie"]
        table = table_of(self.old_row())
        before = json.dumps(table)
        changed, report = self.resolve(table, reg)
        self.assertFalse(changed)
        self.assertEqual(json.dumps(table), before)
        self.assertIn("the row stays", report[0])
        # The series tag still on the earlier release is the same case.
        reg2, _, _ = rust_registry()
        reg2.tags["1.100-slim-trixie"] = b'{"manifests": []}'
        self.assertFalse(self.resolve(table_of(self.old_row()), reg2)[0])

    def test_nothing_changes_while_the_newer_release_has_no_support_dates(self):
        # The image of a release can be there before endoflife.date lists it.
        reg, index, per = rust_registry()

        def unlisted(version, today):
            raise u.Failure("endoflife.date lists no Rust 1.100")
        table = table_of({"id": "node24", "kind": "node"}, self.old_row())
        before = json.dumps(table)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            changed, report = self.resolve(table, reg, facts=unlisted)
        self.assertFalse(changed)
        self.assertIn("rust1.100 does not replace rust1.99", err.getvalue())
        self.assertEqual(json.dumps(table), before)
        self.assertEqual(reg.gets, [])
        self.assertEqual(report, ["- rust1.100: Rust 1.100.0 is stable but its support dates cannot be read yet (endoflife.date lists no Rust 1.100); the row stays"])
        # The row is replaced once the dates are there.
        changed, report = self.resolve(table, reg)
        self.assertTrue(changed)
        self.assertEqual(table["runtimes"][1]["version"], "1.100.0")

    def test_the_configuration_has_to_say_what_the_work_program_relies_on(self):
        for name, kw in {
            "version": dict(env=["RUST_VERSION=1.99.1", "RUSTUP_HOME=/usr/local/rustup", "CARGO_HOME=/usr/local/cargo"]),
            "rustup home": dict(env=["RUST_VERSION=1.100.0", "RUSTUP_HOME=/opt/rustup", "CARGO_HOME=/usr/local/cargo"]),
            "cargo home": dict(env=["RUST_VERSION=1.100.0", "RUSTUP_HOME=/usr/local/rustup", "CARGO_HOME=/home/x/.cargo"]),
            "no cargo home": dict(env=["RUST_VERSION=1.100.0", "RUSTUP_HOME=/usr/local/rustup"]),
            "volume": dict(volumes={"/data": {}}),
            "health check": dict(healthcheck={"Test": ["CMD", "true"]}),
        }.items():
            reg, _, _ = rust_registry(**kw)
            table = table_of(self.old_row())
            before = json.dumps(table)
            with self.assertRaises(u.Failure, msg=name):
                self.resolve(table, reg)
            self.assertEqual(json.dumps(table), before, name)

    def test_an_image_without_both_platforms_is_a_failure(self):
        reg, _, _ = rust_registry(platforms=("linux/amd64",))
        with self.assertRaises(u.Failure):
            self.resolve(table_of(), reg)

    def test_a_platform_of_another_architecture_is_a_failure(self):
        reg = FakeRegistry(env=RUST_ENV, volumes={})
        reg.add("1.100.0-slim-trixie", "1.100.0", "0", architecture="s390x")
        reg.tags["1.100-slim-trixie"] = reg.tags["1.100.0-slim-trixie"]
        with self.assertRaises(u.Failure):
            self.resolve(table_of(), reg)

    def test_only_names_the_row_to_look_at(self):
        reg, _, _ = rust_registry()
        table = table_of({"id": "node24", "kind": "node"})
        self.assertFalse(self.resolve(table, reg, only=["node24"])[0])
        self.assertEqual(reg.heads, [])
        # The channel is not asked when no Rust row is named.
        def unreachable():
            raise u.Failure("static.rust-lang.org did not answer")
        self.assertFalse(u.cmd_resolve_rust(table, ["node24"], "2026-11-26", [], registry=reg, stable=unreachable, facts_of=facts_100))
        self.assertTrue(self.resolve(table, reg, only=["rust1.100"])[0])

    def test_a_table_with_two_rust_rows_or_a_newer_one_than_stable_is_refused(self):
        reg, _, _ = rust_registry()
        with self.assertRaises(u.Failure):
            self.resolve(table_of(self.old_row(), self.old_row("1.98.0", id="rust1.98", series="1.98")), reg)
        with self.assertRaises(u.Failure):
            self.resolve(table_of(self.old_row("1.101.0", id="rust1.101", series="1.101")), reg)

    def test_a_release_that_is_not_the_supported_one_is_refused(self):
        reg, _, _ = rust_registry()
        with self.assertRaises(u.Failure):
            self.resolve(table_of(), reg, facts=lambda v, t: {"eol": "2026-11-12", "support": "end_of_life"})

    def test_mark_tested_records_the_rust_row_and_resolve_leaves_it_to_its_own_path(self):
        row = dict(self.old_row(), platforms={"linux/amd64": "sha256:a"}, tested={})
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            u.save(p, table_of(row))
            u.cmd_mark_tested(type("A", (), {"table": p, "platform": "linux/amd64", "only": [row["id"]]})())
            self.assertEqual(u.load(p)["runtimes"][0]["tested"], {"linux/amd64": "sha256:a"})
            saved = u.cmd_resolve_rust, u.support_dates, u.add_new_series, u.cmd_resolve_gradle
            u.cmd_resolve_rust = lambda *a, **k: False
            u.cmd_resolve_gradle = lambda *a, **k: False
            u.support_dates = lambda today: {}
            u.add_new_series = lambda *a, **k: False
            try:
                args = type("A", (), {"table": p, "report": os.path.join(d, "r.md"), "only": None})()
                self.assertEqual(u.cmd_resolve(args), 0)  # no docker command ran for the Rust row
            finally:
                u.cmd_resolve_rust, u.support_dates, u.add_new_series, u.cmd_resolve_gradle = saved


RUBY_CYCLES = {
    "4.1": {"cycle": "4.1", "releaseDate": "2026-12-25", "eol": "2030-03-31"},
    "4.0": {"cycle": "4.0", "releaseDate": "2025-12-25", "eol": "2029-03-31"},
    "3.4": {"cycle": "3.4", "releaseDate": "2024-12-24", "eol": "2028-03-31"},
    "3.3": {"cycle": "3.3", "releaseDate": "2023-12-25", "eol": "2027-03-31"},
    "3.2": {"cycle": "3.2", "releaseDate": "2022-12-25", "eol": "2026-03-31"},
}
RUBY_GEMRC = b"gem: --no-document\n"


def ruby_row(series="3.4", **over):
    row = u.skeleton("ruby", series, {"eol": "2028-03-31", "support": "supported"}, "2026-12-05")
    row.update(over)
    return row


class RubyTest(unittest.TestCase):
    def facts_output(self, series="3.4", **over):
        f = dict(version=series + ".13", rubygems="3.6.9", exe="/usr/local/bin/ruby", gem_dir="/usr/local/lib/ruby/gems/%s.0" % series,
                 sysconf="/usr/local/etc", gem_dir_exists="true")
        f.update(over)
        return "\n".join([f["version"], f["rubygems"], f["exe"], f["gem_dir"], f["sysconf"], f["gem_dir_exists"]])

    def read_versions(self, out, series="3.4"):
        saved = u.docker_run
        seen = []
        try:
            u.docker_run = lambda pinned, plat, *a, **k: seen.append((a, k)) or out
            return u.exact_versions(ruby_row(series), "ruby@sha256:" + "a" * 64, "linux/amd64"), seen
        finally:
            u.docker_run = saved

    def test_a_ruby_row_starts_from_the_standard_record_and_the_gem_directory(self):
        row = ruby_row("3.3")
        self.assertEqual((row["id"], row["image"], row["tag"]), ("ruby3.3", "ruby", "3.3-slim-trixie"))
        self.assertEqual(row["covered_paths"], ["/tmp", "/var/tmp", "/run/lock", "/usr/local/bundle"])
        keys = list(u.ordered(dict(reversed(list(row.items())), version="3.3.14", rubygems="3.5.22", gemrc_sha256="")))
        self.assertEqual(keys, [k for k in u.FIELD_ORDER if k in keys])
        self.assertLess(keys.index("version"), keys.index("rubygems"))
        self.assertLess(keys.index("gemrc_sha256"), keys.index("image"))

    def test_a_series_is_supported_until_its_end_date(self):
        self.assertEqual(u.support_facts("ruby", RUBY_CYCLES["3.4"], "2026-12-05"), {"eol": "2028-03-31", "support": "supported"})
        self.assertEqual(u.support_facts("ruby", RUBY_CYCLES["3.2"], "2026-12-05"), {"eol": "2026-03-31", "support": "end_of_life"})

    def test_support_dates_list_every_ruby_series(self):
        saved = u.cycles_of
        try:
            u.cycles_of = lambda kind: RUBY_CYCLES if kind == "ruby" else {}
            got = u.support_dates("2026-12-05")
        finally:
            u.cycles_of = saved
        self.assertEqual(sorted(got), ["ruby3.2", "ruby3.3", "ruby3.4", "ruby4.0", "ruby4.1"])
        self.assertEqual(got["ruby3.2"]["support"], "end_of_life")

    def test_series_newer_than_the_table_are_added_when_released_supported_and_tagged(self):
        table = table_of({"id": "ruby3.2", "kind": "ruby", "series": "3.2"})
        got = u.new_series(table, "ruby", RUBY_CYCLES, "2026-12-05", exists=lambda k, s: True)
        self.assertEqual([s for s, _ in got], ["3.3", "3.4", "4.0"])  # 4.1 is not released yet
        self.assertEqual(got[0][1], {"eol": "2027-03-31", "support": "supported"})
        got = u.new_series(table, "ruby", RUBY_CYCLES, "2026-12-05", exists=lambda k, s: s != "4.0")
        self.assertEqual([s for s, _ in got], ["3.3", "3.4"])

    def test_the_versions_and_the_places_the_work_program_fixes_are_read_from_ruby(self):
        got, seen = self.read_versions(self.facts_output())
        self.assertEqual(got, ("3.4.13", "3.6.9"))
        self.assertEqual(seen[0][0][:2], ("/usr/local/bin/ruby", "-e"))  # not whatever ruby is on PATH
        self.assertEqual(seen[0][1], {"user": "10001:10001"})

    def test_an_image_that_keeps_ruby_or_its_gems_elsewhere_is_a_failure(self):
        for name, over in {
            "executable": dict(exe="/opt/ruby/bin/ruby"),
            "default gem directory": dict(gem_dir="/usr/local/lib/ruby/gems/3.3.0"),
            "system configuration directory": dict(sysconf="/etc"),
            "version": dict(version="3.4"),
            "rubygems": dict(rubygems="3.6.9-rc1"),
            "missing default gem directory": dict(gem_dir_exists="false"),
        }.items():
            with self.assertRaises(u.Failure, msg=name):
                self.read_versions(self.facts_output(**over))
        with self.assertRaises(u.Failure):
            self.read_versions("3.4.13\n3.6.9")
        with self.assertRaises(u.Failure):
            self.read_versions(self.facts_output().rsplit("\n", 1)[0])

    def test_a_gemrc_of_default_arguments_is_accepted(self):
        for content in (b"gem: --no-document\n", b"# set by the image\n\ngem: --no-document --no-ri\n", b"gem:  --document \n", b""):
            u.check_gemrc(content)

    def test_a_gemrc_that_holds_more_than_default_arguments_is_refused(self):
        for content in (b":sources:\n- https://mirror.example/\n", b"gem: --source https://mirror.example/\n", b"gem: --clear-sources\n",
                        b"gem: --no-document --install-dir /tmp/x\n", b"install: --no-document\n", b"gem: --no-document\n:backtrace: true\n",
                        b"gem: \xff\n", b"gem:\n"):
            with self.assertRaises(u.Failure, msg=content):
                u.check_gemrc(content)

    def gemrc(self, code, out=b"", head=b"file|1|%d\n", content=RUBY_GEMRC):
        saved = u.run
        calls = []
        stdout = (head % len(content) if b"%d" in head else head) + content if out is None else out
        u.run = lambda *cmd, **kw: calls.append(cmd) or fake_process(code, stdout)
        try:
            return u.gemrc_sha256(ruby_row(), "ruby@sha256:" + "a" * 64, "linux/amd64"), calls
        finally:
            u.run = saved

    def test_the_sha256_of_the_gemrc_is_the_one_of_its_bytes_and_none_is_empty(self):
        got, calls = self.gemrc(0, None)
        self.assertEqual(got, hashlib.sha256(RUBY_GEMRC).hexdigest())
        self.assertIn("--network", calls[0])
        self.assertEqual(calls[0][calls[0].index("--user") + 1], "10001:10001")  # read as the job user
        self.assertEqual(calls[0][calls[0].index("--entrypoint") + 1], "/usr/local/bin/ruby")
        self.assertEqual(self.gemrc(4)[0], "")

    def test_a_gemrc_the_work_program_cannot_read_or_that_is_refused_is_a_failure(self):
        bad = {
            "no permission to look at it": dict(code=1),
            "unreadable by the job user": dict(code=1, out=b"file|1|19\n"),
            "a link": dict(code=0, out=None, head=b"link|1|%d\n"),
            "a FIFO": dict(code=0, out=None, head=b"fifo|1|%d\n", content=b""),
            "a directory": dict(code=0, out=None, head=b"directory|1|%d\n"),
            "two links": dict(code=0, out=None, head=b"file|2|%d\n"),
            "no stat line": dict(code=0, out=RUBY_GEMRC),
            "size differs from what was read": dict(code=0, out=b"file|1|999\n" + RUBY_GEMRC),
            "over the size limit": dict(code=0, out=b"file|1|%d\n" % (u.GEMRC_MAX_BYTES + 1) + b"x" * 10),
            "content": dict(code=0, out=None, content=b":sources:\n- https://mirror.example/\n"),
        }
        for name, kw in bad.items():
            with self.assertRaises(u.Failure, msg=name):
                self.gemrc(**kw)

    def resolve(self, gemrcs=("a" * 64, "a" * 64), report=None, row=None):
        index, amd, arm = "sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64
        names = ("resolve_index", "run", "exact_versions", "gemrc_sha256", "image_config", "scan_image", "trivy")
        saved = {n: getattr(u, n) for n in names}
        sums = iter(gemrcs)
        try:
            u.resolve_index = lambda image, tag: (index, {"linux/amd64": amd, "linux/arm64": arm})
            u.run = lambda *cmd, **kw: fake_process()
            u.exact_versions = lambda row, ref, plat: ("3.4.13", "3.6.9")
            u.gemrc_sha256 = lambda row, ref, plat: next(sums)
            u.image_config = lambda ref, plat: {"Env": ["RUBY_VERSION=3.4.13"]}
            u.scan_image = lambda ref, plat: ["/tmp", "/var/tmp", "/run/lock", "/usr/local/bundle"]
            u.trivy = lambda ref, plat: []
            return u.resolve_row(row or ruby_row(), {"eol": "2028-03-31", "support": "supported"}, "2026-12-05", [] if report is None else report)
        finally:
            for n, f in saved.items():
                setattr(u, n, f)

    def test_a_resolved_row_records_rubygems_the_gemrc_and_the_exact_tag(self):
        report = []
        new = self.resolve(report=report)
        self.assertEqual((new["version"], new["rubygems"], new["gemrc_sha256"], new["exact_tag"]), ("3.4.13", "3.6.9", "a" * 64, "3.4.13-slim-trixie"))
        self.assertNotIn("pip", new)
        self.assertEqual(report[0], "- ruby3.4: 3.4.13 (rubygems 3.6.9)  -> sha256:111111111111")

    def test_platforms_with_different_gemrc_files_are_a_failure(self):
        with self.assertRaises(u.Failure):
            self.resolve(gemrcs=("a" * 64, "b" * 64))

    def test_an_image_without_a_gemrc_is_recorded_with_an_empty_hash(self):
        self.assertEqual(self.resolve(gemrcs=("", ""))["gemrc_sha256"], "")

    def test_a_row_whose_rubygems_or_gemrc_changed_loses_its_test_record(self):
        tested = {"linux/amd64": "sha256:" + "2" * 64}
        same = self.resolve()
        row = dict(same, tested=tested)
        self.assertEqual(self.resolve(row=row)["tested"], tested)
        for field, value in (("rubygems", "3.6.8"), ("gemrc_sha256", "b" * 64)):
            self.assertEqual(self.resolve(row=dict(row, **{field: value}))["tested"], {}, field)


def composer_row(**over):
    row = {"id": "composer2", "kind": "composer", "series": "2", "image": "composer", "tag": "2",
           "covered_paths": ["/tmp", "/var/tmp", "/var/www/html"], "volumes_empty": True, "healthcheck": False,
           "checked": "2026-12-01", "tested": {}}
    row.update(over)
    return row


class ComposerTest(unittest.TestCase):
    def facts_output(self, **over):
        f = dict(php="8.5.13", composer="2.11.3", plugin_api="2.11.0", runtime_api="2.2.2")
        f.update(over)
        return "".join("%s=%s\n" % (k, v) for k, v in f.items())

    def read_versions(self, out):
        saved = u.docker_run
        seen = []
        try:
            u.docker_run = lambda pinned, plat, *a, **k: seen.append((a, k)) or out.rstrip("\n")
            row = {"id": "composer2", "kind": "composer", "series": "2"}
            return u.exact_versions(row, "composer@sha256:" + "a" * 64, "linux/amd64"), seen
        finally:
            u.docker_run = saved

    def test_the_fields_of_the_composer_row_are_written_in_the_table_order(self):
        keys = list(u.ordered(dict(reversed(list(composer_row().items())), version="2.11.3", php="8.5.13", composer_plugin_api="2.11.0",
                                   composer_runtime_api="2.2.2", exact_tag="2.11.3")))
        self.assertEqual(keys, [k for k in u.FIELD_ORDER if k in keys])
        self.assertLess(keys.index("version"), keys.index("php"))
        self.assertLess(keys.index("composer_runtime_api"), keys.index("image"))

    def test_the_versions_are_read_from_the_composer_file_by_the_php_of_the_image(self):
        got, seen = self.read_versions(self.facts_output())
        self.assertEqual(got, ("2.11.3", ("8.5.13", "2.11.0", "2.2.2")))
        args = seen[0][0]
        self.assertEqual((args[0], args[1]), ("/usr/local/bin/php", "-r"))  # not whatever php is on PATH
        self.assertEqual(args[3], "/usr/bin/composer")
        for const in ("PluginInterface::PLUGIN_API_VERSION", "Composer::RUNTIME_API_VERSION", "Composer::VERSION", "PHP_VERSION"):
            self.assertIn(const, args[2])
        self.assertEqual(seen[0][1], {"user": "10001:10001"})

    def test_output_that_is_not_the_four_versions_is_a_failure(self):
        good = self.facts_output()
        for name, out in {
            "a missing line": good.rsplit("\n", 2)[0],
            "a repeated line": good + "php=8.5.13\n",
            "an unknown key": good + "extra=1.2.3\n",
            "no value": self.facts_output(php=""),
            "a version of two numbers": self.facts_output(composer="2.11"),
            "a suffix": self.facts_output(plugin_api="2.11.0-dev"),
            "text": "Fatal error: Uncaught Error",
        }.items():
            with self.assertRaises(u.Failure, msg=name):
                self.read_versions(out)

    def resolve(self, report=None, row=None, env=None, exact_index=None, paths=None):
        index, amd, arm = "sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64
        names = ("resolve_index", "run", "exact_versions", "image_config", "scan_image", "trivy")
        saved = {n: getattr(u, n) for n in names}
        try:
            tags = {"2": index, "2.11.3": exact_index or index}
            u.resolve_index = lambda image, tag: (tags[tag], {"linux/amd64": amd, "linux/arm64": arm})
            u.run = lambda *cmd, **kw: fake_process()
            u.exact_versions = lambda row, ref, plat: ("2.11.3", ("8.5.13", "2.11.0", "2.2.2"))
            u.image_config = lambda ref, plat: {"Env": env or ["PHP_VERSION=8.5.13", "COMPOSER_VERSION=2.11.3"]}
            u.scan_image = lambda ref, plat: paths or ["/tmp", "/var/tmp", "/var/www/html"]
            u.trivy = lambda ref, plat: []
            return u.resolve_row(row or composer_row(), None, "2026-12-07", [] if report is None else report)
        finally:
            for n, f in saved.items():
                setattr(u, n, f)

    def test_a_resolved_row_records_the_versions_the_exact_tag_and_no_support_dates(self):
        report = []
        new = self.resolve(report=report)
        self.assertEqual((new["version"], new["php"], new["composer_plugin_api"], new["composer_runtime_api"], new["exact_tag"]),
                         ("2.11.3", "8.5.13", "2.11.0", "2.2.2", "2.11.3"))
        for k in ("eol", "support", "pip", "rubygems", "gemrc_sha256"):
            self.assertNotIn(k, new)
        self.assertEqual(report[0], "- composer2: 2.11.3 (php 8.5.13, plugin API 2.11.0, runtime API 2.2.2)  -> sha256:111111111111")

    def test_the_images_own_versions_have_to_agree_with_what_php_reports(self):
        for name, env in {
            "composer": ["PHP_VERSION=8.5.13", "COMPOSER_VERSION=2.11.2"],
            "php": ["PHP_VERSION=8.5.12", "COMPOSER_VERSION=2.11.3"],
            "no php": ["COMPOSER_VERSION=2.11.3"],
        }.items():
            with self.assertRaises(u.Failure, msg=name):
                self.resolve(env=env)

    def test_the_exact_tag_has_to_be_the_image_the_series_tag_points_at(self):
        with self.assertRaises(u.Failure):
            self.resolve(exact_index="sha256:" + "9" * 64)

    def test_what_the_job_user_could_write_has_to_be_what_the_row_covers(self):
        with self.assertRaises(u.Failure):
            self.resolve(paths=["/tmp", "/var/tmp", "/run/lock", "/var/www/html"])

    def test_a_row_whose_php_or_api_versions_changed_loses_its_test_record(self):
        tested = {"linux/amd64": "sha256:" + "2" * 64}
        row = dict(self.resolve(), tested=tested)
        self.assertEqual(self.resolve(row=row)["tested"], tested)
        for field, value in (("php", "8.5.12"), ("composer_plugin_api", "2.10.0"), ("composer_runtime_api", "2.2.1")):
            self.assertEqual(self.resolve(row=dict(row, **{field: value}))["tested"], {}, field)

    def test_support_dates_and_new_series_do_not_look_at_composer(self):
        self.assertNotIn("composer", u.KINDS)


class ApkRowTest(unittest.TestCase):
    def read_with(self, outputs, row):
        saved = u.docker_run
        u.docker_run = lambda pinned, platform, *args, user=None: outputs[args[0]]
        try:
            return u.apk_versions(row, "alpine@sha256:x", "linux/amd64")
        finally:
            u.docker_run = saved

    def test_the_versions_are_read_from_the_image(self):
        out = {"cat": "3.23.8", u.APK_FILE: "apk-tools 3.0.9-r0, compiled for x86_64.\nmore"}
        self.assertEqual(self.read_with(out, {"id": "apk3", "series": "3"}), ("3.23.8", "apk-tools 3.0.9-r0"))

    def test_the_platforms_of_one_image_report_the_same(self):
        row = {"id": "apk3", "series": "3"}
        amd = self.read_with({"cat": "3.23.8", u.APK_FILE: "apk-tools 3.0.9-r0, compiled for x86_64."}, row)
        arm = self.read_with({"cat": "3.23.8", u.APK_FILE: "apk-tools 3.0.9-r0, compiled for aarch64."}, row)
        self.assertEqual(amd, arm)

    def test_an_apk_of_another_series_is_a_failure(self):
        out = {"cat": "3.22.8", u.APK_FILE: "apk-tools 2.14.13, compiled for x86_64."}
        with self.assertRaises(u.Failure):
            self.read_with(out, {"id": "apk3", "series": "3"})

    def test_a_release_that_is_not_alpine_3_is_a_failure(self):
        out = {"cat": "4.0.0", u.APK_FILE: "apk-tools 3.0.9-r0, compiled for x86_64."}
        with self.assertRaises(u.Failure):
            self.read_with(out, {"id": "apk3", "series": "3"})

    def test_only_apk3_follows_alpine_latest_and_apk_is_not_a_language_kind(self):
        row = {"id": "apk2", "image": "alpine", "tag": "3.22"}
        u.follow_alpine_latest(row)
        self.assertEqual(row["tag"], "3.22")
        self.assertNotIn("apk", u.KINDS)


if __name__ == "__main__":
    unittest.main()
