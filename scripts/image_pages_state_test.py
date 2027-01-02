import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import image_pages_state as s


class FakeRegistry:
    """Stands in for oras: keeps the files of each tag, and fails on request."""

    def __init__(self, root):
        self.root = root
        self.pushed = []
        # Maps a command and a tag to the error oras ends with.
        self.errors = {}

    def __call__(self, args, cwd=None):
        command = " ".join(args[:2]) if args[0] == "manifest" else args[0]
        reference = args[2] if args[0] == "manifest" else args[1]
        tag = reference.rsplit(":", 1)[1]
        kept = os.path.join(self.root, tag)
        error = self.errors.get((command, tag))
        if error:
            return subprocess.CompletedProcess(args, 1, "", error)
        if command in ("manifest fetch", "pull"):
            if not os.path.isdir(kept):
                return subprocess.CompletedProcess(args, 1, "", "Error: %s: not found" % reference)
            if command == "pull":
                shutil.copytree(kept, args[3])
            return subprocess.CompletedProcess(args, 0, "{}", "")
        staged = kept + ".new"
        os.makedirs(staged)
        for file in args[2:]:
            shutil.copy(os.path.join(cwd, file), staged)
        shutil.rmtree(kept, ignore_errors=True)
        os.rename(staged, kept)
        self.pushed.append(tag)
        return subprocess.CompletedProcess(args, 0, "", "")

    def digests(self, tag):
        out = {}
        for file in os.listdir(os.path.join(self.root, tag)):
            with open(os.path.join(self.root, tag, file), "rb") as f:
                out[file] = hashlib.sha256(f.read()).hexdigest()
        return out


def write(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def scan(state, images):
    """Leaves what a scan leaves; images maps a name to the files of its content."""
    index = {"images": [{"name": name} for name in images]}
    write(os.path.join(state, "data", "index.json"), json.dumps(index))
    for name, files in images.items():
        if files is None:  # the image was never evaluated and fetched nothing
            continue
        write(os.path.join(state, "data", name + ".json"), json.dumps(files))
        shutil.rmtree(os.path.join(state, "inventory", name), ignore_errors=True)
        for file in files:
            write(os.path.join(state, "inventory", name, file), file)


def files_of(state):
    out = []
    for top in ("data", "inventory"):
        for directory, _, files in os.walk(os.path.join(state, top)):
            out += [os.path.relpath(os.path.join(directory, file), state) for file in files]
    return sorted(out)


class StateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.registry = FakeRegistry(os.path.join(self.tmp.name, "registry"))
        self.runs = 0

    def state(self):
        self.runs += 1
        return os.path.join(self.tmp.name, "state%d" % self.runs)

    def run_scan(self, images, first=False):
        state = self.state()
        s.pull("r", state, first, self.registry)
        scan(state, images)
        s.push("r", state, self.registry)
        return state

    def test_round_trip(self):
        before = self.run_scan({"app": ["a", "b"], "web": ["c"], "new": None}, first=True)
        self.assertEqual(self.registry.pushed, ["init", "state", "results"])
        self.assertEqual(sorted(self.registry.digests("state")), ["inventory-app.tar", "inventory-web.tar", "results.tar.gz"])
        self.assertEqual(sorted(self.registry.digests("results")), ["results.tar.gz"])
        after = self.state()
        s.pull("r", after, False, self.registry)
        self.assertEqual(files_of(after), files_of(before))
        self.assertEqual(sorted(os.listdir(after)), ["data", "inventory"])

    def test_unchanged_content_is_the_same_blob(self):
        self.run_scan({"app": ["a"], "web": ["b"]}, first=True)
        first = self.registry.digests("state")
        self.run_scan({"app": ["a"], "web": ["b", "c"]})
        second = self.registry.digests("state")
        self.assertEqual(first["inventory-app.tar"], second["inventory-app.tar"])
        self.assertNotEqual(first["inventory-web.tar"], second["inventory-web.tar"])
        self.assertNotEqual(first["results.tar.gz"], second["results.tar.gz"])

    def test_content_of_an_image_without_results_comes_back(self):
        # The evaluation of app failed after its content was fetched.
        state = self.state()
        s.pull("r", state, True, self.registry)
        scan(state, {"app": ["a"], "web": ["b"]})
        os.remove(os.path.join(state, "data", "app.json"))
        s.push("r", state, self.registry)
        after = self.state()
        s.pull("r", after, False, self.registry)
        self.assertIn(os.path.join("inventory", "app", "a"), files_of(after))

    def test_first_run_refuses_an_existing_state(self):
        self.run_scan({"app": ["a"]}, first=True)
        with self.assertRaisesRegex(s.Failure, "already holds a state"):
            s.pull("r", self.state(), True, self.registry)

    def test_first_run_stops_when_the_registry_does_not_answer(self):
        self.run_scan({"app": ["a"]}, first=True)
        for error in ("429 too many requests", "dial tcp: i/o timeout", "500 internal server error"):
            self.registry.errors[("manifest fetch", "state")] = error
            with self.assertRaisesRegex(s.Failure, "cannot tell"):
                s.pull("r", self.state(), True, self.registry)

    def test_first_run_stops_when_the_registry_answers_about_access(self):
        # The state is there; only this one question is refused.
        self.run_scan({"app": ["a"]}, first=True)
        before = self.registry.digests("state")
        for error in ("Error response from registry: denied", "401 unauthorized"):
            self.registry.errors[("manifest fetch", "state")] = error
            with self.assertRaisesRegex(s.Failure, "cannot tell"):
                s.pull("r", self.state(), True, self.registry)
        self.assertEqual(self.registry.digests("state"), before)

    def test_first_run_creates_the_repository_before_it_asks(self):
        state = self.state()
        s.pull("r", state, True, self.registry)
        self.assertEqual(self.registry.pushed, ["init"])
        self.assertEqual(os.listdir(state), [])
        self.registry.errors[("push", "init")] = "denied"
        with self.assertRaisesRegex(s.Failure, "cannot store in the repository"):
            s.pull("r", self.state(), True, self.registry)

    def test_pull_fails_without_a_state(self):
        with self.assertRaisesRegex(s.Failure, "holds no state"):
            s.pull("r", self.state(), False, self.registry)

    def test_pull_fails_when_the_state_cannot_be_fetched(self):
        self.run_scan({"app": ["a"]}, first=True)
        self.registry.errors[("pull", "state")] = "unexpected EOF"
        with self.assertRaisesRegex(s.Failure, "cannot fetch the state"):
            s.pull("r", self.state(), False, self.registry)

    def test_pull_refuses_a_directory_in_use(self):
        self.run_scan({"app": ["a"]}, first=True)
        state = self.state()
        write(os.path.join(state, "data", "index.json"), "{}")
        with self.assertRaisesRegex(s.Failure, "not empty"):
            s.pull("r", state, False, self.registry)

    def test_failed_push_of_the_state_changes_nothing(self):
        self.run_scan({"app": ["a"]}, first=True)
        before = self.registry.digests("state")
        self.registry.errors[("push", "state")] = "denied"
        with self.assertRaisesRegex(s.Failure, "cannot store state"):
            self.run_scan({"app": ["a", "b"]})
        self.assertEqual(self.registry.digests("state"), before)
        del self.registry.errors[("push", "state")]
        # The next run starts from what the run before the failed one stored.
        state = self.state()
        s.pull("r", state, False, self.registry)
        self.assertEqual(os.listdir(os.path.join(state, "inventory", "app")), ["a"])

    def test_failed_push_of_the_results_leaves_a_whole_state(self):
        self.run_scan({"app": ["a"]}, first=True)
        self.registry.errors[("push", "results")] = "denied"
        with self.assertRaisesRegex(s.Failure, "cannot store results"):
            self.run_scan({"app": ["a", "b"]})
        del self.registry.errors[("push", "results")]
        state = self.state()
        s.pull("r", state, False, self.registry)
        self.assertEqual(sorted(os.listdir(os.path.join(state, "inventory", "app"))), ["a", "b"])
        with open(os.path.join(state, "data", "app.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f), ["a", "b"])

    def test_push_refuses_a_state_without_results(self):
        state = self.state()
        s.pull("r", state, True, self.registry)
        with self.assertRaisesRegex(s.Failure, "cannot read"):
            s.push("r", state, self.registry)
        write(os.path.join(state, "data", "index.json"), json.dumps({"images": []}))
        with self.assertRaisesRegex(s.Failure, "no results"):
            s.push("r", state, self.registry)
        self.assertEqual(self.registry.pushed, ["init"])

    def test_image_names_must_fit_a_file_name(self):
        state = self.state()
        write(os.path.join(state, "data", "index.json"), json.dumps({"images": [{"name": "../x"}]}))
        with self.assertRaisesRegex(s.Failure, "cannot be part of a file name"):
            s.image_names(state)

    def test_unexpected_file_in_the_state(self):
        self.run_scan({"app": ["a"]}, first=True)
        write(os.path.join(self.registry.root, "state", "other.tar"))
        with self.assertRaisesRegex(s.Failure, "unexpected file"):
            s.pull("r", self.state(), False, self.registry)


if __name__ == "__main__":
    unittest.main()
