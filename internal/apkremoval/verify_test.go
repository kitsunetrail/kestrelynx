package apkremoval

import "testing"

func TestVerifyRunsReadsOnlyThePlainRemoval(t *testing.T) {
	sel := Selection{Removed: []Ref{{"a", "1"}, {"b", "2"}}}
	good := "(1/2) Purging a (1)\n(2/2) Purging b (2)\nOK: 1 MiB in 3 packages\n"
	if err := VerifyRuns(nil, Run{Stdout: good}, sel); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"a summary that names no size":   "(1/2) Purging a (1)\n(2/2) Purging b (2)\nOK: unknown in 3 packages\n",
		"a summary with another unit":    "(1/2) Purging a (1)\n(2/2) Purging b (2)\nOK: 1 TiB in 3 packages\n",
		"a summary in the middle":        "(1/2) Purging a (1)\nOK: 1 MiB in 3 packages\n(2/2) Purging b (2)\nOK: 1 MiB in 3 packages\n",
		"no line break at the end":       "(1/2) Purging a (1)\n(2/2) Purging b (2)\nOK: 1 MiB in 3 packages",
		"a package that is not expected": "(1/2) Purging a (1)\n(2/2) Purging c (2)\nOK: 1 MiB in 3 packages\n",
		"another version":                "(1/2) Purging a (1)\n(2/2) Purging b (3)\nOK: 1 MiB in 3 packages\n",
		"one twice":                      "(1/2) Purging a (1)\n(2/2) Purging a (1)\nOK: 1 MiB in 3 packages\n",
		"a number out of order":          "(2/2) Purging a (1)\n(1/2) Purging b (2)\nOK: 1 MiB in 3 packages\n",
		"an installation":                "(1/2) Purging a (1)\n(2/2) Installing b (2)\nOK: 1 MiB in 3 packages\n",
		"one missing":                    "(1/1) Purging a (1)\nOK: 1 MiB in 3 packages\n",
	} {
		if err := VerifyRuns(nil, Run{Stdout: out}, sel); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, run := range map[string]Run{
		"an exit code":    {Stdout: good, ExitCode: 1},
		"errors printed":  {Stdout: good, Stderr: "WARNING"},
		"an output cut":   {Stdout: good, Truncated: true},
		"a step not run":  {ExitCode: -1},
		"an empty output": {},
	} {
		if err := VerifyRuns(nil, run, sel); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The kept packages are run through apk exactly when there are any, and
	// adding them changes nothing.
	kept := sel
	kept.Keep = []string{"k"}
	add := Run{Stdout: "OK: 1 MiB in 3 packages\n"}
	if err := VerifyRuns(&add, Run{Stdout: good}, kept); err != nil {
		t.Error(err)
	}
	if err := VerifyRuns(nil, Run{Stdout: good}, kept); err == nil {
		t.Error("kept packages that were not run: accepted")
	}
	if err := VerifyRuns(&add, Run{Stdout: good}, sel); err == nil {
		t.Error("an add without kept packages: accepted")
	}
	installs := Run{Stdout: "(1/1) Installing k (1)\nOK: 1 MiB in 4 packages\n"}
	if err := VerifyRuns(&installs, Run{Stdout: good}, kept); err == nil {
		t.Error("an add that installs: accepted")
	}
}
