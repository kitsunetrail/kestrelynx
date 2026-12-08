package apkremoval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// caseSpec is what a container of the case's image was seen to do: the
// packages in use, the ones that could not be judged, the vulnerable ones and
// the ones kept on principle. Every package it does not name was never
// observed in use.
type caseSpec struct {
	Apk         string   `json:"apk"`
	InUse       []string `json:"in_use"`
	Unavailable []string `json:"unavailable"`
	Vulnerable  []string `json:"vulnerable"`
	Kept        []string `json:"kept"`
}

// golden is the selection a case is expected to make.
type golden struct {
	Remove  []string     `json:"remove"`
	Keep    []string     `json:"keep"`
	Removed []Ref        `json:"removed"`
	Targets []Ref        `json:"targets"`
	Reason  Reason       `json:"reason"`
	Skipped []goldenSkip `json:"skipped"`
}

type goldenSkip struct {
	Package string   `json:"package"`
	Reason  Reason   `json:"reason"`
	By      []string `json:"by"`
}

// caseFiles answers file kinds from a case: every path the database lists is
// a regular file unless the case's kinds file says what else it is.
type caseFiles map[string]FileKind

func (c caseFiles) Kind(p string) FileKind {
	if k, ok := c[p]; ok {
		return k
	}
	return FileRegular
}

func readKinds(t *testing.T, b []byte) caseFiles {
	t.Helper()
	out := caseFiles{}
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if line == "" {
			continue
		}
		kind, p, ok := strings.Cut(line, " ")
		k, known := map[string]FileKind{"l": FileSymlink, "d": FileDir, "o": FileOther, "m": FileMissing}[kind]
		if !ok || !known {
			t.Fatalf("kinds: unreadable line %q", line)
		}
		out[p] = k
	}
	return out
}

func set(names []string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// refs returns the named packages of a database with their versions.
func refs(db *DB, names []string) map[Ref]bool {
	m := map[Ref]bool{}
	for _, n := range names {
		if p, ok := db.Lookup(n); ok {
			m[Ref{p.Name, p.Version}] = true
		}
	}
	return m
}

func loadCase(t *testing.T, dir string) (Input, caseSpec) {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var spec caseSpec
	if err := json.Unmarshal(read("case.json"), &spec); err != nil {
		t.Fatal(err)
	}
	db, err := ParseInstalled(read("installed"), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	world, err := ParseWorld(read("world"), db)
	if err != nil {
		t.Fatal(err)
	}
	kinds := readKinds(t, read("kinds"))
	inUse, unavailable := set(spec.InUse), set(spec.Unavailable)
	for _, n := range append(append(append([]string(nil), spec.InUse...), spec.Unavailable...), spec.Vulnerable...) {
		if _, ok := db.Lookup(n); !ok {
			t.Fatalf("case.json names %q, which the database does not hold", n)
		}
	}
	return Input{
		DB: db, World: world, Files: kinds,
		Usage: func(r Ref) Usage {
			switch {
			case inUse[r.Name]:
				return UsageInUse
			case unavailable[r.Name]:
				return UsageUnavailable
			}
			return UsageNotObserved
		},
		Vulnerable: refs(db, spec.Vulnerable),
		Kept:       set(spec.Kept),
	}, spec
}

func toGolden(res Result) golden {
	g := golden{Reason: res.Reason, Remove: []string{}, Keep: []string{}, Removed: []Ref{}, Targets: []Ref{}, Skipped: []goldenSkip{}}
	if s := res.Selection; s != nil {
		g.Remove = append(g.Remove, s.Remove...)
		g.Keep = append(g.Keep, s.Keep...)
		g.Removed = append(g.Removed, s.Removed...)
		g.Targets = append(g.Targets, s.Targets...)
	}
	for _, sk := range res.Skipped {
		by := sk.By
		if by == nil {
			by = []string{}
		}
		g.Skipped = append(g.Skipped, goldenSkip{sk.Package.Name, sk.Reason, by})
	}
	return g
}

var purgingLine = regexp.MustCompile(`^\( *(\d+)/(\d+)\) Purging (\S+) \((\S+)\)$`)

// purged reads the packages a recorded `apk del --simulate` run removed, and
// fails on any line that is neither a removal nor the closing summary.
func purged(t *testing.T, path string) []Ref {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []Ref
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	for i, line := range lines {
		if m := purgingLine.FindStringSubmatch(line); m != nil {
			out = append(out, Ref{m[3], m[4]})
			continue
		}
		if i == len(lines)-1 && strings.HasPrefix(line, "OK: ") {
			continue
		}
		t.Fatalf("%s: unexpected line %q", path, line)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out
}

// TestCases runs every case under testdata/cases and compares the selection
// with the recorded one, and the predicted removals with what the real apk
// printed for that selection (testdata/gen/simulate.sh records it).
//
// UPDATE_APKREMOVAL=1 rewrites the recorded selections; the apk output then
// has to be recorded again with simulate.sh.
func TestCases(t *testing.T) {
	dirs, err := filepath.Glob("testdata/cases/*")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			in, _ := loadCase(t, dir)
			got := toGolden(Select(in))
			goldenPath := filepath.Join(dir, "selection.json")
			if os.Getenv("UPDATE_APKREMOVAL") == "1" {
				b, err := json.MarshalIndent(got, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(goldenPath, append(b, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			b, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatal(err)
			}
			var want golden
			if err := json.Unmarshal(b, &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				gb, _ := json.MarshalIndent(got, "", "  ")
				t.Fatalf("selection differs from %s:\n%s", goldenPath, gb)
			}
			if len(got.Remove) == 0 {
				for _, f := range []string{"apk-del.out", "apk-add.out"} {
					if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
						t.Fatalf("%s is recorded for a case that selects nothing", f)
					}
				}
				return
			}
			if apk := purged(t, filepath.Join(dir, "apk-del.out")); !reflect.DeepEqual(apk, got.Removed) {
				t.Fatalf("apk purges %v, the selection predicts %v", apk, got.Removed)
			}
			addPath := filepath.Join(dir, "apk-add.out")
			if len(got.Keep) == 0 {
				if _, err := os.Stat(addPath); err == nil {
					t.Fatal("apk-add.out is recorded for a case that keeps nothing")
				}
				return
			}
			if kept := purged(t, addPath); len(kept) != 0 {
				t.Fatalf("adding the kept packages changes the installation: %v", kept)
			}
		})
	}
}

// selectCase returns the selection of one case by name.
func selectCase(t *testing.T, name string) Result {
	t.Helper()
	in, _ := loadCase(t, filepath.Join("testdata", "cases", name))
	return Select(in)
}

func names(refs []Ref) []string {
	out := []string{}
	for _, r := range refs {
		out = append(out, r.Name)
	}
	return out
}

func wantSelection(t *testing.T, res Result, remove, keep, removed []string) {
	t.Helper()
	if res.Selection == nil {
		t.Fatalf("no selection: %s", res.Reason)
	}
	s := res.Selection
	if !reflect.DeepEqual(s.Remove, remove) || !reflect.DeepEqual(append([]string{}, s.Keep...), keep) || !reflect.DeepEqual(names(s.Removed), removed) {
		t.Fatalf("remove %v keep %v removed %v; want %v %v %v", s.Remove, s.Keep, names(s.Removed), remove, keep, removed)
	}
}

// The expectations below spell out the rules the recorded cases stand for,
// so that a rewritten selection.json cannot quietly change one of them.

func TestKeepsDataPackageOfARemovedRoot(t *testing.T) {
	// node:24-alpine. Removing apk-tools would take the certificate bundle
	// along; it is data, so it is added to the world and stays.
	wantSelection(t, selectCase(t, "node24"), []string{"apk-tools"}, []string{"ca-certificates-bundle"},
		[]string{"apk-tools", "libapk", "libcrypto3", "libssl3", "ssl_client", "zlib"})
	wantSelection(t, selectCase(t, "s-keep-data"), []string{"A"}, []string{"T"}, []string{"A", "V"})
}

func TestDataPackageAnotherRootNeedsIsNotAddedToTheWorld(t *testing.T) {
	wantSelection(t, selectCase(t, "s-data-other-root"), []string{"A"}, []string{}, []string{"A", "V"})
}

func TestRootIsNotRemovedWhenItsFindingStaysBehindKeptData(t *testing.T) {
	// A needs data T, which needs vulnerable V. Keeping T keeps V, so
	// removing A would resolve nothing: only B goes.
	wantSelection(t, selectCase(t, "s-data-chain"), []string{"B"}, []string{}, []string{"B", "W"})
}

func TestSymlinksDoNotMakeADataPackageExecutable(t *testing.T) {
	in, _ := loadCase(t, filepath.Join("testdata", "cases", "node24"))
	p, ok := in.DB.Lookup("ca-certificates-bundle")
	if !ok {
		t.Fatal("no ca-certificates-bundle")
	}
	executable := 0
	for _, f := range p.Files {
		if f.Mode&0o111 != 0 {
			executable++
		}
	}
	if executable == 0 {
		t.Fatal("the fixture no longer records links with execute bits")
	}
	if c := Classify(p, in.Files); c != ClassData {
		t.Fatalf("class %v, want data", c)
	}
}

func TestClassify(t *testing.T) {
	regular := caseFiles{}
	for _, c := range []struct {
		name  string
		pkg   Package
		files Files
		want  Class
	}{
		{"program", Package{Files: []File{{"usr/bin/x", 0o755}}}, regular, ClassCode},
		{"library", Package{Files: []File{{"usr/lib/libx.so.1.2", 0o644}}}, regular, ClassCode},
		{"module outside the library path", Package{Files: []File{{"usr/lib/nginx/modules/m.so", 0o644}}}, regular, ClassCode},
		{"executable document", Package{Files: []File{{"usr/share/doc/x/README.md", 0o755}}}, regular, ClassData},
		{"data", Package{Files: []File{{"usr/share/x/data", 0o644}}}, regular, ClassData},
		{"link to a library", Package{Files: []File{{"usr/lib/libx.so.1", 0o777}}}, caseFiles{"usr/lib/libx.so.1": FileSymlink}, ClassData},
		{"missing program", Package{Files: []File{{"usr/bin/x", 0o755}}}, caseFiles{"usr/bin/x": FileMissing}, ClassData},
		{"file named like an sbom parent", Package{Dirs: []string{"var"}, Files: []File{{"var/lib", 0o644}}}, regular, ClassData},
		{"unknown kind", Package{Files: []File{{"usr/bin/x", 0o755}}}, nil, ClassData},
		{"directory only", Package{Dirs: []string{"var/empty"}}, regular, ClassData},
		{"nothing", Package{}, regular, ClassEmpty},
		{"sbom only", Package{Dirs: []string{"var/lib/db/sbom"}, Files: []File{{"var/lib/db/sbom/x.spdx.json", 0o644}}}, regular, ClassEmpty},
		{"sbom parents only", Package{Dirs: []string{"var", "var/lib", "var/lib/db", "var/lib/db/sbom"}}, regular, ClassEmpty},
		{"directory below the sbom directory", Package{Dirs: []string{"var/lib/db/sbom/sub"}}, regular, ClassData},
		{"name ending in .so alone", Package{Files: []File{{"usr/share/x/.so", 0o644}}}, regular, ClassData},
		{"so in the middle", Package{Files: []File{{"usr/share/x/a.so.txt", 0o644}}}, regular, ClassData},
	} {
		if got := Classify(c.pkg, c.files); got != c.want {
			t.Errorf("%s: class %v, want %v", c.name, got, c.want)
		}
	}
}

func TestWolfiBaseHoldsNothing(t *testing.T) {
	in, _ := loadCase(t, filepath.Join("testdata", "cases", "wolfi"))
	p, ok := in.DB.Lookup("wolfi-base")
	if !ok {
		t.Fatal("no wolfi-base")
	}
	if len(p.Files) == 0 {
		t.Fatal("the fixture no longer records the package's bill of materials")
	}
	if c := Classify(p, in.Files); c != ClassEmpty {
		t.Fatalf("class %v, want empty", c)
	}
	// apk-tools is pinned in the world and wolfi-base needs it: both lines go.
	wantSelection(t, selectCase(t, "wolfi"), []string{"apk-tools", "wolfi-base"}, []string{}, []string{"apk-tools", "wolfi-base"})
}

func TestNothingIsSelected(t *testing.T) {
	for name, want := range map[string]Reason{
		"s-in-use-dep":        ReasonNothingRemovable,  // the root's dependency is in use
		"s-held-root":         ReasonNothingRemovable,  // a root in use needs the vulnerable root
		"s-install-if":        ReasonNothingRemovable,  // install_if alone is no reason to pick a root
		"s-install-if-in-use": ReasonNothingRemovable,  // the removal would take a package in use, through install_if
		"s-multi-provider":    ReasonProviderAmbiguous, // two packages satisfy the dependency
		"s-virtual":           ReasonNothingRemovable,  // a --virtual bundle holds the package
		"s-provided-root":     ReasonNothingRemovable,  // the world names a provided command, not the package
		"s-data-target":       ReasonNothingRemovable,  // the vulnerable package is data
	} {
		res := selectCase(t, name)
		if res.Selection != nil || res.Reason != want {
			t.Errorf("%s: selection %v reason %q, want none and %q", name, res.Selection, res.Reason, want)
		}
	}
}

func TestSkippedReasons(t *testing.T) {
	for name, want := range map[string]goldenSkip{
		"s-in-use-dep":       {"A", ReasonWouldRemoveKept, []string{"L"}},
		"s-held-root":        {"B", ReasonNeededByInUse, []string{"A"}},
		"s-data-target":      {"T", ReasonDataOnly, []string{}},
		"s-kept-by-operator": {"V", ReasonNeededByKept, []string{"A"}},
		"s-unavailable":      {"V", ReasonUsageUnavailable, []string{}},
		"s-shell":            {"V", ReasonNeededByKept, []string{"sh"}},
		"s-virtual":          {"X", ReasonNeededByKept, []string{".build-deps"}},
	} {
		g := toGolden(selectCase(t, name))
		found := false
		for _, sk := range g.Skipped {
			if sk.Package == want.Package {
				found = true
				if !reflect.DeepEqual(sk, want) {
					t.Errorf("%s: skipped %+v, want %+v", name, sk, want)
				}
			}
		}
		if !found {
			t.Errorf("%s: %s is not among the skipped packages %+v", name, want.Package, g.Skipped)
		}
	}
}

func TestOtherRules(t *testing.T) {
	// Both roots that need the shared library go.
	wantSelection(t, selectCase(t, "s-shared-dep"), []string{"A", "B"}, []string{}, []string{"A", "B", "L"})
	// A version pin does not stop a removal by name.
	wantSelection(t, selectCase(t, "s-pinned"), []string{"A"}, []string{}, []string{"A", "V"})
	// A package install_if brings in goes with the root it follows.
	wantSelection(t, selectCase(t, "s-install-if-follows"), []string{"A"}, []string{}, []string{"A", "Q", "V"})
	// The operator's list and what cannot be judged leave the other root.
	wantSelection(t, selectCase(t, "s-kept-by-operator"), []string{"B"}, []string{}, []string{"B", "W"})
	wantSelection(t, selectCase(t, "s-unavailable"), []string{"B"}, []string{}, []string{"B", "W"})
	wantSelection(t, selectCase(t, "s-shell"), []string{"A"}, []string{}, []string{"A", "W"})
	// A document with an execute bit and a bare directory are data: kept.
	wantSelection(t, selectCase(t, "s-doc-only"), []string{"A"}, []string{"D"}, []string{"A", "V"})
	wantSelection(t, selectCase(t, "s-dir-only"), []string{"A"}, []string{"E"}, []string{"A", "V"})
	// A package without files goes with what it needs.
	wantSelection(t, selectCase(t, "s-meta"), []string{"M"}, []string{}, []string{"A", "M", "V"})
}

func TestParseInstalledRefuses(t *testing.T) {
	lim := DefaultLimits()
	for name, src := range map[string]string{
		"no name":             "V:1\n\n",
		"twice":               "P:a\nV:1\n\nP:a\nV:2\n\n",
		"no version":          "P:a\n\n",
		"file before a dir":   "P:a\nV:1\nR:x\n\n",
		"not a field":         "P:a\nnonsense\n\n",
		"unreadable mode":     "P:a\nV:1\nF:usr/bin\nR:x\na:0:0:rwx\n\n",
		"mode with more bits": "P:a\nV:1\nF:usr/bin\nR:x\na:0:0:17777\n\n",
	} {
		if _, err := ParseInstalled([]byte(src), lim); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	small := Limits{MaxPackages: 1, MaxLinks: 2, MaxFiles: 2, MaxEdges: 1, MaxPathBytes: 1 << 20, MaxPathLen: 4096}
	for name, src := range map[string]string{
		"packages": "P:a\nV:1\n\nP:b\nV:1\n\n",
		"links":    "P:a\nV:1\nD:x y z\n\n",
		"files":    "P:a\nV:1\nF:d\nR:x\nR:y\n\n",
	} {
		if _, err := ParseInstalled([]byte(src), small); err == nil {
			t.Errorf("limit on %s: accepted", name)
		}
	}
	edge := Limits{MaxPackages: 9, MaxLinks: 9, MaxFiles: 9, MaxEdges: 0, MaxPathBytes: 1 << 20, MaxPathLen: 4096}
	if _, err := ParseInstalled([]byte("P:a\nV:1\nD:x\n\nP:b\nV:1\np:x\n\n"), edge); err == nil {
		t.Error("limit on edges: accepted")
	}
	if _, err := ParseInstalled([]byte("P:a\nV:1\ni:x\n\nP:b\nV:1\np:x\n\n"), edge); err == nil {
		t.Error("limit on install_if edges: accepted")
	}
	// Without a trailing blank line, and with CRLF, the last record counts.
	db, err := ParseInstalled([]byte("P:a\r\nV:1\r\nF:usr/bin\r\nR:x\r\na:0:0:0755"), lim)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := db.Lookup("a")
	if !ok || p.Version != "1" || len(p.Files) != 1 || p.Files[0] != (File{"usr/bin/x", 0o755}) {
		t.Fatalf("record %+v", p)
	}
}

func TestParseWorld(t *testing.T) {
	db, err := ParseInstalled([]byte("P:a\nV:1\np:cmd:a=1 so:liba.so.1=1\n\nP:.virt\nV:0\nD:a\n\nP:x.apk-data\nV:1\n\n"), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	world, err := ParseWorld([]byte("a=1\ncmd:a\n.virt\nso:liba.so.1\nx.apk-data\n"), db)
	if err != nil {
		t.Fatal(err)
	}
	want := []WorldEntry{
		{"a=1", "a", WorldRemovable},
		{"cmd:a", "cmd:a", WorldKept},
		{".virt", ".virt", WorldKept},
		{"so:liba.so.1", "so:liba.so.1", WorldKept},
		{"x.apk-data", "x.apk-data", WorldKept},
	}
	if !reflect.DeepEqual(world, want) {
		t.Fatalf("world %+v", world)
	}
	for name, src := range map[string]string{
		"conflict":      "!a\n",
		"twice":         "a\na=1\n",
		"not installed": "b\n",
	} {
		if _, err := ParseWorld([]byte(src), db); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, src := range []string{"a>1\n", "a~1\n", "a@edge\n", "a@edge=1\n"} {
		w, err := ParseWorld([]byte(src), db)
		if err != nil || len(w) != 1 || w[0].Kind != WorldKept || w[0].Name != "a" {
			t.Errorf("%q: %+v %v, want one kept entry for a", src, w, err)
		}
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"a", "libstdc++", "py3-Babel", "ca-certificates-bundle", "glibc-2.44", "0ad"} {
		if !ValidName(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", ".build-deps", "-x", "a b", "a;b", "a$b", "cmd:a", "x.apk", "x.apk-data", "a/b", "a\nb", strings.Repeat("a", 129)} {
		if ValidName(n) {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestInconsistentDatabases(t *testing.T) {
	sel := func(installed, world string) Result {
		db, err := ParseInstalled([]byte(installed), DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		w, err := ParseWorld([]byte(world), db)
		if err != nil {
			t.Fatal(err)
		}
		return Select(Input{DB: db, World: w, Files: caseFiles{}, Usage: func(Ref) Usage { return UsageNotObserved }, Vulnerable: map[Ref]bool{{"a", "1"}: true}})
	}
	// A dependency nothing installed satisfies.
	if res := sel("P:a\nV:1\nD:missing\nF:usr/bin\nR:a\na:0:0:755\n\n", "a\n"); res.Selection != nil || res.Reason != ReasonDBInconsistent {
		t.Errorf("unsatisfied dependency: %+v", res)
	}
	// A package the world does not account for.
	if res := sel("P:a\nV:1\nF:usr/bin\nR:a\na:0:0:755\n\nP:orphan\nV:1\n\n", "a\n"); res.Selection != nil || res.Reason != ReasonDBInconsistent {
		t.Errorf("orphan: %+v", res)
	}
}

func TestPackageWithoutUsageAnswerIsNotRemoved(t *testing.T) {
	db, err := ParseInstalled([]byte("P:a\nV:1\nF:usr/bin\nR:a\na:0:0:755\n\n"), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWorld([]byte("a\n"), db)
	if err != nil {
		t.Fatal(err)
	}
	res := Select(Input{DB: db, World: w, Files: caseFiles{}, Vulnerable: map[Ref]bool{{"a", "1"}: true}})
	if res.Selection != nil {
		t.Fatalf("selected %+v without any usage answer", res.Selection)
	}
}

func TestTooManyNames(t *testing.T) {
	var installed, world strings.Builder
	vulnerable := map[Ref]bool{}
	for i := 0; i < maxSelected+1; i++ {
		name := "p" + strings.Repeat("x", i)
		installed.WriteString("P:" + name + "\nV:1\nF:usr/bin\nR:" + name + "\na:0:0:755\n\n")
		world.WriteString(name + "\n")
		vulnerable[Ref{name, "1"}] = true
	}
	db, err := ParseInstalled([]byte(installed.String()), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWorld([]byte(world.String()), db)
	if err != nil {
		t.Fatal(err)
	}
	res := Select(Input{DB: db, World: w, Files: caseFiles{}, Usage: func(Ref) Usage { return UsageNotObserved }, Vulnerable: vulnerable})
	if res.Selection != nil || res.Reason != ReasonTooMany {
		t.Fatalf("%d names: %+v", maxSelected+1, res)
	}
}

func TestWorldWith(t *testing.T) {
	for _, c := range []struct{ world, want string }{
		{"a\nb=1\n", "a\nb=1\nk\n"},
		{"a\nb=1", "a\nb=1\nk\n"},
		{"a\n\n", "a\n\nk\n"},
		{"", "k\n"},
	} {
		if got := string(WorldWith([]byte(c.world), []string{"k"})); got != c.want {
			t.Errorf("%q: %q, want %q", c.world, got, c.want)
		}
	}
	for _, world := range []string{"a\n", "a", "a\n\n", ""} {
		if got := string(WorldWith([]byte(world), nil)); got != world {
			t.Errorf("nothing kept: %q became %q", world, got)
		}
	}
}

func TestTakesBackOnlyTheRootsThatMatter(t *testing.T) {
	// A needs two packages in use; the unrelated root B still goes.
	wantSelection(t, selectCase(t, "s-two-blocked"), []string{"B"}, []string{}, []string{"B", "W"})
	// Q follows A and B through install_if and is in use: neither goes, the
	// unrelated root C does.
	wantSelection(t, selectCase(t, "s-install-if-two-roots"), []string{"C"}, []string{}, []string{"C", "W"})
	// Q follows A through install_if and needs a library in use.
	wantSelection(t, selectCase(t, "s-install-if-dependency"), []string{"C"}, []string{}, []string{"C", "W"})
	// Q follows A, and X, in use, follows Q: two install_if steps back to A.
	wantSelection(t, selectCase(t, "s-install-if-chain"), []string{"C"}, []string{}, []string{"C", "W"})
}

func TestAmbiguousProviderOutsideTheFinalRemovalDoesNotStopIt(t *testing.T) {
	// A has a dependency two packages satisfy, but A stays: its finding sits
	// behind data that is kept. Only B is removed, and B is unambiguous.
	wantSelection(t, selectCase(t, "s-ambiguous-elsewhere"), []string{"B"}, []string{}, []string{"B", "W"})
}

func TestDependencyCycle(t *testing.T) {
	wantSelection(t, selectCase(t, "s-cycle"), []string{"A"}, []string{}, []string{"A", "X", "Y"})
}

func TestKeptDataPackageBringsItsOwnDataDependency(t *testing.T) {
	// T1 needs T2: adding T1 to the world keeps both, so T2 is not added.
	wantSelection(t, selectCase(t, "s-keep-dependent-data"), []string{"A"}, []string{"T1"}, []string{"A", "V"})
}

func parsed(t *testing.T, installed, world string) (*DB, []WorldEntry) {
	t.Helper()
	db, err := ParseInstalled([]byte(installed), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWorld([]byte(world), db)
	if err != nil {
		t.Fatal(err)
	}
	return db, w
}

const programA = "P:a\nV:1\nF:usr/bin\nR:a\na:0:0:755\n\n"

func TestNegatedInstallIfIsNotSupported(t *testing.T) {
	db, w := parsed(t, programA+"P:q\nV:1\ni:a !b\nF:usr/bin\nR:q\na:0:0:755\n\n", "a\n")
	res := Select(Input{DB: db, World: w, Files: caseFiles{}, Usage: func(Ref) Usage { return UsageNotObserved }, Vulnerable: map[Ref]bool{{"a", "1"}: true}})
	if res.Selection != nil || res.Reason != ReasonDBUnsupported {
		t.Fatalf("%+v", res)
	}
}

func TestSelectValidatesItsInput(t *testing.T) {
	db, w := parsed(t, programA, "a\n")
	usage := func(Ref) Usage { return UsageNotObserved }
	vuln := map[Ref]bool{{"a", "1"}: true}
	if res := Select(Input{World: w, Usage: usage, Vulnerable: vuln}); res.Selection != nil || res.Reason != ReasonDBInconsistent {
		t.Errorf("no database: %+v", res)
	}
	for name, world := range map[string][]WorldEntry{
		"entry of another database":        {{Raw: "b", Name: "b"}},
		"removable entry of a provide":     {{Raw: "cmd:a", Name: "cmd:a", Kind: WorldRemovable}},
		"removable entry no command takes": {{Raw: "x.apk", Name: "x.apk", Kind: WorldRemovable}},
	} {
		d := db
		if name != "entry of another database" {
			d, _ = parsed(t, "P:a\nV:1\np:cmd:a\nF:usr/bin\nR:a\na:0:0:755\n\nP:x.apk\nV:1\n\n", "a\nx.apk\n")
		}
		if res := Select(Input{DB: d, World: world, Files: caseFiles{}, Usage: usage, Vulnerable: vuln}); res.Selection != nil || res.Reason != ReasonDBInconsistent {
			t.Errorf("%s: %+v", name, res)
		}
	}
	// The same input, valid, selects.
	if res := Select(Input{DB: db, World: w, Files: caseFiles{}, Usage: usage, Vulnerable: vuln}); res.Selection == nil {
		t.Errorf("valid input: %+v", res)
	}
	// A finding for another version of the name is not about this package.
	if res := Select(Input{DB: db, World: w, Files: caseFiles{}, Usage: usage, Vulnerable: map[Ref]bool{{"a", "2"}: true}}); res.Selection != nil {
		t.Errorf("finding of another version: %+v", res.Selection)
	}
}

func TestSelectionStopsWhenItsWorkRunsOut(t *testing.T) {
	in, _ := loadCase(t, filepath.Join("testdata", "cases", "nginx130"))
	in.Steps = 1000
	if res := Select(in); res.Selection != nil || res.Reason != ReasonTooCostly {
		t.Fatalf("%+v", res)
	}
	in.Steps = 0
	if res := Select(in); res.Selection == nil {
		t.Fatalf("default budget: %+v", res)
	}
}

func TestParseInstalledBoundsPaths(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxPathLen, lim.MaxPathBytes = 16, 40
	for name, c := range map[string]struct {
		src string
		ok  bool
	}{
		"at the length":     {"P:a\nV:1\nF:0123456789\nR:abcde\n\n", true},
		"over the length":   {"P:a\nV:1\nF:0123456789\nR:abcdef\n\n", false},
		"at the total":      {"P:a\nV:1\nF:d\nR:" + strings.Repeat("x", 8) + "\nR:" + strings.Repeat("y", 8) + "\nR:" + strings.Repeat("z", 8) + "\nR:" + strings.Repeat("w", 8) + "\n\n", true},
		"over the total":    {"P:a\nV:1\nF:d\nR:" + strings.Repeat("x", 8) + "\nR:" + strings.Repeat("y", 8) + "\nR:" + strings.Repeat("z", 8) + "\nR:" + strings.Repeat("w", 9) + "\n\n", false},
		"no version":        {"P:a\n\n", false},
		"many dependencies": {"P:a\nV:1\nD:" + strings.Repeat("x ", lim.MaxLinks+1) + "\n\n", false},
	} {
		_, err := ParseInstalled([]byte(c.src), lim)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestParseWorldRefusesAnEmptyVersion(t *testing.T) {
	db, _ := parsed(t, programA, "a\n")
	if _, err := ParseWorld([]byte("a=\n"), db); err == nil {
		t.Error("accepted")
	}
}

func TestManyRootsEachHeldByItsOwnPackageInUse(t *testing.T) {
	// More roots than the selection's other loops may run, each needing a
	// package in use of its own: every one is taken back, and the unrelated
	// root still goes.
	var installed, world strings.Builder
	inUse := map[string]bool{}
	for i := 0; i < maxIterations+6; i++ {
		a, x := "a"+strings.Repeat("z", i), "x"+strings.Repeat("z", i)
		installed.WriteString("P:" + a + "\nV:1\nD:" + x + "\nF:usr/bin\nR:" + a + "\na:0:0:755\n\n")
		installed.WriteString("P:" + x + "\nV:1\nF:usr/lib\nR:lib" + x + ".so.1\n\n")
		world.WriteString(a + "\n")
		inUse[x] = true
	}
	installed.WriteString("P:b\nV:1\nD:w\nF:usr/bin\nR:b\na:0:0:755\n\nP:w\nV:1\nF:usr/lib\nR:libw.so.1\n\n")
	world.WriteString("b\n")
	db, w := parsed(t, installed.String(), world.String())
	res := Select(Input{DB: db, World: w, Files: caseFiles{}, Vulnerable: map[Ref]bool{{"w", "1"}: true}, Usage: func(r Ref) Usage {
		if inUse[r.Name] {
			return UsageInUse
		}
		return UsageNotObserved
	}})
	wantSelection(t, res, []string{"b"}, []string{}, []string{"b", "w"})
}

func TestFieldsStopAtTheLimit(t *testing.T) {
	for _, c := range []struct {
		val  string
		max  int
		want []string
		ok   bool
	}{
		{"a b\tc", 3, []string{"a", "b", "c"}, true},
		{"  a   b  ", 2, []string{"a", "b"}, true},
		{"a b c", 2, nil, false},
		{"", 0, nil, true},
		{"a", 0, nil, false},
		// Only spaces and tabs separate: anything else is part of a field.
		{"a\vb", 1, []string{"a\vb"}, true},
	} {
		got, ok := fields(c.val, c.max)
		if ok != c.ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q max %d: %q %v, want %q %v", c.val, c.max, got, ok, c.want, c.ok)
		}
	}
}

func TestParseInstalledRefusesPathsThatResolveElsewhere(t *testing.T) {
	lim := DefaultLimits()
	for name, src := range map[string]string{
		"parent in a directory":  "P:a\nV:1\nF:usr/bin/../share/doc\nR:tool\na:0:0:755\n\n",
		"current in a directory": "P:a\nV:1\nF:usr/./bin\nR:tool\n\n",
		"absolute directory":     "P:a\nV:1\nF:/usr/bin\nR:tool\n\n",
		"trailing slash":         "P:a\nV:1\nF:usr/bin/\nR:tool\n\n",
		"empty element":          "P:a\nV:1\nF:usr//bin\nR:tool\n\n",
		"slash in a name":        "P:a\nV:1\nF:usr\nR:bin/tool\n\n",
		"parent as a name":       "P:a\nV:1\nF:usr/bin\nR:..\n\n",
		"empty name":             "P:a\nV:1\nF:usr/bin\nR:\n\n",
	} {
		if _, err := ParseInstalled([]byte(src), lim); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The root directory is recorded as an empty one.
	db, err := ParseInstalled([]byte("P:a\nV:1\nF:\nR:init\na:0:0:755\n\n"), lim)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := db.Lookup("a"); len(p.Files) != 1 || p.Files[0].Path != "init" {
		t.Fatalf("files %+v", p.Files)
	}
}

func TestSkippedNamesAreBounded(t *testing.T) {
	// Many roots in use need the vulnerable package: it is explained with
	// the first few of them by name, not with all.
	var installed, world strings.Builder
	installed.WriteString("P:v\nV:1\nF:usr/lib\nR:libv.so.1\n\n")
	inUse := map[string]bool{}
	for i := 0; i < 3*maxBy; i++ {
		a := "a" + strings.Repeat("z", i)
		installed.WriteString("P:" + a + "\nV:1\nD:v\nF:usr/bin\nR:" + a + "\na:0:0:755\n\n")
		world.WriteString(a + "\n")
		inUse[a] = true
	}
	db, w := parsed(t, installed.String(), world.String())
	res := Select(Input{DB: db, World: w, Files: caseFiles{}, Vulnerable: map[Ref]bool{{"v", "1"}: true}, Usage: func(r Ref) Usage {
		if inUse[r.Name] {
			return UsageInUse
		}
		return UsageNotObserved
	}})
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != ReasonNeededByInUse {
		t.Fatalf("%+v", res.Skipped)
	}
	by := res.Skipped[0].By
	if len(by) != maxBy || !sort.StringsAreSorted(by) || by[0] != "a" || by[maxBy-1] != "a"+strings.Repeat("z", maxBy-1) {
		t.Fatalf("by %v", by)
	}
}

func TestAddName(t *testing.T) {
	var names []string
	for _, n := range []string{"m", "c", "x", "a", "c", "b", "z", "k", "j", "i", "h", "g"} {
		names = addName(names, n)
	}
	want := []string{"a", "b", "c", "g", "h", "i", "j", "k"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("%v, want %v", names, want)
	}
}

func TestSkippedListIsCutWithANote(t *testing.T) {
	build := func(n int) Result {
		var installed, world strings.Builder
		installed.WriteString("P:keeper\nV:1\nD:")
		vulnerable := map[Ref]bool{}
		var deps []string
		for i := 0; i < n; i++ {
			deps = append(deps, "v"+strings.Repeat("z", i))
		}
		installed.WriteString(strings.Join(deps, " ") + "\nF:usr/bin\nR:keeper\na:0:0:755\n\n")
		for _, d := range deps {
			installed.WriteString("P:" + d + "\nV:1\nF:usr/lib\nR:lib" + d + ".so.1\n\n")
			vulnerable[Ref{d, "1"}] = true
		}
		world.WriteString("keeper\n")
		db, w := parsed(t, installed.String(), world.String())
		return Select(Input{DB: db, World: w, Files: caseFiles{}, Vulnerable: vulnerable, Usage: func(r Ref) Usage {
			if r.Name == "keeper" {
				return UsageInUse
			}
			return UsageNotObserved
		}})
	}
	if res := build(maxSkipped); len(res.Skipped) != maxSkipped || res.SkippedMore {
		t.Errorf("at the limit: %d skipped, more %v", len(res.Skipped), res.SkippedMore)
	}
	if res := build(maxSkipped + 1); len(res.Skipped) != maxSkipped || !res.SkippedMore {
		t.Errorf("over the limit: %d skipped, more %v", len(res.Skipped), res.SkippedMore)
	}
}

func TestLongDirectoryIsRefusedBeforeItIsSplit(t *testing.T) {
	lim := DefaultLimits()
	dir := strings.Repeat("a/", lim.MaxPathLen)
	if _, err := ParseInstalled([]byte("P:a\nV:1\nF:"+dir+"x\n\n"), lim); err == nil {
		t.Error("accepted")
	}
	// A mode line with many more fields than the three that are read.
	db, err := ParseInstalled([]byte("P:a\nV:1\nF:usr/bin\nR:x\na:0:0:755:"+strings.Repeat(":", 1000)+"\n\n"), lim)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := db.Lookup("a"); p.Files[0].Mode != 0o755 {
		t.Errorf("mode %o", p.Files[0].Mode)
	}
}

func TestVulnerablePackagesInUseAreNotListed(t *testing.T) {
	// In use, whatever else is true of them: kept by the operator, the
	// shell, or data. None is listed, and none takes a place in the list.
	installed := programA +
		"P:sh\nV:1\np:cmd:sh=1\nF:bin\nR:sh\na:0:0:755\n\n" +
		"P:data\nV:1\nF:usr/share/d\nR:file\n\n" +
		"P:kept\nV:1\nF:usr/bin\nR:kept\na:0:0:755\n\n"
	db, w := parsed(t, installed, "a\nsh\ndata\nkept\n")
	vulnerable := map[Ref]bool{{"a", "1"}: true, {"sh", "1"}: true, {"data", "1"}: true, {"kept", "1"}: true}
	res := Select(Input{DB: db, World: w, Files: caseFiles{}, Vulnerable: vulnerable, Kept: map[string]bool{"kept": true},
		Usage: func(Ref) Usage { return UsageInUse }})
	if len(res.Skipped) != 0 || res.SkippedMore || res.Selection != nil {
		t.Fatalf("%+v", res)
	}
}
