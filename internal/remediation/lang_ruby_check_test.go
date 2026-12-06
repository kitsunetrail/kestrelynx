package remediation

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

// --- a lockfile written from its parts, so that a test changes a part ---

type rbGem struct {
	name, version, platform string
	// deps are "name req, req" (or just "name").
	deps []string
}

type rbSource struct {
	git    bool // GIT, else PATH
	remote string
	gems   []rbGem
}

type rbLock struct {
	sources   []rbSource
	gems      []rbGem
	platforms []string
	direct    []string
	checksums bool
	ruby      string
	bundled   string
}

func rbDep(d string) string {
	name, reqs, ok := strings.Cut(d, " ")
	if !ok || reqs == "" {
		return name
	}
	return name + " (" + reqs + ")"
}

func (g rbGem) lines(indent string) string {
	v := g.version
	if g.platform != "" {
		v += "-" + g.platform
	}
	out := indent + g.name + " (" + v + ")\n"
	for _, d := range g.deps {
		out += indent + "  " + rbDep(d) + "\n"
	}
	return out
}

func rbSum(name, version, platform string) string {
	return sha256Hex([]byte(name + " " + version + " " + platform))
}

func (l rbLock) text() string {
	var b strings.Builder
	for _, s := range l.sources {
		if s.git {
			b.WriteString("GIT\n  remote: " + s.remote + "\n  revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n")
		} else {
			b.WriteString("PATH\n  remote: " + s.remote + "\n  specs:\n")
		}
		for _, g := range s.gems {
			b.WriteString(g.lines("    "))
		}
		b.WriteString("\n")
	}
	b.WriteString("GEM\n  remote: https://rubygems.org/\n  specs:\n")
	for _, g := range l.gems {
		b.WriteString(g.lines("    "))
	}
	b.WriteString("\nPLATFORMS\n")
	for _, p := range l.platforms {
		b.WriteString("  " + p + "\n")
	}
	b.WriteString("\nDEPENDENCIES\n")
	for _, d := range l.direct {
		if name, bang := strings.CutSuffix(d, "!"); bang {
			b.WriteString("  " + rbDep(name) + "!\n")
			continue
		}
		b.WriteString("  " + rbDep(d) + "\n")
	}
	if l.checksums {
		type entry struct{ name, line string }
		var es []entry
		for _, s := range l.sources {
			for _, g := range s.gems {
				es = append(es, entry{g.name, g.name + " (" + g.version + ")"})
			}
		}
		for _, g := range l.gems {
			v := g.version
			if g.platform != "" {
				v += "-" + g.platform
			}
			es = append(es, entry{g.name, g.name + " (" + v + ") sha256=" + rbSum(g.name, g.version, g.platform)})
		}
		sort.SliceStable(es, func(i, j int) bool { return es[i].name < es[j].name })
		b.WriteString("\nCHECKSUMS\n")
		for _, e := range es {
			b.WriteString("  " + e.line + "\n")
		}
	}
	if l.ruby != "" {
		b.WriteString("\nRUBY VERSION\n   ruby " + l.ruby + "\n")
	}
	b.WriteString("\nBUNDLED WITH\n   " + l.bundled + "\n")
	return b.String()
}

// clone copies the parts a test changes.
func (l rbLock) clone() rbLock {
	out := l
	out.sources = make([]rbSource, len(l.sources))
	for i, s := range l.sources {
		s.gems = append([]rbGem(nil), s.gems...)
		out.sources[i] = s
	}
	out.gems = append([]rbGem(nil), l.gems...)
	out.platforms = append([]string(nil), l.platforms...)
	out.direct = append([]string(nil), l.direct...)
	return out
}

// set changes the version of a gem and the exact requirements on it.
func (l *rbLock) set(name, version string, deps ...string) {
	for i, g := range l.gems {
		if g.name == name {
			l.gems[i].version = version
			if deps != nil {
				l.gems[i].deps = deps
			}
			return
		}
	}
	panic("no gem " + name)
}

func (l *rbLock) remove(name string) {
	var out []rbGem
	for _, g := range l.gems {
		if g.name != name {
			out = append(out, g)
		}
	}
	l.gems = out
}

func (l *rbLock) add(g rbGem) {
	l.gems = append(l.gems, g)
	sort.SliceStable(l.gems, func(i, j int) bool {
		if l.gems[i].name != l.gems[j].name {
			return l.gems[i].name < l.gems[j].name
		}
		return l.gems[i].platform < l.gems[j].platform
	})
}

func (l *rbLock) gem(name string) *rbGem {
	for i := range l.gems {
		if l.gems[i].name == name {
			return &l.gems[i]
		}
	}
	panic("no gem " + name)
}

// railsBase is the lockfile the check tests start from: the Rails gems that
// are held to each other by "=", a shared dependency, a gem only a path gem
// reaches, and one git and one path source.
func railsBase() rbLock {
	v := "8.0.5"
	return railsAt(v, "1.3.5")
}

func railsAt(v, concurrent string) rbLock {
	exact := func(names ...string) []string {
		var out []string
		for _, n := range names {
			out = append(out, n+" = "+v)
		}
		return out
	}
	return rbLock{
		sources: []rbSource{
			{git: true, remote: "https://github.com/example/gitgem.git", gems: []rbGem{{name: "gitgem", version: "2.0.0", deps: []string{"rexml >= 3"}}}},
			{remote: "vendor/local", gems: []rbGem{{name: "local-gem", version: "0.1.0", deps: []string{"rack >= 2", "zeta >= 1"}}}},
		},
		gems: []rbGem{
			{name: "actioncable", version: v, deps: exact("actionpack", "activesupport")},
			{name: "actionpack", version: v, deps: append(exact("activesupport"), "ghost", "rack >= 2.2.4")},
			{name: "activesupport", version: v, deps: []string{"concurrent-ruby ~> 1.0, >= 1.3.1"}},
			{name: "concurrent-ruby", version: concurrent},
			{name: "ghost", version: "1.0.0"},
			{name: "rack", version: "3.2.8"},
			{name: "rails", version: v, deps: exact("actioncable", "actionpack", "activesupport")},
			{name: "rexml", version: "3.4.1"},
			{name: "zeta", version: "1.0.0"},
		},
		platforms: []string{"ruby"},
		direct:    []string{"gitgem!", "local-gem!", "rails", "rexml"},
		ruby:      "3.4.4p34",
		bundled:   "2.6.9",
	}
}

// railsUpdated is railsBase after activesupport is taken to 8.0.5.2: the gems
// held to it by "=" go with it, and its shared dependency moves too.
func railsUpdated() rbLock {
	l := railsAt("8.0.5.2", "1.3.6")
	return l
}

var rubyCheckTarget = []bundlerTarget{{Name: "activesupport", From: "8.0.5", To: "8.0.5.2"}}

// rbUniverse makes the compact index files of the gems of the locks, a row for
// each row of a lock, as the index would list it.
func rbUniverse(locks ...rbLock) map[string][]GemIndexRow {
	out := map[string][]GemIndexRow{}
	seen := map[string]bool{}
	for _, l := range locks {
		for _, g := range l.gems {
			key := g.name + "\x00" + g.version + "\x00" + g.platform
			if seen[key] {
				continue
			}
			seen[key] = true
			row := GemIndexRow{Version: g.version, Platform: g.platform, Checksum: rbSum(g.name, g.version, g.platform),
				CreatedOK: true, CreatedAt: rubyLongAgo}
			for _, d := range g.deps {
				name, reqs, _ := strings.Cut(d, " ")
				dep := GemIndexDep{Name: name}
				if reqs != "" {
					dep.Reqs = strings.Split(reqs, ", ")
				}
				row.Deps = append(row.Deps, dep)
			}
			out[g.name] = append(out[g.name], row)
		}
	}
	return out
}

// rbCheckFlow is a lockfile update and what its check is given.
type rbCheckFlow struct {
	t       *testing.T
	before  rbLock
	after   rbLock
	targets []bundlerTarget
	rows    map[string][]GemIndexRow
	yanks   map[string][]GemYank
	idx     *fakeGemIndex
	run     *rubyRun
	days    int
	ruby    string
	rubygem string
	// result replaces the text of the result lockfile when set; mutate edits
	// it after it is made from after.
	result string
	mutate func(stub string) string
}

func newRbCheckFlow(t *testing.T) *rbCheckFlow {
	before, after := railsBase(), railsUpdated()
	return &rbCheckFlow{t: t, before: before, after: after, targets: rubyCheckTarget, rows: rbUniverse(before, after),
		yanks: map[string][]GemYank{}, ruby: "3.4.4", rubygem: "3.6.9", run: newRubyRun()}
}

func (f *rbCheckFlow) check() (*bundlerChecked, *updateFailure) {
	f.t.Helper()
	before, err := parseBundlerLock([]byte(f.before.text()))
	if err != nil {
		f.t.Fatalf("before: %v", err)
	}
	in, err := buildBundlerInputs(before, f.targets)
	if err != nil {
		f.t.Fatalf("inputs: %v", err)
	}
	result := f.result
	if result == "" {
		afterLock, err := parseBundlerLock([]byte(f.after.text()))
		if err != nil {
			f.t.Fatalf("after: %v", err)
		}
		inAfter, err := buildBundlerInputs(afterLock, nil)
		if err != nil {
			f.t.Fatalf("after inputs: %v", err)
		}
		result = string(inAfter.Lock)
	}
	if f.mutate != nil {
		result = f.mutate(result)
	}
	f.idx = &fakeGemIndex{files: f.rows, yanks: f.yanks}
	chk := &bundlerChecker{index: f.idx, run: f.run}
	return chk.check(context.Background(), bundlerCheckInput{
		Before: before, Inputs: in, Result: []byte(result), Targets: f.targets,
		Ruby: f.ruby, RubyGems: f.rubygem, CooldownDays: f.days, Now: rubyNow,
	})
}

func (f *rbCheckFlow) pass() *bundlerChecked {
	f.t.Helper()
	got, fail := f.check()
	if fail != nil {
		f.t.Fatalf("the check refused: %s %s: %s", fail.category, fail.reason, fail.detail)
	}
	return got
}

func (f *rbCheckFlow) refuse(category Category, reason Reason, detail string) *updateFailure {
	f.t.Helper()
	got, fail := f.check()
	if fail == nil {
		f.t.Fatalf("the check passed (%+v), want %s %s", got.Change, category, reason)
	}
	if fail.category != category || fail.reason != reason || !strings.Contains(fail.detail, detail) {
		f.t.Fatalf("the check gave %s %s: %s\nwant %s %s about %q", fail.category, fail.reason, fail.detail, category, reason, detail)
	}
	return fail
}

// --- the update that is right ---

func TestBundlerCheckAcceptsTheRailsGroup(t *testing.T) {
	f := newRbCheckFlow(t)
	got := f.pass()
	// The result is the lockfile as the update would write it with the original
	// sections in place.
	if string(got.Restored) != f.after.text() {
		t.Errorf("the restored lockfile:\n%s\nwant:\n%s", got.Restored, f.after.text())
	}
	ch := got.Change
	if len(ch.Targets) != 1 || ch.Targets[0] != (BundlerGemChange{Name: "activesupport", From: "8.0.5", To: "8.0.5.2"}) {
		t.Errorf("targets = %+v", ch.Targets)
	}
	var others []string
	for _, o := range ch.Others {
		others = append(others, fmt.Sprintf("%s %s>%s", o.Name, o.From, o.To))
	}
	want := "actioncable 8.0.5>8.0.5.2, actionpack 8.0.5>8.0.5.2, concurrent-ruby 1.3.5>1.3.6, rails 8.0.5>8.0.5.2"
	if strings.Join(others, ", ") != want {
		t.Errorf("others = %s\nwant %s", strings.Join(others, ", "), want)
	}
}

func TestBundlerCheckReadsTheIndexOnceForEachGem(t *testing.T) {
	f := newRbCheckFlow(t)
	f.pass()
	seen := map[string]int{}
	for _, c := range f.idx.calls {
		seen[c]++
	}
	for n, c := range seen {
		if c != 1 {
			t.Errorf("%s was read %d times", n, c)
		}
	}
	// Every gem of the GEM section after the update, and no gem outside it.
	if len(seen) != 9 {
		t.Errorf("%d index files read: %v", len(seen), f.idx.calls)
	}
	if len(f.idx.yankReads) != 0 {
		t.Error("the list of versions was read when every row was in the index")
	}
}

func TestBundlerCheckWithStandInSectionsInAnotherOrder(t *testing.T) {
	f := newRbCheckFlow(t)
	f.mutate = func(stub string) string {
		a := "PATH\n  remote: kl-stubs/0\n  specs:\n    gitgem (2.0.0)\n      rexml (>= 3)\n\n"
		b := "PATH\n  remote: kl-stubs/1\n  specs:\n    local-gem (0.1.0)\n      rack (>= 2)\n      zeta (>= 1)\n\n"
		if !strings.Contains(stub, a+b) {
			t.Fatalf("the stand-in sections are not as expected:\n%s", stub)
		}
		return strings.Replace(stub, a+b, b+a, 1)
	}
	got := f.pass()
	if string(got.Restored) != f.after.text() {
		t.Error("the sections were not put back in the original order")
	}
}

func TestBundlerCheckWithChecksums(t *testing.T) {
	f := newRbCheckFlow(t)
	f.before.checksums, f.after.checksums = true, true
	got := f.pass()
	if !strings.Contains(string(got.Restored), "CHECKSUMS") {
		t.Error("the restored lockfile has no CHECKSUMS")
	}
}

// --- the stand-in sections ---

func TestBundlerCheckStandInSections(t *testing.T) {
	stubB := "PATH\n  remote: kl-stubs/1\n  specs:\n    local-gem (0.1.0)\n      rack (>= 2)\n      zeta (>= 1)\n\n"
	for name, mutate := range map[string]func(string) string{
		"a duplicated number": func(s string) string {
			return strings.Replace(s, stubB, strings.Replace(stubB, "kl-stubs/1", "kl-stubs/0", 1), 1)
		},
		"a missing number": func(s string) string { return strings.Replace(s, stubB, "", 1) },
		"an extra number": func(s string) string {
			return strings.Replace(s, stubB, stubB+"PATH\n  remote: kl-stubs/2\n  specs:\n    extra (1.0.0)\n\n", 1)
		},
		"a section of another kind": func(s string) string {
			return strings.Replace(s, "PATH\n  remote: kl-stubs/1", "GIT\n  remote: https://x.example/x.git\n  revision: 0123456789abcdef0123456789abcdef01234567", 1)
		},
		"a changed gem line": func(s string) string { return strings.Replace(s, "rexml (>= 3)", "rexml (>= 2)", 1) },
		"a changed version":  func(s string) string { return strings.Replace(s, "local-gem (0.1.0)", "local-gem (0.1.1)", 1) },
		"another remote":     func(s string) string { return strings.Replace(s, "remote: kl-stubs/1", "remote: vendor/local", 1) },
	} {
		f := newRbCheckFlow(t)
		f.mutate = mutate
		f.refuse(CategoryManual, ReasonOutputFilesInvalid, "")
		_ = name
	}
}

// --- what may not change ---

func TestBundlerCheckSectionsThatMayNotChange(t *testing.T) {
	cases := map[string]func(l *rbLock){
		"PLATFORMS":    func(l *rbLock) { l.platforms = []string{"ruby", "x86_64-linux"} },
		"DEPENDENCIES": func(l *rbLock) { l.direct = append(l.direct, "rack") },
		"RUBY VERSION": func(l *rbLock) { l.ruby = "3.4.5p10" },
		"BUNDLED WITH": func(l *rbLock) { l.bundled = "2.6.10" },
	}
	for section, change := range cases {
		f := newRbCheckFlow(t)
		change(&f.after)
		if section == "DEPENDENCIES" {
			f.rows = rbUniverse(f.before, f.after)
		}
		f.refuse(CategoryManual, ReasonLockfileFormatChanged, section)
	}
	// A section the original does not have.
	f := newRbCheckFlow(t)
	f.after.checksums = true
	f.refuse(CategoryManual, ReasonLockfileFormatChanged, "CHECKSUMS")
	f = newRbCheckFlow(t)
	f.before.checksums = true
	f.refuse(CategoryManual, ReasonLockfileFormatChanged, "CHECKSUMS")
	f = newRbCheckFlow(t)
	f.mutate = func(s string) string {
		return strings.Replace(s, "\nBUNDLED WITH", "\nRUBY ABIS\n  ruby-3.4.0-x86_64\n\nBUNDLED WITH", 1)
	}
	f.refuse(CategoryManual, ReasonLockfileFormatChanged, "RUBY ABIS")
	f = newRbCheckFlow(t)
	f.mutate = func(s string) string {
		return strings.Replace(s, "\nBUNDLED WITH", "\nCONTENT ADDRESSES\n  x (1)\n\nBUNDLED WITH", 1)
	}
	f.refuse(CategoryManual, ReasonOutputFilesInvalid, "CONTENT ADDRESSES")
	// A lockfile that is not a lockfile.
	f = newRbCheckFlow(t)
	f.result = "garbage\n"
	f.refuse(CategoryManual, ReasonOutputFilesInvalid, "cannot be read")
}

func TestBundlerCheckSectionOrder(t *testing.T) {
	f := newRbCheckFlow(t)
	f.mutate = func(s string) string {
		// GEM before the stand-in sections.
		i := strings.Index(s, "GEM\n")
		j := strings.Index(s, "PLATFORMS")
		return s[i:j] + s[:i] + s[j:]
	}
	f.refuse(CategoryManual, ReasonLockfileFormatChanged, "order")
}

func TestBundlerCheckUnchangedLock(t *testing.T) {
	f := newRbCheckFlow(t)
	f.after = f.before.clone()
	fail := f.refuse(CategoryManual, ReasonTargetNotUpdated, "unchanged")
	if !fail.lockUnchanged {
		t.Error("an unchanged lockfile is not marked")
	}
}

func TestBundlerCheckTargets(t *testing.T) {
	f := newRbCheckFlow(t)
	f.after.set("activesupport", "8.0.5.1", "concurrent-ruby ~> 1.0, >= 1.3.1")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonTargetNotUpdated, "not at the target")

	f = newRbCheckFlow(t)
	f.after = f.before.clone()
	f.after.remove("activesupport")
	f.after.set("actionpack", "8.0.5", "ghost", "rack >= 2.2.4")
	f.after.set("actioncable", "8.0.5", "actionpack = 8.0.5")
	f.after.set("rails", "8.0.5", "actioncable = 8.0.5", "actionpack = 8.0.5")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonTargetRemoved, "no longer in")

	// A target the lockfile does not hold at the version.
	f = newRbCheckFlow(t)
	f.targets = []bundlerTarget{{Name: "activesupport", From: "8.0.4", To: "8.0.5.2"}}
	f.refuse(CategoryFailed, ReasonUpdateInputInvalid, "does not hold")
}

func TestBundlerCheckVersionsGoNeverDown(t *testing.T) {
	f := newRbCheckFlow(t)
	f.after.set("concurrent-ruby", "1.3.4")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "lowered concurrent-ruby")
}

// --- a name has one version ---

func TestBundlerCheckGemWithTwoVersions(t *testing.T) {
	f := newRbCheckFlow(t)
	f.mutate = func(stub string) string {
		return strings.Replace(stub, "    rack (3.2.8)\n", "    rack (3.2.8)\n    rack (3.2.9)\n", 1)
	}
	f.refuse(CategoryManual, ReasonOutputFilesInvalid, "more than one version")
	f = newRbCheckFlow(t)
	f.mutate = func(stub string) string {
		return strings.Replace(stub, "    rack (3.2.8)\n", "    rack (3.2.8)\n    rack (3.2.8)\n", 1)
	}
	f.refuse(CategoryManual, ReasonOutputFilesInvalid, "twice")
}

// --- the range of what may change ---

func TestBundlerCheckChangeOutsideTheRange(t *testing.T) {
	f := newRbCheckFlow(t)
	f.after.set("rexml", "3.4.2")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "rexml")

	// A gem added that nothing the update leads to depends on.
	f = newRbCheckFlow(t)
	f.after.add(rbGem{name: "extra", version: "1.0.0"})
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "extra")

	// A gem taken out that nothing the update leads to depended on.
	f = newRbCheckFlow(t)
	f.after.remove("zeta")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "zeta")
}

func TestBundlerCheckMovingDependencyMayChange(t *testing.T) {
	// A dependency of a target that the update brings in new and one it takes
	// out are inside the range.
	f := newRbCheckFlow(t)
	f.before.gem("activesupport").deps = []string{"concurrent-ruby ~> 1.0, >= 1.3.1", "old-helper >= 1"}
	f.before.add(rbGem{name: "old-helper", version: "1.0.0"})
	f.after.add(rbGem{name: "new-helper", version: "2.0.0"})
	f.after.gem("activesupport").deps = []string{"concurrent-ruby ~> 1.0, >= 1.3.1", "new-helper >= 2"}
	f.rows = rbUniverse(f.before, f.after)
	got := f.pass()
	var names []string
	for _, o := range got.Change.Others {
		names = append(names, o.Name)
	}
	if !contains(names, "new-helper") || !contains(names, "old-helper") {
		t.Errorf("others = %v", names)
	}
}

func TestBundlerCheckExactRequirementOtherThanFromTheTargetsGroup(t *testing.T) {
	// A gem that asks for activesupport by a requirement that is not "=" and
	// that moved because of it is not one the update may move.
	f := newRbCheckFlow(t)
	f.before.add(rbGem{name: "foo", version: "1.0.0", deps: []string{"activesupport < 8.0.5.1"}})
	f.after.add(rbGem{name: "foo", version: "1.1.0", deps: []string{"activesupport >= 8.0.5.2"}})
	f.before.direct = append(f.before.direct, "foo")
	f.after.direct = append(f.after.direct, "foo")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "foo")
}

func TestBundlerCheckGroupMemberMustAskForTheNewVersionExactly(t *testing.T) {
	// actioncable moved with activesupport but still asks for the old version.
	f := newRbCheckFlow(t)
	f.after.set("actioncable", "8.0.5.2", "actionpack = 8.0.5.2", "activesupport = 8.0.5")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "actioncable")

	// rails asks for the new version by a range.
	f = newRbCheckFlow(t)
	f.after.set("rails", "8.0.5.2", "actioncable = 8.0.5.2", "actionpack = 8.0.5.2", "activesupport >= 8.0.5")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "exact")

	// A gem whose version did not change cannot have asked for another version.
	f = newRbCheckFlow(t)
	f.after.set("rails", "8.0.5", "actioncable = 8.0.5.2", "actionpack = 8.0.5.2", "activesupport = 8.0.5.2")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "rails")
}

func TestBundlerCheckSharedDependencyMovedAlongDoesNotWidenTheRange(t *testing.T) {
	// concurrent-ruby moves with the target; a gem that asks for the old version
	// of it exactly is not made to move: its requirement is not met.
	f := newRbCheckFlow(t)
	f.before.add(rbGem{name: "foo", version: "1.0.0", deps: []string{"concurrent-ruby = 1.3.5"}})
	f.after.add(rbGem{name: "foo", version: "1.0.0", deps: []string{"concurrent-ruby = 1.3.5"}})
	f.before.direct = append(f.before.direct, "foo")
	f.after.direct = append(f.after.direct, "foo")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "foo")

	// A gem that depends on the shared dependency and moved is outside of what
	// the target leads to.
	f = newRbCheckFlow(t)
	f.before.add(rbGem{name: "tzinfo", version: "2.0.5", deps: []string{"concurrent-ruby ~> 1.0"}})
	f.after.add(rbGem{name: "tzinfo", version: "2.0.6", deps: []string{"concurrent-ruby ~> 1.0"}})
	f.before.direct = append(f.before.direct, "tzinfo")
	f.after.direct = append(f.after.direct, "tzinfo")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "tzinfo")
}

func TestBundlerCheckPathGemEdgeDoesNotWidenTheRange(t *testing.T) {
	// The path gem depends on activesupport and on zeta; zeta changing is not a
	// change the target leads to by a verified edge.
	f := newRbCheckFlow(t)
	f.before.sources[1].gems[0].deps = []string{"activesupport >= 7", "zeta >= 1"}
	f.after.sources[1].gems[0].deps = []string{"activesupport >= 7", "zeta >= 1"}
	f.after.set("zeta", "1.1.0")
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "zeta")
}

// --- the compact index ---

func TestBundlerCheckRowsTheIndexDoesNotList(t *testing.T) {
	f := newRbCheckFlow(t)
	f.rows["concurrent-ruby"] = gemRowsAt(rubyLongAgo, "1.3.5")
	f.refuse(CategoryManual, ReasonDistributionMismatch, "concurrent-ruby 1.3.6")

	// A gem the index does not have at all.
	f = newRbCheckFlow(t)
	delete(f.rows, "rails")
	f.refuse(CategoryManual, ReasonDistributionMismatch, "rails")

	// A row that has only a content address.
	f = newRbCheckFlow(t)
	f.rows["concurrent-ruby"] = append(gemRowsAt(rubyLongAgo, "1.3.5"), GemIndexRow{Version: "1.3.6", Platform: "ruby", ContentAddressed: true, CreatedOK: true, CreatedAt: rubyLongAgo})
	f.refuse(CategoryManual, ReasonDistributionMismatch, "concurrent-ruby 1.3.6")

	// The index lists the version for another platform only.
	f = newRbCheckFlow(t)
	f.after.add(rbGem{name: "ffi", version: "1.17.0"})
	f.after.gem("activesupport").deps = []string{"concurrent-ruby ~> 1.0, >= 1.3.1", "ffi >= 1"}
	f.rows = rbUniverse(f.before, f.after)
	f.rows["ffi"] = []GemIndexRow{{Version: "1.17.0", Platform: "java", CreatedOK: true, CreatedAt: rubyLongAgo}}
	f.refuse(CategoryManual, ReasonDistributionMismatch, "ffi 1.17.0")
}

func TestBundlerCheckDependenciesOfEveryRow(t *testing.T) {
	// Every row of the GEM section is compared, the ones that did not change
	// too.
	cases := map[string]func(f *rbCheckFlow){
		"a dependency the index lists that the row lacks": func(f *rbCheckFlow) {
			f.rows["rack"] = []GemIndexRow{{Version: "3.2.8", Deps: []GemIndexDep{{Name: "webrick"}}, CreatedOK: true, CreatedAt: rubyLongAgo, Checksum: rbSum("rack", "3.2.8", "")}}
		},
		"a requirement the row has looser than the index": func(f *rbCheckFlow) {
			f.rows["actionpack"] = []GemIndexRow{
				{Version: "8.0.5", Deps: []GemIndexDep{{Name: "activesupport", Reqs: []string{"= 8.0.5"}}, {Name: "ghost"}, {Name: "rack", Reqs: []string{">= 2.2.4"}}}, CreatedOK: true, CreatedAt: rubyLongAgo},
				{Version: "8.0.5.2", Deps: []GemIndexDep{{Name: "activesupport", Reqs: []string{"= 8.0.5.2"}}, {Name: "ghost"}, {Name: "rack", Reqs: []string{">= 3.0"}}}, CreatedOK: true, CreatedAt: rubyLongAgo},
			}
		},
		"an unchanged gem with a dependency line the index does not have": func(f *rbCheckFlow) {
			f.before.gem("rexml").deps = []string{"rack >= 1"}
			f.after.gem("rexml").deps = []string{"rack >= 1"}
			f.rows = rbUniverse(f.before, f.after)
			f.rows["rexml"] = gemRowsAt(rubyLongAgo, "3.4.1")
		},
		"a row of the version before whose lines the index does not have": func(f *rbCheckFlow) {
			f.rows["activesupport"] = []GemIndexRow{
				{Version: "8.0.5", Deps: []GemIndexDep{{Name: "concurrent-ruby", Reqs: []string{"~> 1.0"}}}, CreatedOK: true, CreatedAt: rubyLongAgo},
				f.rows["activesupport"][1],
			}
		},
	}
	for name, mutate := range cases {
		f := newRbCheckFlow(t)
		mutate(f)
		f.refuse(CategoryManual, ReasonDistributionMismatch, "")
		_ = name
	}
}

func TestBundlerCheckDependencySpellings(t *testing.T) {
	// The same requirements written another way are the same: the order, the
	// default requirement and the separator do not matter.
	f := newRbCheckFlow(t)
	f.rows["activesupport"] = []GemIndexRow{
		{Version: "8.0.5", Deps: []GemIndexDep{{Name: "concurrent-ruby", Reqs: []string{">= 1.3.1", "~> 1.0"}}}, CreatedOK: true, CreatedAt: rubyLongAgo},
		{Version: "8.0.5.2", Deps: []GemIndexDep{{Name: "concurrent-ruby", Reqs: []string{"~> 1.0", ">= 1.3.1.0"}}}, CreatedOK: true, CreatedAt: rubyLongAgo},
	}
	f.pass()
	f = newRbCheckFlow(t)
	f.rows["rack"] = []GemIndexRow{{Version: "3.2.8", Deps: nil, CreatedOK: true, CreatedAt: rubyLongAgo}}
	f.rows["ghost"] = []GemIndexRow{{Version: "1.0.0", Deps: []GemIndexDep{}, CreatedOK: true, CreatedAt: rubyLongAgo}}
	f.rows["rexml"] = []GemIndexRow{{Version: "3.4.1", CreatedOK: true, CreatedAt: rubyLongAgo}}
	f.pass()
	// "~> 1.2" and "~> 1.2.0" are not the same requirement.
	f = newRbCheckFlow(t)
	f.rows["activesupport"] = []GemIndexRow{
		f.rows["activesupport"][0],
		{Version: "8.0.5.2", Deps: []GemIndexDep{{Name: "concurrent-ruby", Reqs: []string{"~> 1.0.0", ">= 1.3.1"}}}, CreatedOK: true, CreatedAt: rubyLongAgo},
	}
	f.refuse(CategoryManual, ReasonDistributionMismatch, "activesupport 8.0.5.2")
}

func TestBundlerCheckRowsThatLeftTheIndex(t *testing.T) {
	// The version the lockfile had is not in the index any more.
	hide := func(f *rbCheckFlow, name, version string) {
		var keep []GemIndexRow
		for _, r := range f.rows[name] {
			if r.Version != version {
				keep = append(keep, r)
			}
		}
		f.rows[name] = keep
	}
	f := newRbCheckFlow(t)
	hide(f, "activesupport", "8.0.5")
	f.yanks["activesupport"] = []GemYank{{Version: "8.0.5"}}
	f.refuse(CategoryManual, ReasonReleaseYanked, "activesupport 8.0.5")
	if len(f.idx.yankReads) != 1 || strings.Join(f.idx.yankReads[0], ",") != "activesupport" {
		t.Errorf("reads of the list of versions: %v", f.idx.yankReads)
	}

	// Only another platform of the same version was withdrawn.
	f = newRbCheckFlow(t)
	hide(f, "activesupport", "8.0.5")
	f.yanks["activesupport"] = []GemYank{{Version: "8.0.5", Platform: "java"}}
	f.refuse(CategoryManual, ReasonGemReleaseUnverifiable, "activesupport 8.0.5")

	// No record at all.
	f = newRbCheckFlow(t)
	hide(f, "activesupport", "8.0.5")
	f.refuse(CategoryManual, ReasonGemReleaseUnverifiable, "activesupport 8.0.5")

	// A different version was withdrawn.
	f = newRbCheckFlow(t)
	hide(f, "activesupport", "8.0.5")
	f.yanks["activesupport"] = []GemYank{{Version: "8.0.4"}}
	f.refuse(CategoryManual, ReasonGemReleaseUnverifiable, "activesupport 8.0.5")

	// The list of versions is over what is read.
	f = newRbCheckFlow(t)
	hide(f, "activesupport", "8.0.5")
	f.refuseWithYankError(errGemIndexOverLimit, ReasonGemReleaseUnverifiable)
}

// refuseWithYankError runs the check with a list of versions that cannot be
// read.
func (f *rbCheckFlow) refuseWithYankError(err error, reason Reason) {
	f.t.Helper()
	before, _ := parseBundlerLock([]byte(f.before.text()))
	in, _ := buildBundlerInputs(before, f.targets)
	after, _ := parseBundlerLock([]byte(f.after.text()))
	inAfter, _ := buildBundlerInputs(after, nil)
	idx := &fakeGemIndex{files: f.rows, yankErr: err}
	chk := &bundlerChecker{index: idx, run: newRubyRun()}
	_, fail := chk.check(context.Background(), bundlerCheckInput{Before: before, Inputs: in, Result: inAfter.Lock, Targets: f.targets, Ruby: f.ruby, RubyGems: f.rubygem, Now: rubyNow})
	if fail == nil || fail.reason != reason || fail.category != CategoryManual {
		f.t.Fatalf("the check gave %+v, want manual %s", fail, reason)
	}
}

func TestBundlerCheckListOfVersionsFailureIsAFailure(t *testing.T) {
	f := newRbCheckFlow(t)
	var keep []GemIndexRow
	for _, r := range f.rows["activesupport"] {
		if r.Version != "8.0.5" {
			keep = append(keep, r)
		}
	}
	f.rows["activesupport"] = keep
	before, _ := parseBundlerLock([]byte(f.before.text()))
	in, _ := buildBundlerInputs(before, f.targets)
	after, _ := parseBundlerLock([]byte(f.after.text()))
	inAfter, _ := buildBundlerInputs(after, nil)
	idx := &fakeGemIndex{files: f.rows, yankErr: errors.New("connection reset")}
	_, fail := (&bundlerChecker{index: idx, run: newRubyRun()}).check(context.Background(), bundlerCheckInput{Before: before, Inputs: in, Result: inAfter.Lock, Targets: f.targets, Ruby: f.ruby, RubyGems: f.rubygem, Now: rubyNow})
	if fail == nil || fail.category != CategoryFailed || fail.reason != ReasonDistributionLookup {
		t.Errorf("a list of versions that could not be read: %+v", fail)
	}
}

// --- how many gems may be looked up ---

func TestBundlerCheckCountsNamesOnce(t *testing.T) {
	// Names read earlier by the same update are not read again, nor counted
	// again.
	f := newRbCheckFlow(t)
	for _, n := range []string{"rails", "rack", "activesupport", "concurrent-ruby"} {
		rows, _, err := (&fakeGemIndex{files: f.rows}).Info(context.Background(), n, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.run.rows[n] = rows
	}
	f.pass()
	for _, c := range f.idx.calls {
		if contains([]string{"rails", "rack", "activesupport", "concurrent-ruby"}, c) {
			t.Errorf("%s was read again", c)
		}
	}
}

func TestBundlerCheckNamesOverTheLimitAreRefusedBeforeAnythingIsRead(t *testing.T) {
	f := newRbCheckFlow(t)
	for i := 0; i < maxGemIndexNames-3; i++ {
		f.run.rows[fmt.Sprintf("earlier-%d", i)] = []GemIndexRow{}
	}
	f.refuse(CategoryManual, ReasonRegistryCheckLimit, "more gems")
	if len(f.idx.calls) != 0 {
		t.Errorf("%d files were read before the refusal", len(f.idx.calls))
	}
	// With room for exactly the names that are needed it goes through.
	f = newRbCheckFlow(t)
	for i := 0; i < maxGemIndexNames-9; i++ {
		f.run.rows[fmt.Sprintf("earlier-%d", i)] = []GemIndexRow{}
	}
	f.pass()
}

// --- CHECKSUMS ---

func TestBundlerCheckChecksums(t *testing.T) {
	cases := map[string]func(f *rbCheckFlow, stub string) string{
		"a checksum the index does not give for a row the update brought": func(f *rbCheckFlow, stub string) string {
			return strings.Replace(stub, "concurrent-ruby (1.3.6) sha256="+rbSum("concurrent-ruby", "1.3.6", ""), "concurrent-ruby (1.3.6) sha256="+strings.Repeat("0", 64), 1)
		},
		"no entry for a row the update brought": func(f *rbCheckFlow, stub string) string {
			return strings.Replace(stub, "  concurrent-ruby (1.3.6) sha256="+rbSum("concurrent-ruby", "1.3.6", "")+"\n", "", 1)
		},
		"a changed entry of a gem that did not change": func(f *rbCheckFlow, stub string) string {
			return strings.Replace(stub, "rack (3.2.8) sha256="+rbSum("rack", "3.2.8", ""), "rack (3.2.8) sha256="+strings.Repeat("1", 64), 1)
		},
		"an entry taken out of a gem that did not change": func(f *rbCheckFlow, stub string) string {
			return strings.Replace(stub, "  rack (3.2.8) sha256="+rbSum("rack", "3.2.8", "")+"\n", "", 1)
		},
		"an entry for a row the lockfile does not have": func(f *rbCheckFlow, stub string) string {
			return strings.Replace(stub, "\nBUNDLED WITH", "  rack (3.2.9) sha256="+strings.Repeat("2", 64)+"\n\nBUNDLED WITH", 1)
		},
		"an entry of a path gem taken out": func(f *rbCheckFlow, stub string) string {
			return strings.Replace(stub, "  local-gem (0.1.0)\n", "", 1)
		},
	}
	for name, mutate := range cases {
		f := newRbCheckFlow(t)
		f.before.checksums, f.after.checksums = true, true
		f.mutate = func(stub string) string { return mutate(f, stub) }
		if _, fail := f.check(); fail == nil {
			t.Errorf("%s: the check passed", name)
		}
	}
	// The entry of a row the update brought must be the index's: with the
	// index giving no checksum, none can match.
	f := newRbCheckFlow(t)
	f.before.checksums, f.after.checksums = true, true
	var rows []GemIndexRow
	for _, r := range f.rows["concurrent-ruby"] {
		if r.Version == "1.3.6" {
			r.Checksum = ""
		}
		rows = append(rows, r)
	}
	f.rows["concurrent-ruby"] = rows
	f.refuse(CategoryManual, ReasonDistributionMismatch, "concurrent-ruby")
}

// --- Ruby and RubyGems ---

func TestBundlerCheckRubyAndRubyGemsRequirements(t *testing.T) {
	setReqs := func(f *rbCheckFlow, name, version string, ruby, rubygems []string) {
		for i, r := range f.rows[name] {
			if r.Version == version {
				f.rows[name][i].Ruby, f.rows[name][i].RubyGems = ruby, rubygems
			}
		}
	}
	f := newRbCheckFlow(t)
	setReqs(f, "concurrent-ruby", "1.3.6", []string{">= 3.2.0"}, []string{">= 3.3.0"})
	got := f.pass()
	if got.Change.MaxRubyGems != "3.3.0" {
		t.Errorf("the highest RubyGems = %q", got.Change.MaxRubyGems)
	}
	// ">= 0" asks nothing of RubyGems and is not reported.
	f = newRbCheckFlow(t)
	setReqs(f, "concurrent-ruby", "1.3.6", nil, []string{">= 0"})
	if got := f.pass(); got.Change.MaxRubyGems != "" || got.Change.MaxRubyGemsOp != "" {
		t.Errorf("the highest RubyGems of >= 0 = %q %q", got.Change.MaxRubyGemsOp, got.Change.MaxRubyGems)
	}
	f = newRbCheckFlow(t)
	setReqs(f, "concurrent-ruby", "1.3.6", []string{">= 3.5.0"}, nil)
	f.refuse(CategoryManual, ReasonGemRubyRequirementUnmet, "Ruby")
	f = newRbCheckFlow(t)
	setReqs(f, "activesupport", "8.0.5.2", nil, []string{">= 4.0.0"})
	f.refuse(CategoryManual, ReasonGemRubyRequirementUnmet, "RubyGems")
	// The requirements of a row the update did not bring are not asked of.
	f = newRbCheckFlow(t)
	setReqs(f, "rack", "3.2.8", []string{">= 9.0.0"}, []string{">= 9.0.0"})
	f.pass()
	// The patch version of the project counts: the update ran on the newest
	// patch of the series.
	f = newRbCheckFlow(t)
	setReqs(f, "concurrent-ruby", "1.3.6", []string{">= 3.4.5"}, nil)
	f.refuse(CategoryManual, ReasonGemRubyRequirementUnmet, "3.4.4")
}

// --- the dependency graph ---

func TestBundlerCheckEdges(t *testing.T) {
	cases := map[string]struct {
		change func(f *rbCheckFlow)
		want   string
	}{
		"an edge to a gem the lockfile does not hold": {func(f *rbCheckFlow) {
			f.after.gem("actionpack").deps = append(f.after.gem("actionpack").deps, "missing-gem >= 1")
		}, "missing-gem"},
		"an edge whose requirement the version does not meet": {func(f *rbCheckFlow) {
			f.after.gem("actionpack").deps = []string{"activesupport = 8.0.5.2", "ghost", "rack >= 4"}
		}, "rack"},
		"an edge of a gem that did not change": {func(f *rbCheckFlow) {
			f.before.gem("rexml").deps = []string{"rack < 3.2.9"}
			f.after.gem("rexml").deps = []string{"rack < 3.2.9"}
			f.after.set("rack", "3.2.9")
			f.after.gem("rails").deps = nil
		}, ""},
		"an edge to bundler the version does not meet": {func(f *rbCheckFlow) {
			f.after.gem("actionpack").deps = append(f.after.gem("actionpack").deps, "bundler >= 99")
		}, "bundler"},
		"a direct dependency that is gone": {func(f *rbCheckFlow) {
			f.after.remove("rexml")
		}, "rexml"},
		"a requirement of a direct dependency the version does not meet": {func(f *rbCheckFlow) {
			f.before.direct = []string{"gitgem!", "local-gem!", "rails <= 8.0.5.1", "rexml"}
			f.after.direct = f.before.direct
		}, "rails"},
	}
	for name, tc := range cases {
		f := newRbCheckFlow(t)
		tc.change(f)
		f.rows = rbUniverse(f.before, f.after)
		_, fail := f.check()
		if fail == nil {
			t.Errorf("%s: the check passed", name)
			continue
		}
		if tc.want != "" && !strings.Contains(fail.detail, tc.want) {
			t.Errorf("%s: %s: %s", name, fail.reason, fail.detail)
		}
	}
}

func TestBundlerCheckBundlerEdgeThatIsMet(t *testing.T) {
	f := newRbCheckFlow(t)
	f.before.gem("actionpack").deps = append(f.before.gem("actionpack").deps, "bundler >= 1.15.0")
	f.after.gem("actionpack").deps = append(f.after.gem("actionpack").deps, "bundler >= 1.15.0")
	f.rows = rbUniverse(f.before, f.after)
	f.pass()
}

func TestBundlerCheckDependenciesThatNoSectionLists(t *testing.T) {
	// A gem of DEPENDENCIES that no section lists stays that way.
	f := newRbCheckFlow(t)
	f.before.direct = append(f.before.direct, "tzinfo-data")
	f.after.direct = append(f.after.direct, "tzinfo-data")
	f.pass()
	// It must not be given a row.
	f = newRbCheckFlow(t)
	f.before.direct = append(f.before.direct, "tzinfo-data")
	f.after.direct = append(f.after.direct, "tzinfo-data")
	f.after.add(rbGem{name: "tzinfo-data", version: "1.2026.1"})
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "tzinfo-data")
}

func TestBundlerCheckOrphan(t *testing.T) {
	f := newRbCheckFlow(t)
	// actionpack no longer depends on ghost, which the old actionpack did.
	f.after.gem("actionpack").deps = []string{"activesupport = 8.0.5.2", "rack >= 2.2.4"}
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "ghost")
}

func TestBundlerCheckPlatformRows(t *testing.T) {
	// The platforms a gem is locked for do not change, inside the range or
	// outside it.
	f := newRbCheckFlow(t)
	f.after.add(rbGem{name: "concurrent-ruby", version: "1.3.6", platform: "java"})
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "platforms concurrent-ruby")

	f = newRbCheckFlow(t)
	f.after.add(rbGem{name: "rexml", version: "3.4.1", platform: "java"})
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "platforms rexml")

	// A row of a gem that did not change taken out.
	f = newRbCheckFlow(t)
	f.before.platforms = []string{"java", "ruby"}
	f.after.platforms = f.before.platforms
	f.before.add(rbGem{name: "rexml", version: "3.4.1", platform: "java"})
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "platforms rexml")

	// A platform renamed.
	f = newRbCheckFlow(t)
	f.before.platforms = []string{"ruby", "x86_64-linux"}
	f.after.platforms = f.before.platforms
	f.before.add(rbGem{name: "concurrent-ruby", version: "1.3.5", platform: "x86_64-linux"})
	f.after.add(rbGem{name: "concurrent-ruby", version: "1.3.6", platform: "x86_64-linux-gnu"})
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "platforms concurrent-ruby")

	// The rows of a gem that did not change are as they were, byte for byte.
	f = newRbCheckFlow(t)
	f.after.gem("rack").deps = []string{"rexml >= 3"}
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "rack")
}

func TestBundlerCheckPlatformFit(t *testing.T) {
	// A row for a platform depends on a gem that has no row for it or for ruby.
	f := newRbCheckFlow(t)
	f.before.platforms = []string{"x86_64-linux"}
	f.after.platforms = f.before.platforms
	for _, l := range []*rbLock{&f.before, &f.after} {
		for i := range l.gems {
			l.gems[i].platform = "x86_64-linux"
		}
	}
	f.before.sources = nil
	f.after.sources = nil
	f.before.direct = []string{"rails", "rexml"}
	f.after.direct = f.before.direct
	f.before.remove("zeta")
	f.after.remove("zeta")
	f.rows = rbUniverse(f.before, f.after)
	f.pass()
	// concurrent-ruby has only a java row after the update.
	for i := range f.after.gems {
		if f.after.gems[i].name == "concurrent-ruby" {
			f.after.gems[i].platform = "java"
		}
	}
	for i := range f.before.gems {
		if f.before.gems[i].name == "concurrent-ruby" {
			f.before.gems[i].platform = "java"
		}
	}
	f.rows = rbUniverse(f.before, f.after)
	f.run = newRubyRun()
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "no row for the platform")
}

func TestBundlerCheckCycles(t *testing.T) {
	// A cycle the update makes.
	f := newRbCheckFlow(t)
	f.after.gem("concurrent-ruby").deps = []string{"activesupport >= 8"}
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "lead back")
	// One the lockfile had.
	f = newRbCheckFlow(t)
	f.before.gem("concurrent-ruby").deps = []string{"activesupport >= 8"}
	f.after.gem("concurrent-ruby").deps = []string{"activesupport >= 8"}
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnsupportedLockfile, "lead back")
}

// --- the cooldown ---

func TestBundlerCheckCooldown(t *testing.T) {
	young := rubyNow.Add(-2 * 24 * time.Hour)
	setCreated := func(f *rbCheckFlow, name, version string, at time.Time) {
		for i, r := range f.rows[name] {
			if r.Version == version {
				f.rows[name][i].CreatedAt, f.rows[name][i].CreatedOK = at, !at.IsZero()
			}
		}
	}
	f := newRbCheckFlow(t)
	f.days = 7
	setCreated(f, "concurrent-ruby", "1.3.6", young)
	fail := f.refuse(CategoryDeferred, ReasonReleaseTooNew, "concurrent-ruby 1.3.6")
	if fail.wait == nil || fail.wait.Kind != releaseAgeWait || !fail.wait.RetryAfter.Equal(young.Add(7*24*time.Hour)) {
		t.Errorf("the wait = %+v", fail.wait)
	}

	// The latest of several young versions sets the time, and the latest
	// distribution of a version is the one that counts.
	f = newRbCheckFlow(t)
	f.days = 7
	setCreated(f, "concurrent-ruby", "1.3.6", rubyNow.Add(-3*24*time.Hour))
	f.rows["rails"] = append(f.rows["rails"], GemIndexRow{Version: "8.0.5.2", Platform: "java", CreatedOK: true, CreatedAt: rubyNow.Add(-1 * time.Hour)})
	fail = f.refuse(CategoryDeferred, ReasonReleaseTooNew, "rails 8.0.5.2")
	if want := rubyNow.Add(-1 * time.Hour).Add(7 * 24 * time.Hour); !fail.wait.RetryAfter.Equal(want) {
		t.Errorf("retry = %s, want %s", fail.wait.RetryAfter, want)
	}

	// Exactly the days old is old enough; a second less is not.
	f = newRbCheckFlow(t)
	f.days = 7
	setCreated(f, "concurrent-ruby", "1.3.6", rubyNow.Add(-7*24*time.Hour))
	for _, n := range []string{"rails", "actioncable", "actionpack", "activesupport"} {
		setCreated(f, n, "8.0.5.2", rubyNow.Add(-7*24*time.Hour))
	}
	f.pass()
	setCreated(f, "concurrent-ruby", "1.3.6", rubyNow.Add(-7*24*time.Hour+time.Second))
	f.run = newRubyRun()
	f.refuse(CategoryDeferred, ReasonReleaseTooNew, "concurrent-ruby")

	// The versions the lockfile already had are not asked of.
	f = newRbCheckFlow(t)
	f.days = 7
	setCreated(f, "rack", "3.2.8", rubyNow)
	setCreated(f, "concurrent-ruby", "1.3.5", rubyNow)
	f.pass()

	// A version with no readable time cannot be judged.
	f = newRbCheckFlow(t)
	f.days = 7
	setCreated(f, "concurrent-ruby", "1.3.6", time.Time{})
	f.refuse(CategoryManual, ReasonGemReleaseUnverifiable, "publication time")

	// Without a cooldown nothing waits.
	f = newRbCheckFlow(t)
	setCreated(f, "concurrent-ruby", "1.3.6", rubyNow)
	f.pass()
}

// --- the real lockfiles ---

// rbUniverseFromLock makes the index files of a lockfile's rows, with the
// checksums its CHECKSUMS section records.
func rbUniverseFromLock(l *bundlerLock) map[string][]GemIndexRow {
	sums := map[string]string{}
	for _, c := range l.Checksums {
		sums[c.Name+"\x00"+c.Version+"\x00"+c.Platform] = c.Sha256
	}
	out := map[string][]GemIndexRow{}
	for _, sp := range l.Gem.Specs {
		row := GemIndexRow{Version: sp.Version, Platform: sp.Platform, Checksum: sums[sp.Name+"\x00"+sp.Version+"\x00"+sp.Platform], CreatedOK: true, CreatedAt: rubyLongAgo}
		for _, d := range sp.Deps {
			row.Deps = append(row.Deps, GemIndexDep{Name: d.Name, Reqs: d.Reqs})
		}
		out[sp.Name] = append(out[sp.Name], row)
	}
	return out
}

// An update that changes nothing but one gem's version is accepted on every
// lockfile a public application has, and the original sections go back as
// they were.
func TestBundlerCheckOnRealLockfiles(t *testing.T) {
	for app, data := range bundlerRealLocks(t) {
		l, err := parseBundlerLock(data)
		if err != nil {
			t.Fatalf("%s: %v", app, err)
		}
		// Choose a gem of the GEM section that nothing else in the lockfile
		// asks for by an exact requirement, and that depends on nothing that
		// has to move.
		asked := map[string]bool{}
		for _, src := range append([]*bundlerSource{l.Gem}, l.Sources...) {
			for _, sp := range src.Specs {
				for _, d := range sp.Deps {
					asked[d.Name] = true
				}
			}
		}
		var pick *bundlerSpec
		for i := range l.Gem.Specs {
			sp := &l.Gem.Specs[i]
			if sp.Platform == "" && !asked[sp.Name] && len(sp.Deps) == 0 && len(l.gemPlatforms(sp.Name)) == 1 {
				pick = sp
				break
			}
		}
		if pick == nil {
			t.Errorf("%s: no gem to take to another version", app)
			continue
		}
		to := pick.Version + ".1"
		targets := []bundlerTarget{{Name: pick.Name, From: pick.Version, To: to}}
		in, err := buildBundlerInputs(l, targets)
		if err != nil {
			t.Fatalf("%s: %v", app, err)
		}
		newVersion := "    " + pick.Name + " (" + pick.Version + ")\n"
		if !strings.Contains(string(in.Lock), newVersion) {
			t.Fatalf("%s: %s not in the job's lockfile", app, pick.Name)
		}
		result := strings.Replace(string(in.Lock), newVersion, "    "+pick.Name+" ("+to+")\n", 1)
		if l.HasChecksums {
			old := pick.Name + " (" + pick.Version + ") sha256="
			i := strings.Index(result, "  "+old)
			if i < 0 {
				// The lockfile has no entry for the gem.
				t.Logf("%s: no checksum entry for %s", app, pick.Name)
			} else {
				j := strings.Index(result[i:], "\n")
				result = result[:i] + "  " + pick.Name + " (" + to + ") sha256=" + rbSum(pick.Name, to, "") + result[i+j:]
			}
		}
		rows := rbUniverseFromLock(l)
		rows[pick.Name] = append(rows[pick.Name], GemIndexRow{Version: to, Checksum: rbSum(pick.Name, to, ""), CreatedOK: true, CreatedAt: rubyLongAgo})
		if l.HasChecksums {
			for i, r := range rows[pick.Name] {
				if r.Version == pick.Version {
					_ = i
				}
			}
		}
		idx := &fakeGemIndex{files: rows}
		chk := &bundlerChecker{index: idx, run: newRubyRun()}
		ruby := l.RubyVersion
		if ruby == "" {
			ruby = "3.4.13"
		}
		got, fail := chk.check(context.Background(), bundlerCheckInput{Before: l, Inputs: in, Result: []byte(result), Targets: targets, Ruby: ruby, RubyGems: "3.6.9", Now: rubyNow})
		if fail != nil {
			t.Errorf("%s: %s %s: %s", app, fail.category, fail.reason, fail.detail)
			continue
		}
		want := strings.Replace(string(data), "    "+pick.Name+" ("+pick.Version+")\n", "    "+pick.Name+" ("+to+")\n", 1)
		if l.HasChecksums {
			// The checksum entry is replaced by the one the index gives.
			if strings.Contains(string(got.Restored), "sha256="+rbSum(pick.Name, to, "")) == false && strings.Contains(string(data), pick.Name+" ("+pick.Version+") sha256=") {
				t.Errorf("%s: the new checksum is not in the restored lockfile", app)
			}
		} else if string(got.Restored) != want {
			t.Errorf("%s: the restored lockfile is not the original with %s moved", app, pick.Name)
		}
		if len(got.Change.Others) != 0 || len(got.Change.Targets) != 1 {
			t.Errorf("%s: change = %+v", app, got.Change)
		}
	}
}

// An edge of a row has to go to a gem of the lockfile: the excuse of a gem of
// DEPENDENCIES that no section lists is for DEPENDENCIES alone.
func TestBundlerCheckTransitiveDependencyThatResolvesToNothing(t *testing.T) {
	f := newRbCheckFlow(t)
	f.before.direct = append(f.before.direct, "tzinfo-data")
	f.after.direct = append(f.after.direct, "tzinfo-data")
	f.after.gem("activesupport").deps = []string{"concurrent-ruby ~> 1.0, >= 1.3.1", "tzinfo-data >= 1"}
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "tzinfo-data")
}

// The gems that move with the target are known before any of them is asked
// for the new version: a gem that is ahead of another in name order is judged
// by what it asks of the one after it too.
func TestBundlerCheckGroupAddedLateIsAskedOfEveryEdge(t *testing.T) {
	mk := func(version string, alphaMiddle string) rbLock {
		core := "= " + version
		return rbLock{
			gems: []rbGem{
				{name: "alpha", version: version, deps: []string{"core " + core, "middle " + alphaMiddle}},
				{name: "core", version: version},
				{name: "middle", version: version, deps: []string{"core " + core}},
			},
			platforms: []string{"ruby"}, direct: []string{"alpha"}, ruby: "3.4.4p34", bundled: "2.6.9",
		}
	}
	for name, loosened := range map[string]bool{"exact": false, "loosened": true} {
		f := newRbCheckFlow(t)
		f.before = mk("1.0", "= 1.0")
		if loosened {
			f.after = mk("1.1", ">= 1.1")
		} else {
			f.after = mk("1.1", "= 1.1")
		}
		f.targets = []bundlerTarget{{Name: "core", From: "1.0", To: "1.1"}}
		f.rows = rbUniverse(f.before, f.after)
		if loosened {
			f.refuse(CategoryManual, ReasonUnexplainedDiff, "alpha")
		} else {
			f.pass()
		}
		_ = name
	}
}

// The list of versions is read within what is left of the budget of the lock.
func TestBundlerCheckListOfVersionsUsesTheRemainingBudget(t *testing.T) {
	hide := func(f *rbCheckFlow) {
		var keep []GemIndexRow
		for _, r := range f.rows["activesupport"] {
			if r.Version != "8.0.5" {
				keep = append(keep, r)
			}
		}
		f.rows["activesupport"] = keep
		f.yanks["activesupport"] = []GemYank{{Version: "8.0.5"}}
	}
	f := newRbCheckFlow(t)
	hide(f)
	f.run.bytes = maxGemIndexTotalBytes - 1000
	f.refuse(CategoryManual, ReasonReleaseYanked, "activesupport 8.0.5")
	// Nine index files of 100 bytes each were read first.
	if len(f.idx.yankLimits) != 1 || f.idx.yankLimits[0] != 100 {
		t.Errorf("limits = %v", f.idx.yankLimits)
	}
	f = newRbCheckFlow(t)
	hide(f)
	f.run.bytes = maxGemIndexTotalBytes - 900
	f.refuse(CategoryManual, ReasonGemReleaseUnverifiable, "no room")
	if len(f.idx.yankReads) != 0 {
		t.Error("the list was read with nothing left")
	}
}

// The row of the gem that moves with the target has to keep the exact
// requirement for each platform it had it for.
func TestBundlerCheckGroupMemberKeepsItsRequirementOnEveryPlatform(t *testing.T) {
	mk := func(v string, linuxDeps []string) rbLock {
		return rbLock{
			gems: []rbGem{
				{name: "core", version: v},
				{name: "core", version: v, platform: "x86_64-linux"},
				{name: "parent", version: v, deps: []string{"core = " + v}},
				{name: "parent", version: v, platform: "x86_64-linux", deps: linuxDeps},
			},
			platforms: []string{"ruby", "x86_64-linux"}, direct: []string{"parent"}, ruby: "3.4.4p34", bundled: "2.6.9",
		}
	}
	f := newRbCheckFlow(t)
	f.before = mk("1.0", []string{"core = 1.0"})
	f.after = mk("1.1", []string{"core = 1.1"})
	f.targets = []bundlerTarget{{Name: "core", From: "1.0", To: "1.1"}}
	f.rows = rbUniverse(f.before, f.after)
	f.pass()

	f = newRbCheckFlow(t)
	f.before = mk("1.0", []string{"core = 1.0"})
	f.after = mk("1.1", nil)
	f.targets = []bundlerTarget{{Name: "core", From: "1.0", To: "1.1"}}
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "x86_64-linux")

	f = newRbCheckFlow(t)
	f.before = mk("1.0", []string{"core = 1.0"})
	f.after = mk("1.1", []string{"core >= 1.1"})
	f.targets = []bundlerTarget{{Name: "core", From: "1.0", To: "1.1"}}
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "exact")
}

// A gem that moved because of a conflict with a requirement other than "=" is
// refused, even when another target leads to it.
func TestBundlerCheckDependentMovedByAnotherKindOfRequirement(t *testing.T) {
	mk := func(app, adapter, core, adapterCore string) rbLock {
		return rbLock{
			gems: []rbGem{
				{name: "adapter", version: adapter, deps: []string{"core " + adapterCore}},
				{name: "app", version: app, deps: []string{"adapter >= 1.0"}},
				{name: "core", version: core},
			},
			platforms: []string{"ruby"}, direct: []string{"app", "core"}, ruby: "3.4.4p34", bundled: "2.6.9",
		}
	}
	targets := []bundlerTarget{{Name: "app", From: "2.0", To: "2.1"}, {Name: "core", From: "1.0", To: "1.1"}}
	f := newRbCheckFlow(t)
	f.before = mk("2.0", "1.0", "1.0", "< 1.1")
	f.after = mk("2.1", "1.1", "1.1", ">= 1.1")
	f.targets = targets
	f.rows = rbUniverse(f.before, f.after)
	f.refuse(CategoryManual, ReasonUnexplainedDiff, "adapter")

	// The same update with adapter left where it is, and its requirement met.
	f = newRbCheckFlow(t)
	f.before = mk("2.0", "1.0", "1.0", "< 2")
	f.after = mk("2.1", "1.0", "1.1", "< 2")
	f.targets = targets
	f.rows = rbUniverse(f.before, f.after)
	f.pass()

	// A gem that is itself a target is moved by name, not by the conflict.
	f = newRbCheckFlow(t)
	f.before = mk("2.0", "1.0", "1.0", "< 1.1")
	f.after = mk("2.1", "1.1", "1.1", ">= 1.1")
	f.targets = append(append([]bundlerTarget(nil), targets...), bundlerTarget{Name: "adapter", From: "1.0", To: "1.1"})
	f.rows = rbUniverse(f.before, f.after)
	f.pass()
}
