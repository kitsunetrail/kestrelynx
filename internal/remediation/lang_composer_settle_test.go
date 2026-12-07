package remediation

import (
	"github.com/kitsunetrail/kestrelynx/internal/worker"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// A package the search for a target left to a person that the update of the
// others takes away is fixed by the pull request, by removal; the update does
// not leave it with a person.
func TestComposerUpdateRemovesAPackageLeftToAPerson(t *testing.T) {
	p, extra := aProject()
	// The new a/a no longer requires b/b, which has a vulnerability and no
	// release that fixes it.
	extra["a/a"] = []PackagistRelease{prel("1.0.1", "php", ">=8.0"), prel("1.0.2", "php", ">=8.0")}
	f := newPHPFlow(t, p, extra, composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"), composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1"))
	f.vulns = map[string][]string{"a/a 1.0.0": {"CVE-A"}, "a/a 1.0.1": {"CVE-A"}, "b/b 1.2.0": {"CVE-B"}}
	lock := f.updatedLock(map[string]string{"a/a": "1.0.2"})
	parsed, err := parseComposerLock([]byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	b, l := parsed.pkg("b/b"), parsed.pkg("l/lib")
	lock = lock[:b.Raw.Start] + lock[l.Raw.Start:]
	f.work().script = func(int, worker.Job, map[string][]byte) fakeOutcome {
		return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {composerLockName: []byte(lock)}}}
	}
	it := f.run()
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	bb := f.pkg(it, "b/b")
	if bb.Action != ActionUpdate || bb.Reason != ReasonUpdateVerified || !bb.Removed || bb.AdoptedVersion != "" || bb.Detail != "" {
		t.Errorf("b/b = %+v", bb)
	}
	if aa := f.pkg(it, "a/a"); aa.Action != ActionUpdate || aa.AdoptedVersion != "1.0.2" || aa.Removed {
		t.Errorf("a/a = %+v", aa)
	}
	// The fingerprint of the inputs does not depend on what the update made of
	// the package.
	if LanguageInputFingerprint(candidateOf(it)) != LanguageInputFingerprint(f.item) {
		t.Error("the fingerprint changed")
	}

	// The unit of the pull request has it as no longer used, with its
	// vulnerability among the fixes, and no remaining package.
	u := buildLanguageUnit(&it, 0)
	if u.manual {
		t.Fatalf("unit manual: %s (%s)", u.manualReason, u.manualDetail)
	}
	var removed bool
	for _, e := range u.lang.record.Packages {
		removed = removed || (e.Name == "b/b" && e.Removed && e.From == cargoFrom(bb) && e.Adopted == "")
	}
	if !removed || len(u.lang.record.Remaining) != 0 {
		t.Errorf("record = %+v", u.lang.record)
	}
	var fixes int
	for _, ft := range u.lang.fixTargets {
		if ft.VulnID == "CVE-B" {
			fixes++
		}
	}
	if fixes != 1 {
		t.Errorf("fix targets = %+v", u.lang.fixTargets)
	}
	if err := u.lang.record.wellFormed(); err != nil {
		t.Errorf("record: %v", err)
	}
	body, err := buildLanguagePRBody(languageBodyInput{
		Repo: "ex/app", BaseBranch: "main", BaseSHA: hex40('1'), LockPath: "svc/composer.lock", Root: "svc", Item: &it,
		Record: u.lang.record, Files: []FileChange{{Path: "svc/composer.lock"}}, Workloads: []string{"compose/shop/api"},
		Marker: encodeMarker(sampleMarker()), Language: BodyEN,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "- `b/b` `1.2.0` is no longer used") || strings.Contains(body, "is not shown to clear") {
		t.Errorf("body:\n%s", body)
	}
}

func settleItem(sc *SourceCheck, others ...ComposerPackageChange) *LanguageItem {
	p := composerPRPackage("b/b", "1.2.0", "", "CVE-B", "svc/composer.lock")
	p.Occurrences[0].Matched = true
	manualPackage(&p, ReasonComposerFixNotFound, "no fix")
	p.searchLeft = true
	return &LanguageItem{Manager: ManagerComposer, Packages: []LanguagePackage{p}, SourceCheck: sc,
		Update: &LanguageUpdate{Composer: &ComposerLockChange{Others: others}}}
}

func settleCheck() *SourceCheck {
	return &SourceCheck{Passed: true, Resolved: []SourceVuln{{Package: "b/b", Version: "1.2.0", VulnID: "CVE-B"}}}
}

// A package the update moved to another version is part of the pull request
// when the scans show its vulnerabilities gone; in every other case it stays
// with the person with the reason it had.
func TestComposerSettleLeftToPerson(t *testing.T) {
	left := func(it *LanguageItem) bool {
		return it.Packages[0].Action == ActionManual && it.Packages[0].Reason == ReasonComposerFixNotFound
	}
	t.Run("moved", func(t *testing.T) {
		it := settleItem(settleCheck(), ComposerPackageChange{Name: "b/b", From: "1.2.0", To: "1.3.0"})
		composerSettleLeftToPerson(it)
		if p := it.Packages[0]; p.Action != ActionUpdate || p.Reason != ReasonUpdateVerified || p.AdoptedVersion != "1.3.0" || p.Removed || p.Detail != "" {
			t.Errorf("package = %+v", p)
		}
	})
	t.Run("removed", func(t *testing.T) {
		it := settleItem(settleCheck(), ComposerPackageChange{Name: "b/b", From: "1.2.0"})
		composerSettleLeftToPerson(it)
		if p := it.Packages[0]; p.Action != ActionUpdate || !p.Removed || p.AdoptedVersion != "" {
			t.Errorf("package = %+v", p)
		}
	})
	t.Run("a vulnerability is still found", func(t *testing.T) {
		sc := settleCheck()
		sc.Remaining = []SourceVuln{{Package: "b/b", Version: "1.3.0", VulnID: "CVE-B"}}
		it := settleItem(sc, ComposerPackageChange{Name: "b/b", From: "1.2.0", To: "1.3.0"})
		composerSettleLeftToPerson(it)
		if !left(it) {
			t.Errorf("package = %+v", it.Packages[0])
		}
	})
	t.Run("one of its vulnerabilities was not reported before", func(t *testing.T) {
		it := settleItem(settleCheck(), ComposerPackageChange{Name: "b/b", From: "1.2.0"})
		it.Packages[0].CVEs = append(it.Packages[0].CVEs, CVERef{VulnID: "CVE-B2", Severity: scanner.SeverityHigh})
		composerSettleLeftToPerson(it)
		if !left(it) {
			t.Errorf("package = %+v", it.Packages[0])
		}
	})
	t.Run("the lists are cut", func(t *testing.T) {
		sc := settleCheck()
		sc.Truncated = true
		it := settleItem(sc, ComposerPackageChange{Name: "b/b", From: "1.2.0"})
		composerSettleLeftToPerson(it)
		if !left(it) {
			t.Errorf("package = %+v", it.Packages[0])
		}
	})
	t.Run("the update did not touch it, or touched another version", func(t *testing.T) {
		for _, o := range []ComposerPackageChange{{Name: "c/c", From: "1.0.0"}, {Name: "b/b", From: "1.1.0", To: "1.3.0"}} {
			it := settleItem(settleCheck(), o)
			composerSettleLeftToPerson(it)
			if !left(it) {
				t.Errorf("%+v: package = %+v", o, it.Packages[0])
			}
		}
	})
	t.Run("a package the search left for an incomplete search", func(t *testing.T) {
		it := settleItem(settleCheck(), ComposerPackageChange{Name: "b/b", From: "1.2.0"})
		manualPackage(&it.Packages[0], ReasonComposerFixSearchIncomplete, "no time of publication for b/b 1.2.1")
		composerSettleLeftToPerson(it)
		if p := it.Packages[0]; p.Action != ActionUpdate || !p.Removed {
			t.Errorf("package = %+v", p)
		}
	})
	t.Run("a package left to a person since the plan", func(t *testing.T) {
		it := settleItem(settleCheck(), ComposerPackageChange{Name: "b/b", From: "1.2.0"})
		manualPackage(&it.Packages[0], ReasonComposerVendorInRepository, "committed")
		it.Packages[0].searchLeft = false
		composerSettleLeftToPerson(it)
		if it.Packages[0].Action != ActionManual {
			t.Errorf("package = %+v", it.Packages[0])
		}
	})
}

// A package the search left to a person because it could not finish (a
// release has no time of publication under a cooldown) is settled all the
// same when the update of the others takes it away: the search left it, and
// the scans show its vulnerability gone.
func TestComposerUpdateRemovesAPackageTheSearchCouldNotFinish(t *testing.T) {
	p, extra := aProject()
	p.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), `"config":{"policy":{"cooldown":{"period":"3 days"}}}`)
	old := func(version string, require ...string) PackagistRelease {
		r := prel(version, require...)
		r.Published = phpNow.Add(-90 * 24 * time.Hour)
		return r
	}
	noTime := old("1.2.1")
	noTime.PublishedOK = false
	extra["a/a"] = []PackagistRelease{old("1.0.1", "php", ">=8.0"), old("1.0.2", "php", ">=8.0")}
	extra["b/b"] = []PackagistRelease{noTime}
	f := newPHPFlow(t, p, extra, composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"), composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1"))
	f.vulns = map[string][]string{"a/a 1.0.0": {"CVE-A"}, "a/a 1.0.1": {"CVE-A"}, "b/b 1.2.0": {"CVE-B"}}
	lock := f.updatedLock(map[string]string{"a/a": "1.0.2"})
	parsed, err := parseComposerLock([]byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	lock = lock[:parsed.pkg("b/b").Raw.Start] + lock[parsed.pkg("l/lib").Raw.Start:]
	f.work().script = func(int, worker.Job, map[string][]byte) fakeOutcome {
		return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {composerLockName: []byte(lock)}}}
	}
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if bb := f.pkg(it, "b/b"); bb.Action != ActionUpdate || !bb.Removed || bb.Reason != ReasonUpdateVerified {
		t.Errorf("b/b = %+v", bb)
	}
}
