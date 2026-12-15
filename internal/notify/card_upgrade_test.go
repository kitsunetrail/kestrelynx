package notify

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

const (
	upgradeJA = "キャッシュを使わない再ビルドで解消する見込み（Dockerfile に `apk upgrade` あり）"
	upgradeEN = "a rebuild without the build cache is expected to resolve it (the Dockerfile runs `apk upgrade`)"
)

func osFinding(typ, pkg, id string, status scanner.Status, fixed string) scanner.Finding {
	return scanner.Finding{Image: baseWaitImage, Class: scanner.ClassOS, Package: pkg, InstalledVer: "3.5.9-r1", FixedVer: fixed,
		Status: status, Severity: scanner.SeverityCritical, VulnID: id, Type: typ, LayerDiffID: baseLayer}
}

func libsslFindings() []scanner.Finding {
	return []scanner.Finding{
		osFinding("alpine", "libssl3", "CVE-2031-1111", scanner.StatusFixed, "3.5.10-r0"),
		osFinding("alpine", "libssl3", "CVE-2031-2222", scanner.StatusFixed, "3.5.10-r0"),
	}
}

func upgradeReport(t *testing.T, fs ...scanner.Finding) analyze.Report {
	return baseWaitReportOf(t, baseWaitScan(t, "a", fs))
}

// upgradePlan is a plan with one Dockerfile item for the entity "a" of
// baseWaitImage, built on node 24-alpine, whose targets are the findings fs.
func upgradePlan(t *testing.T, kind remediation.TagKind, cat remediation.Category, reason remediation.Reason, fs []scanner.Finding, ups ...remediation.DockerfileUpgrade) *PlanInfo {
	ent := remediation.DockerfileEntity{
		Running:     remediation.ImageState{Ref: baseWaitImage, Entity: remediation.EntityKeyString(baseWaitKeyOf(t, "a"))},
		CurrentBase: &remediation.ImageState{Ref: "node:24-alpine", Tag: "24-alpine"},
		Category:    cat, Reason: reason,
	}
	for _, f := range fs {
		ent.Targets = append(ent.Targets, baseWaitTarget(f))
	}
	it := remediation.DockerfileItem{
		Key: baseItemKey, Category: cat, Reason: reason, BaseRef: "node:24-alpine", BaseKind: kind,
		PackageUpgrades: ups, Entities: []remediation.DockerfileEntity{ent},
	}
	return &PlanInfo{Plan: &remediation.Plan{DockerfileItems: []remediation.DockerfileItem{it}}}
}

func apkUpgrade(pinned ...string) remediation.DockerfileUpgrade {
	return remediation.DockerfileUpgrade{Manager: remediation.UpgradeManagerAPK, Command: "apk upgrade", Line: 4, Pinned: pinned}
}

func libsslRebuild(vulns ...string) remediation.RebuildPackage {
	return remediation.RebuildPackage{Name: "libssl3", Version: "3.5.9-r1", Class: scanner.ClassOS, Ecosystem: "alpine", Type: "alpine", VulnIDs: vulns}
}

// The lines that wait for the base image, or have nothing to say, give way
// to the update of the OS packages the Dockerfile runs.
func TestCardUpgrade_ReplacesTheWaits(t *testing.T) {
	const a, b = "CVE-2031-1111", "CVE-2031-2222"
	fs := libsslFindings()
	r := upgradeReport(t, fs...)
	unchanged := func(ups ...remediation.DockerfileUpgrade) *PlanInfo {
		return upgradePlan(t, remediation.TagFloating, remediation.CategoryNoCandidate, remediation.ReasonBaseUnchanged, fs, ups...)
	}
	moved := func(c remediation.RebuildCheck, ups ...remediation.DockerfileUpgrade) *PlanInfo {
		p := upgradePlan(t, remediation.TagFloating, remediation.CategoryNotComparable, remediation.ReasonFloatingBaseUnconfirmed, nil, ups...)
		c.Status = remediation.RebuildChecked
		p.Plan.DockerfileItems[0].Entities[0].RebuildCheck = &c
		return p
	}
	noNewer := func(ups ...remediation.DockerfileUpgrade) *PlanInfo {
		return upgradePlan(t, remediation.TagPinned, remediation.CategoryNoCandidate, remediation.ReasonNoNewerTag, fs, ups...)
	}
	failed := func(ups ...remediation.DockerfileUpgrade) *PlanInfo {
		return upgradePlan(t, remediation.TagPinned, remediation.CategoryFailed, remediation.ReasonRegistryError, fs, ups...)
	}
	noTargets := func(ups ...remediation.DockerfileUpgrade) *PlanInfo {
		return upgradePlan(t, remediation.TagPinned, remediation.CategoryNoCandidate, remediation.ReasonNoBaseFindings, nil, ups...)
	}
	runBaseCases(t, r, []baseCase{
		{"floating tag not moved, without the update", unchanged(),
			"元イメージ node 24-alpine の新しい内容待ち（タグの内容は作成時から変わっていない）",
			"waiting for new content of base image node 24-alpine (the tag's content has not changed since the image was built)"},
		{"floating tag not moved", unchanged(apkUpgrade()), upgradeJA, upgradeEN},

		{"still in the tag's current content, without the update", moved(remediation.RebuildCheck{Remaining: []remediation.RebuildPackage{libsslRebuild(a, b)}}),
			"元イメージ node 24-alpine の新しい内容待ち（現在の内容にも残る）",
			"waiting for new content of base image node 24-alpine (still present in its current content)"},
		{"still in the tag's current content", moved(remediation.RebuildCheck{Remaining: []remediation.RebuildPackage{libsslRebuild(a, b)}}, apkUpgrade()), upgradeJA, upgradeEN},
		{"gone from part of the tag's current content", moved(remediation.RebuildCheck{
			Gone: []remediation.RebuildPackage{libsslRebuild(a)}, Remaining: []remediation.RebuildPackage{libsslRebuild(b)}}, apkUpgrade()), upgradeJA, upgradeEN},
		{"not in the tag's current content", moved(remediation.RebuildCheck{NotInBase: []remediation.RebuildPackage{libsslRebuild(a, b)}}, apkUpgrade()), upgradeJA, upgradeEN},

		{"no newer tag, without the update", noNewer(),
			"元イメージ node 24-alpine の新しい版待ち（同じ系列に新しい版なし）",
			"waiting for a newer base image of node 24-alpine (no newer tag in the same series)"},
		{"no newer tag", noNewer(apkUpgrade()), upgradeJA, upgradeEN},
		{"the check of the base failed", failed(apkUpgrade()), upgradeJA, upgradeEN},
		{"not a finding of the base's layers, without the update", noTargets(), "", ""},
		{"not a finding of the base's layers", noTargets(apkUpgrade()), upgradeJA, upgradeEN},
	})
}

// An update that was checked to resolve the card's findings is the more
// certain thing to say, and stays.
func TestCardUpgrade_YieldsToACheckedFix(t *testing.T) {
	const a, b = "CVE-2031-1111", "CVE-2031-2222"
	fs := libsslFindings()
	r := upgradeReport(t, fs...)
	candidate := func(outs ...remediation.Outcome) *PlanInfo {
		p := upgradePlan(t, remediation.TagPinned, remediation.CategoryPRCandidate, remediation.ReasonAdopted, fs, apkUpgrade())
		p.Plan.DockerfileItems[0].Entities[0].CurrentBase = &remediation.ImageState{Ref: "node:24.1.0-alpine", Tag: "24.1.0-alpine"}
		it := &p.Plan.DockerfileItems[0]
		e := &it.Entities[0]
		cand := remediation.ImageState{Ref: "node:24.1.1-alpine", Tag: "24.1.1-alpine"}
		it.Candidate, e.CandidateBase = &cand, &cand
		vr := &remediation.VerificationResult{Comparable: true}
		for i, o := range outs {
			vr.Verdicts = append(vr.Verdicts, remediation.VulnVerdict{VulnID: e.Targets[i].VulnID, Package: e.Targets[i].Package, Outcome: o})
		}
		e.Comparison = vr
		return p
	}
	gone := upgradePlan(t, remediation.TagFloating, remediation.CategoryNotComparable, remediation.ReasonFloatingBaseUnconfirmed, nil, apkUpgrade())
	gone.Plan.DockerfileItems[0].Entities[0].RebuildCheck = &remediation.RebuildCheck{Status: remediation.RebuildChecked,
		Gone: []remediation.RebuildPackage{libsslRebuild(a, b)}}
	runBaseCases(t, r, []baseCase{
		{"the candidate base resolves it", candidate(resolved(), resolved()),
			"元イメージ node 24.1.0-alpine → 24.1.1-alpine で解消（ベースの比較）",
			"base image node 24.1.0-alpine → 24.1.1-alpine resolves it (base images compared)"},
		{"the candidate base resolves part", candidate(resolved(), remaining()),
			"元イメージ node 24.1.0-alpine → 24.1.1-alpine で一部解消（2件中1件、ベースの比較）",
			"base image node 24.1.0-alpine → 24.1.1-alpine resolves part of it (1 of 2, base images compared)"},
		{"the candidate base resolves none", candidate(remaining(), remaining()), upgradeJA, upgradeEN},
		{"the tag's current content has it fixed", gone,
			"再ビルドで解消する見込み（現在の元イメージ node 24-alpine では修正済み）",
			"a rebuild is expected to resolve it (fixed in the current base image node 24-alpine)"},
	})
}

// The line is of an OS package of the distribution the command updates,
// with a fixed version, in an image one Dockerfile builds.
func TestCardUpgrade_OnlyWhereTheUpdateReaches(t *testing.T) {
	fs := libsslFindings()
	plain := func(fs []scanner.Finding, ups ...remediation.DockerfileUpgrade) *PlanInfo {
		return upgradePlan(t, remediation.TagPinned, remediation.CategoryNoCandidate, remediation.ReasonNoBaseFindings, nil, ups...)
	}
	check := func(name string, r analyze.Report, p *PlanInfo, want string) {
		t.Helper()
		if got := actionLineOf(t, r, p, LanguageJA); got != want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	check("alpine", upgradeReport(t, fs...), plain(fs, apkUpgrade()), upgradeJA)
	check("the package is installed at a named version", upgradeReport(t, fs...), plain(fs, apkUpgrade("libssl3")), "")
	check("another package is installed at a named version", upgradeReport(t, fs...), plain(fs, apkUpgrade("openssl")), upgradeJA)
	check("the command of another distribution", upgradeReport(t, fs...), plain(fs,
		remediation.DockerfileUpgrade{Manager: remediation.UpgradeManagerAPT, Command: "apt-get upgrade", Line: 3}), "")

	debian := []scanner.Finding{osFinding("debian", "libssl3", "CVE-2031-1111", scanner.StatusFixed, "3.0.17-1~deb12u2")}
	check("debian", upgradeReport(t, debian...), plain(debian,
		remediation.DockerfileUpgrade{Manager: remediation.UpgradeManagerAPT, Command: "apt-get dist-upgrade", Line: 3}),
		"キャッシュを使わない再ビルドで解消する見込み（Dockerfile に `apt-get dist-upgrade` あり）")

	noFix := []scanner.Finding{osFinding("alpine", "libssl3", "CVE-2031-1111", scanner.StatusAffected, "")}
	check("no fixed version", upgradeReport(t, noFix...), plain(noFix, apkUpgrade()), "")

	emptyFix := []scanner.Finding{osFinding("alpine", "libssl3", "CVE-2031-1111", scanner.StatusFixed, "")}
	check("fixed without a version", upgradeReport(t, emptyFix...), plain(emptyFix, apkUpgrade()), "")

	for _, reason := range []remediation.Reason{remediation.ReasonDeclaredRefMismatch, remediation.ReasonDeclaredRefUnavailable} {
		declared := upgradePlan(t, remediation.TagPinned, remediation.CategoryNotComparable, reason, nil, apkUpgrade())
		check("the workload declares another image ("+string(reason)+")", upgradeReport(t, fs...), declared, "")
	}

	jar := []scanner.Finding{jsoupFinding("1.21.2", "CVE-2031-1111", upperLayer, "app/lib/jsoup.jar")}
	check("a language package", upgradeReport(t, jar...), plain(jar, apkUpgrade()), "")

	other := plain(fs, apkUpgrade())
	other.Plan.DockerfileItems[0].Entities[0].Running.Ref = "other:1"
	check("the Dockerfile builds another image", upgradeReport(t, fs...), other, "")

	two := plain(fs, apkUpgrade())
	second := two.Plan.DockerfileItems[0]
	second.Key = "dockerfile:ex/es@main:other/Dockerfile#stages[0]"
	second.PackageUpgrades = nil
	two.Plan.DockerfileItems = append(two.Plan.DockerfileItems, second)
	check("two Dockerfiles are mapped to the image", upgradeReport(t, fs...), two, "")
}

func TestCardUpgrade_LineInThreadAndEmail(t *testing.T) {
	fs := libsslFindings()
	r := upgradeReport(t, fs...)
	p := upgradePlan(t, remediation.TagFloating, remediation.CategoryNoCandidate, remediation.ReasonBaseUnchanged, fs, apkUpgrade())
	want := "対応: " + upgradeJA
	thread := allBlocksText(buildThreadBlockMessagesWithPlan(r, Ages{}, p, jaMessages, defaultRenderLimits))
	if n := countLines(thread, want); n != 1 {
		t.Errorf("thread: the line appears %d times:\n%s", n, thread)
	}
	// The email has the channel part and the thread part.
	email := allBlocksText(buildEmailMessages(Message{Report: r, Plan: p, Thread: true}, LanguageJA))
	if n := countLines(email, want); n != 2 {
		t.Errorf("email: the line appears %d times, want 2:\n%s", n, email)
	}
}

// The card of an OS package the Dockerfile's update is expected to fix says
// what became of the workflow started for it, after the clause about the
// update.
func TestCardUpgrade_RebuildCI(t *testing.T) {
	const a, workload = "CVE-2031-1111", "compose/shop/es"
	ja, en := strings.TrimSuffix(upgradeJA, "）"), strings.TrimSuffix(upgradeEN, ")")
	fs := libsslFindings()
	finding := func(name, version, vuln string) remediation.RebuildFinding {
		return remediation.RebuildFinding{VulnID: vuln, Name: name, Version: version, Class: scanner.ClassOS, Type: "alpine"}
	}
	plan := func(status remediation.RebuildStatus, reason remediation.Reason, runURL string, mutate func(*remediation.RebuildUnit)) *PlanInfo {
		p := upgradePlan(t, remediation.TagFloating, remediation.CategoryNoCandidate, remediation.ReasonBaseUnchanged, fs, apkUpgrade())
		it := &p.Plan.DockerfileItems[0]
		it.Entities[0].Services = []remediation.ServiceRef{{Workload: workload}}
		u := remediation.RebuildUnit{
			Repository: "ex/es", Workflow: "build.yml", BaseBranch: "main", Items: []string{it.Key}, Status: status, Reason: reason, RunURL: runURL,
			Pairs:     []remediation.RebuildPair{{Item: it.Key, Package: "libssl3", Fixed: "3.5.10-r0"}},
			Workloads: []remediation.RebuildWorkload{{Workload: workload, Findings: []remediation.RebuildFinding{finding("libssl3", "3.5.9-r1", a)}}},
		}
		if mutate != nil {
			mutate(&u)
		}
		p.Plan.Rebuilds = []remediation.RebuildUnit{u}
		return p
	}
	runBaseCases(t, upgradeReport(t, fs...), []baseCase{
		{"started", plan(remediation.RebuildTriggered, "", "", nil),
			ja + "、CI の `build.yml` を起動済み）", en + ", started `build.yml` in CI)"},
		{"started with its run", plan(remediation.RebuildTriggered, "", ciRunURL, nil),
			ja + "、<" + ciRunURL + "|CI の build.yml を起動済み>）", en + ", <" + ciRunURL + "|started build.yml in CI>)"},
		{"unknown", plan(remediation.RebuildUnknown, remediation.ReasonRebuildOutcomeUnknown, "", nil),
			ja + "、CI の `build.yml` を起動できたか分からない）", en + ", whether `build.yml` started in CI is not known)"},
		{"skipped for a file that could not be read", plan(remediation.RebuildSkipped, remediation.ReasonRebuildWorkflowUnread, "", nil),
			ja + "、CI の `build.yml` の起動を見送った: workflow のファイルを読めなかった）",
			en + ", did not start `build.yml` in CI: the workflow file could not be read)"},

		// Nothing is added when no unit stands for the card's findings.
		{"deferred", plan(remediation.RebuildDeferred, remediation.ReasonRebuildCycleLimit, "", nil), upgradeJA, upgradeEN},
		{"record only", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) { u.RecordOnly = true }), upgradeJA, upgradeEN},
		{"another workload", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) { u.Workloads[0].Workload = "compose/shop/other" }), upgradeJA, upgradeEN},
		{"another package", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) {
			u.Workloads[0].Findings = []remediation.RebuildFinding{finding("openssl", "3.5.9-r1", a)}
		}), upgradeJA, upgradeEN},
		{"another version", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) {
			u.Workloads[0].Findings = []remediation.RebuildFinding{finding("libssl3", "3.5.0-r0", a)}
		}), upgradeJA, upgradeEN},
		{"another finding", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) {
			u.Workloads[0].Findings = []remediation.RebuildFinding{finding("libssl3", "3.5.9-r1", "CVE-2031-9999")}
		}), upgradeJA, upgradeEN},
		{"another item", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) { u.Items = []string{"another item"} }), upgradeJA, upgradeEN},
	})

	// Without a unit the line is the one of the update alone.
	p := plan(remediation.RebuildTriggered, "", "", nil)
	p.Plan.Rebuilds = nil
	runBaseCases(t, upgradeReport(t, fs...), []baseCase{{"no unit", p, upgradeJA, upgradeEN}})
}
