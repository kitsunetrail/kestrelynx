package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/notify"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// logRecord is one line of the log, decoded.
type logRecord map[string]any

// jsonLog returns a logger and where its records land.
func jsonLog() (*slog.Logger, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	return slog.New(slog.NewJSONHandler(buf, nil)), buf
}

// records returns the records of buf whose message is exactly msg.
func records(t *testing.T, buf *bytes.Buffer, msg string) []logRecord {
	t.Helper()
	var out []logRecord
	dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	for dec.More() {
		var rec logRecord
		if err := dec.Decode(&rec); err != nil {
			t.Fatalf("log is not one JSON record a line: %v", err)
		}
		if rec["msg"] == msg {
			out = append(out, rec)
		}
	}
	return out
}

// wantAttrs checks that rec holds exactly the given attributes next to the
// time, level and message every record has. Numbers are compared as numbers.
func wantAttrs(t *testing.T, rec logRecord, want map[string]any) {
	t.Helper()
	for k, v := range want {
		got, ok := rec[k]
		if n, isInt := v.(int); isInt {
			v = float64(n)
		}
		if !ok || got != v {
			t.Errorf("%q: %s = %v (present %v), want %v", rec["msg"], k, got, ok, v)
		}
	}
	for k := range rec {
		if k == "time" || k == "level" || k == "msg" {
			continue
		}
		if _, ok := want[k]; !ok {
			t.Errorf("%q: unexpected attribute %s = %v", rec["msg"], k, rec[k])
		}
	}
}

const (
	msgNoTarget = "no notify target is configured: the results of this scan are written to this log only"
	msgTotal    = "scan results"
	msgImage    = "image results"
)

func noTargetScanner() *fakeScanner {
	return &fakeScanner{byImage: map[string]scanner.ImageScan{
		"vuln:1": {Image: "vuln:1", Findings: []scanner.Finding{
			{Image: "vuln:1", Class: scanner.ClassOS, Package: "libc", InstalledVer: "1", FixedVer: "2", Status: scanner.StatusFixed, Severity: scanner.SeverityCritical, VulnID: "CVE-1"},
			{Image: "vuln:1", Class: scanner.ClassOS, Package: "libc", InstalledVer: "1", FixedVer: "2", Status: scanner.StatusFixed, Severity: scanner.SeverityHigh, VulnID: "CVE-2"},
			{Image: "vuln:1", Class: scanner.ClassOS, Package: "zlib", InstalledVer: "1", Status: scanner.StatusAffected, Severity: scanner.SeverityHigh, VulnID: "CVE-3"},
		}},
	}}
}

func TestRunOnce_NoNotifyTarget_FullModeWritesTheResultsToTheLog(t *testing.T) {
	log, buf := jsonLog()
	r := Runner{
		Lister:  fakeLister{containers: refs("vuln:1", "clean:1")},
		Scanner: noTargetScanner(),
		Now:     clock,
		Log:     log,
	}
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce without a notify target: %v", err)
	}
	warn := records(t, buf, msgNoTarget)
	if len(warn) != 1 || warn[0]["level"] != "WARN" {
		t.Errorf("warning records = %v, want one at WARN", warn)
	}
	total := records(t, buf, msgTotal)
	if len(total) != 1 {
		t.Fatalf("scan results records = %v, want one", total)
	}
	// Full mode keeps no record to count new and resolved findings from.
	wantAttrs(t, total[0], map[string]any{"images": 2, "affected": 1, "critical": 1, "high": 2, "eosl": 0, "scan_errors": 0})
	images := records(t, buf, msgImage)
	if len(images) != 1 {
		t.Fatalf("image results records = %v, want only the image with findings", images)
	}
	wantAttrs(t, images[0], map[string]any{"image": "vuln:1", "packages": 2, "fixable": 1, "critical": 1, "high": 2})
	if got := records(t, buf, "notification sent"); len(got) != 0 {
		t.Errorf("nothing was sent, but the log says so: %v", got)
	}
}

func TestRunOnce_NoNotifyTarget_CleanCycleStillSaysSo(t *testing.T) {
	log, buf := jsonLog()
	r := Runner{
		Lister:  fakeLister{containers: refs("clean:1")},
		Scanner: &fakeScanner{},
		Now:     clock,
		Log:     log,
	}
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	total := records(t, buf, msgTotal)
	if len(total) != 1 {
		t.Fatalf("scan results records = %v, want one for a clean cycle too", total)
	}
	wantAttrs(t, total[0], map[string]any{"images": 1, "affected": 0, "critical": 0, "high": 0, "eosl": 0, "scan_errors": 0})
	if got := records(t, buf, msgImage); len(got) != 0 {
		t.Errorf("image results for a clean cycle: %v", got)
	}
}

func TestRunOnce_NoNotifyTarget_DiffModeCountsFromTheStateOfTheCycleBefore(t *testing.T) {
	log, buf := jsonLog()
	store := &fakeStore{}
	scn := noTargetScanner()
	r := Runner{
		Lister:        fakeLister{containers: refs("vuln:1")},
		Scanner:       scn,
		Store:         store,
		FullReportDay: NoFullReport,
		Now:           clock,
		Log:           log,
	}
	// cycle runs once on the state the cycle before saved and returns its
	// totals.
	cycle := func(wantSaves int) logRecord {
		t.Helper()
		if store.saved != nil {
			store.st = *store.saved
		}
		buf.Reset()
		if err := r.RunOnce(context.Background()); err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
		if store.saveCalls != wantSaves {
			t.Fatalf("state saves = %d, want %d: the state is saved every cycle", store.saveCalls, wantSaves)
		}
		total := records(t, buf, msgTotal)
		if len(total) != 1 {
			t.Fatalf("scan results records = %v, want one", total)
		}
		return total[0]
	}

	wantAttrs(t, cycle(1), map[string]any{"images": 1, "affected": 1, "new": 2, "resolved": 0, "critical": 1, "high": 2, "eosl": 0, "scan_errors": 0})
	wantAttrs(t, cycle(2), map[string]any{"images": 1, "affected": 1, "new": 0, "resolved": 0, "critical": 1, "high": 2, "eosl": 0, "scan_errors": 0})
	if got := records(t, buf, msgImage); len(got) != 1 {
		t.Errorf("image results records = %v, want the open findings every cycle", got)
	}

	// The findings go away: resolved once, then nothing left to resolve.
	scn.byImage = map[string]scanner.ImageScan{}
	wantAttrs(t, cycle(3), map[string]any{"images": 1, "affected": 0, "new": 0, "resolved": 2, "critical": 0, "high": 0, "eosl": 0, "scan_errors": 0})
	wantAttrs(t, cycle(4), map[string]any{"images": 1, "affected": 0, "new": 0, "resolved": 0, "critical": 0, "high": 0, "eosl": 0, "scan_errors": 0})
}

func TestLogResults_AnImageWhoseFindingsAreAllMutedHasItsLine(t *testing.T) {
	log, buf := jsonLog()
	report := analyze.Report{
		ImagesTotal: 3,
		Watch: []analyze.ImageFindings{
			{Image: "quiet:1", Packages: []analyze.PackageGroup{{Package: "a", Status: scanner.StatusAffected, High: 2, Muted: true}}},
			{Image: "loud:1", Packages: []analyze.PackageGroup{
				{Package: "b", Status: scanner.StatusAffected, High: 1},
				{Package: "c", Status: scanner.StatusAffected, Critical: 3, Muted: true},
			}},
		},
		EOSLImages: []string{"old:1"},
	}
	Runner{Log: log}.logResults(report, nil, planOutcome{})

	total := records(t, buf, msgTotal)
	if len(total) != 1 {
		t.Fatalf("scan results records = %v", total)
	}
	// The muted groups are left out of the sums, as in a notification.
	wantAttrs(t, total[0], map[string]any{"images": 3, "affected": 3, "critical": 0, "high": 1, "eosl": 1, "scan_errors": 0})
	images := records(t, buf, msgImage)
	if len(images) != 3 {
		t.Fatalf("image results records = %v, want one for every affected image", images)
	}
	wantAttrs(t, images[0], map[string]any{"image": "loud:1", "packages": 1, "fixable": 0, "critical": 0, "high": 1, "muted": 1})
	wantAttrs(t, images[1], map[string]any{"image": "old:1", "packages": 0, "fixable": 0, "critical": 0, "high": 0, "eosl": true})
	wantAttrs(t, images[2], map[string]any{"image": "quiet:1", "packages": 0, "fixable": 0, "critical": 0, "high": 0, "muted": 1})
}

func TestPullRequests_NoNotifyTarget_AreLoggedAndTheirOperationsMarkedDelivered(t *testing.T) {
	for _, mode := range []string{"diff", "full"} {
		t.Run(mode, func(t *testing.T) {
			log, buf := jsonLog()
			h := newPRHarness(osFinding("CVE-1"))
			d := &slackDelivered{}
			h.r.Plan.Delivered = d
			h.r.EmailConfigured = true
			h.r.Notifier = nil
			h.r.Log = log
			if mode == "full" {
				h.r.Store = nil
			}
			res := createdResult()
			res.Problems = []remediation.PRStageProblem{{Code: remediation.PRProblemWriteBlocked, Repo: "ex/deploy", Reason: remediation.ReasonGitHubError, Detail: "token refused"}}
			h.stage.result = res
			h.run(t)

			if h.stage.runs != 1 {
				t.Fatalf("stage runs = %d, want the pull request stage to run without a notify target", h.stage.runs)
			}
			unit := createdUnit()
			units := records(t, buf, "pull request unit")
			if len(units) != 1 {
				t.Fatalf("pull request unit records = %v", units)
			}
			wantAttrs(t, units[0], map[string]any{"status": "pr_created", "repo": "ex/deploy", "path": unit.Path, "number": 4, "url": unit.URL})
			ops := records(t, buf, "pull request operation")
			if len(ops) != 1 {
				t.Fatalf("pull request operation records = %v", ops)
			}
			wantAttrs(t, ops[0], map[string]any{"kind": string(remediation.OpCreatePull), "phase": string(remediation.PhaseResult), "repo": "ex/deploy", "number": 4, "result": string(remediation.ResultOK)})
			problems := records(t, buf, "pull request problem")
			if len(problems) != 1 || problems[0]["level"] != "WARN" {
				t.Fatalf("pull request problem records = %v, want one at WARN", problems)
			}
			wantAttrs(t, problems[0], map[string]any{"code": "write_blocked", "repo": "ex/deploy", "reason": string(remediation.ReasonGitHubError), "detail": "token refused"})

			// The events were written to the log, so they are not carried
			// into the next cycle.
			if h.prs.file.DeliveredSeq != 7 {
				t.Errorf("delivered sequence = %d, want 7", h.prs.file.DeliveredSeq)
			}
			// No notification carried the plan: none of its delivery records
			// is written.
			if len(d.saves) != 0 || len(d.slackSaves) != 0 || len(d.emailSaves) != 0 {
				t.Errorf("delivery records: plan %v, Slack %v, email %v; want none", d.saves, d.slackSaves, d.emailSaves)
			}
			if h.notif.called {
				t.Fatal("the detached notifier was called")
			}

			// Once a target is configured, the first notification carries
			// the plan and records it.
			h.stage.result = remediation.PRStageResult{Units: []remediation.PRUnit{unit}}
			if h.r.Store != nil && h.store.saved != nil {
				h.store.st = *h.store.saved
			}
			h.r.Notifier = h.notif
			h.run(t)
			if !h.notif.called || h.notif.msg.Plan == nil || h.notif.msg.Plan.Plan == nil {
				t.Fatalf("the first notification after a target is configured: called %v, plan %+v", h.notif.called, h.notif.msg.Plan)
			}
			if !h.notif.msg.Plan.Changed || !h.notif.msg.Plan.SlackChanged {
				t.Errorf("plan changed %v, Slack changed %v; want both, as nothing was delivered before", h.notif.msg.Plan.Changed, h.notif.msg.Plan.SlackChanged)
			}
			if len(d.saves) != 1 || len(d.slackSaves) != 1 {
				t.Errorf("delivery records after the notification: plan %v, Slack %v; want one of each", d.saves, d.slackSaves)
			}
		})
	}
}

func TestRebuilds_NoNotifyTarget_AreWrittenToTheLog(t *testing.T) {
	for _, mode := range []string{"diff", "full"} {
		t.Run(mode, func(t *testing.T) {
			log, buf := jsonLog()
			h := newPlanHarness(osFinding("CVE-1"))
			h.r.Notifier, h.r.Log = nil, log
			if mode == "full" {
				h.r.Store = nil
			}
			started := remediation.RebuildUnit{
				Key: "ex/app:build.yml@main", Repository: "ex/app", Workflow: "build.yml", BaseBranch: "main", Status: remediation.RebuildTriggered,
				NoCache: true, RunURL: "https://github.com/ex/app/actions/runs/42",
				Run:      &remediation.RebuildRun{State: remediation.RebuildRunSuccess},
				Progress: &remediation.RebuildProgress{Phase: remediation.RebuildPhaseRemaining, Gone: 2, Remaining: 1},
			}
			skipped := remediation.RebuildUnit{
				Key: "ex/app:web.yml@main", Repository: "ex/app", Workflow: "web.yml", BaseBranch: "main", Status: remediation.RebuildSkipped,
				Reason: remediation.ReasonRebuildWorkflowUnread, Detail: "the workflow file web.yml could not be read: HTTP 502",
			}
			stage := &stubRebuildStage{res: remediation.RebuildStageResult{
				Units:    []remediation.RebuildUnit{started, skipped},
				Problems: []remediation.RebuildProblem{{Reason: remediation.ReasonRebuildRecordsUnsaved, Detail: "disk full"}},
			}}
			withStubStage(h, stage)
			h.run(t)

			if stage.calls != 1 {
				t.Fatalf("stage calls = %d, want the rebuild stage to run without a notify target", stage.calls)
			}
			units := records(t, buf, "rebuild request")
			if len(units) != 2 {
				t.Fatalf("rebuild request records = %v", units)
			}
			wantAttrs(t, units[0], map[string]any{
				"status": "triggered", "repo": "ex/app", "workflow": "build.yml", "branch": "main", "no_cache": true,
				"run": "https://github.com/ex/app/actions/runs/42", "run_state": "success", "images": "remaining", "gone": 2, "remaining": 1,
			})
			// A request that did not ask for it has no no_cache, and one without
			// a run has no run.
			wantAttrs(t, units[1], map[string]any{
				"status": "skipped", "repo": "ex/app", "workflow": "web.yml", "branch": "main",
				"reason": "rebuild_workflow_unread", "detail": "the workflow file web.yml could not be read: HTTP 502",
			})
			problems := records(t, buf, "rebuild problem")
			if len(problems) != 1 || problems[0]["level"] != "WARN" {
				t.Fatalf("rebuild problem records = %v, want one at WARN", problems)
			}
			wantAttrs(t, problems[0], map[string]any{"reason": "rebuild_records_unsaved", "detail": "disk full"})
			if h.notif.called {
				t.Error("the notifier was called")
			}
		})
	}
}

// A request that is not about a unit of the plan is written to the log and
// marked delivered, so that the next cycle does not carry it again.
func TestRebuilds_NoNotifyTarget_RecordsAreMarkedDelivered(t *testing.T) {
	for _, mode := range []string{"diff", "full"} {
		t.Run(mode, func(t *testing.T) {
			log, buf := jsonLog()
			h := newPlanHarness(osFinding("CVE-1"))
			h.r.Notifier, h.r.Log = nil, log
			if mode == "full" {
				h.r.Store = nil
			}
			store := remediation.RebuildStore{Dir: t.TempDir()}
			rec := remediation.RebuildRecord{
				ID: "rb-1", Repository: "ex/app", Workflow: "build.yml", BaseBranch: "main",
				PlanCommit: "0123456789abcdef0123456789abcdef01234567", Pairs: []remediation.RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}},
				RequestedAt: clock().Add(-time.Hour), Request: remediation.RebuildRequestRefused, Reason: remediation.ReasonRebuildForbidden, NoCache: true,
			}
			if err := store.Save(remediation.RebuildStoreFile{Records: []remediation.RebuildRecord{rec}, NextID: 1}); err != nil {
				t.Fatal(err)
			}
			h.r.Plan.Rebuilds = &RebuildConfig{
				Store: store,
				NewStage: func() (RebuildStage, error) {
					return remediation.NewRebuildStage(remediation.RebuildStageConfig{GitHub: noRequests{t}, Store: store, Now: clock})
				},
			}
			reported := func() string {
				t.Helper()
				f, _, err := store.Load()
				if err != nil || len(f.Records) != 1 {
					t.Fatalf("records %+v, err %v", f.Records, err)
				}
				return f.Records[0].Reported
			}
			if reported() != "" {
				t.Fatalf("the record is marked delivered before the cycle: %q", reported())
			}
			h.run(t)

			units := records(t, buf, "rebuild request")
			if len(units) != 1 {
				t.Fatalf("rebuild request records = %v", units)
			}
			wantAttrs(t, units[0], map[string]any{
				"status": "refused", "repo": "ex/app", "workflow": "build.yml", "branch": "main", "no_cache": true, "reason": "rebuild_forbidden",
			})
			if reported() == "" {
				t.Error("the record was written to the log and not marked delivered")
			}

			// The state was delivered, so the next cycle does not write it again.
			buf.Reset()
			if h.store.saved != nil {
				h.store.st = *h.store.saved
			}
			h.run(t)
			if got := records(t, buf, "rebuild request"); len(got) != 0 {
				t.Errorf("the next cycle wrote the request again: %v", got)
			}
		})
	}
}

// Without a notify target, every entry of the fix plan has its line: what it
// is about, what the plan came to for it and why.
func TestLogResults_NoNotifyTarget_WritesEveryEntryOfTheFixPlan(t *testing.T) {
	log, buf := jsonLog()
	r := Runner{Log: log}
	plan := &remediation.Plan{
		Items: []remediation.Item{
			{Key: "k1", Current: remediation.ImageState{Ref: "ghcr.io/ex/app:1.2.3"}, Category: remediation.CategoryPRCandidate, Candidate: &remediation.ImageState{Ref: "ghcr.io/ex/app:1.2.4"}},
			{Key: "k2", Category: remediation.CategoryExcluded, Reason: remediation.ReasonLocallyBuilt, Detail: "built by Docker Compose"},
		},
		DockerfileItems: []remediation.DockerfileItem{{
			Source: remediation.DockerfileSource{Repository: "ex/infra", Path: "search/Dockerfile"}, BaseRef: "elasticsearch:8.17.0",
			Category: remediation.CategoryNoCandidate, Reason: "no_newer_tag",
		}},
		LanguageItems: []remediation.LanguageItem{{
			Source: remediation.SourceRecord{Repository: "ex/app", Directory: "."}, Manager: "npm",
			Category: remediation.CategoryDependencyUpdateCandidate,
		}},
		RemovalItems: []remediation.RemovalItem{{
			Source: remediation.DockerfileSource{Repository: "ex/app", Path: "Dockerfile"}, Target: "runtime",
			Category: remediation.CategoryNoCandidate, Reason: "not_observed_long_enough", Detail: "observed for 2 of 7 days",
		}},
	}
	r.logResults(analyze.Report{}, nil, planOutcome{info: &notify.PlanInfo{Plan: plan}})

	items := records(t, buf, "fix plan item")
	if len(items) != 2 {
		t.Fatalf("fix plan item records = %v, want one for every image", items)
	}
	wantAttrs(t, items[0], map[string]any{"image": "ghcr.io/ex/app:1.2.3", "category": string(remediation.CategoryPRCandidate), "candidate": "ghcr.io/ex/app:1.2.4"})
	wantAttrs(t, items[1], map[string]any{"image": "k2", "category": string(remediation.CategoryExcluded), "reason": "locally_built", "detail": "built by Docker Compose"})
	for _, key := range []string{"reason", "detail"} {
		if _, ok := items[0][key]; ok {
			t.Errorf("the entry with nothing to say of %s has it: %v", key, items[0])
		}
	}
	dockerfiles := records(t, buf, "fix plan dockerfile item")
	if len(dockerfiles) != 1 {
		t.Fatalf("fix plan dockerfile item records = %v", dockerfiles)
	}
	wantAttrs(t, dockerfiles[0], map[string]any{"repo": "ex/infra", "path": "search/Dockerfile", "base": "elasticsearch:8.17.0", "category": string(remediation.CategoryNoCandidate), "reason": "no_newer_tag"})
	deps := records(t, buf, "fix plan dependency item")
	if len(deps) != 1 {
		t.Fatalf("fix plan dependency item records = %v", deps)
	}
	wantAttrs(t, deps[0], map[string]any{"repo": "ex/app", "directory": ".", "manager": "npm", "category": string(remediation.CategoryDependencyUpdateCandidate)})
	removals := records(t, buf, "fix plan removal item")
	if len(removals) != 1 {
		t.Fatalf("fix plan removal item records = %v", removals)
	}
	wantAttrs(t, removals[0], map[string]any{"repo": "ex/app", "path": "Dockerfile", "stage": "runtime", "category": string(remediation.CategoryNoCandidate), "reason": "not_observed_long_enough", "detail": "observed for 2 of 7 days"})
}
