package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// deliveredVersion is the format version of the delivered-plan record.
const deliveredVersion = 1

// Fingerprint identifies what a plan shows a reader: the category and reason
// of each item, the image identities and services, the candidate's reference
// and content, the comparison counts and the per-category totals. It leaves
// out everything that varies between runs without changing the message —
// times, scan IDs, error text, the order of items and the scan conditions —
// so two plans that read the same have the same fingerprint. The dependency
// units add what they show — their packages, versions, relation, actions,
// reasons, occurrence sets and the findings they came from — but not the
// commit or file hashes, which change without changing the message. The
// pull request units add their status, reason, pull request number and state
// and what they replaced, and the stage's problems their code and
// repository and target; operation events are delivered by sequence number instead and
// are not part of it. The Dockerfile items add their edit location, the base
// image and candidate, each running image's layer check, category and
// counts, and for a floating base the status of the check against the current
// base and the packages it names in each outcome, without their findings. The
// check of newer series adds, for each item, Dockerfile item and
// running image of one, its status, shown tag and reason, and each candidate's
// tag, status, reason, content, counts and per-target outcomes. A plan with
// nothing in it has the empty fingerprint, the same as nothing delivered.
func Fingerprint(p Plan) string {
	rebuilds := standingRebuilds(p.Rebuilds)
	if len(p.Items) == 0 && len(p.LanguageItems) == 0 && len(p.DockerfileItems) == 0 && len(p.RemovalItems) == 0 && len(p.PullRequests) == 0 && len(p.PRProblems) == 0 && len(p.PRItems) == 0 && len(rebuilds) == 0 && len(p.RebuildProblems) == 0 {
		return ""
	}
	type image struct {
		Ref      string `json:"ref"`
		Entity   string `json:"entity,omitempty"`
		Config   string `json:"config,omitempty"`
		Manifest string `json:"manifest,omitempty"`
		Top      string `json:"top,omitempty"`
	}
	type item struct {
		Key        string       `json:"key"`
		Category   Category     `json:"category"`
		Reason     Reason       `json:"reason,omitempty"`
		Services   []ServiceRef `json:"services,omitempty"`
		Current    image        `json:"current"`
		Candidate  *image       `json:"candidate,omitempty"`
		Targets    int          `json:"targets,omitempty"`
		Resolved   int          `json:"resolved,omitempty"`
		Remaining  int          `json:"remaining,omitempty"`
		Introduced int          `json:"introduced,omitempty"`
		// The Kubernetes parts are left out of the record when empty, so a
		// plan of Docker containers fingerprints as it always did.
		Declared   []DeclaredInstance `json:"declared,omitempty"`
		Pull       []PullAdvice       `json:"pull,omitempty"`
		Management []WorkloadChains   `json:"management,omitempty"`
		Newer      *newerFP           `json:"newer_series,omitempty"`
	}
	type langPackage struct {
		Name        string        `json:"name"`
		Installed   string        `json:"installed"`
		Target      string        `json:"target,omitempty"`
		Relation    Relation      `json:"relation,omitempty"`
		Action      PackageAction `json:"action,omitempty"`
		Reason      Reason        `json:"reason,omitempty"`
		Occurrences []string      `json:"occurrences,omitempty"`
		Origins     []string      `json:"origins,omitempty"`
		CVEs        []string      `json:"cves,omitempty"`
		KEV         int           `json:"kev,omitempty"`
	}
	type langItem struct {
		Key       string            `json:"key"`
		Workloads []string          `json:"workloads"`
		Manager   DependencyManager `json:"manager,omitempty"`
		Category  Category          `json:"category"`
		Reason    Reason            `json:"reason,omitempty"`
		Packages  []langPackage     `json:"packages,omitempty"`
	}
	type dfEntity struct {
		Running    image      `json:"running"`
		Base       *image     `json:"base,omitempty"`
		Candidate  *image     `json:"candidate,omitempty"`
		Layers     string     `json:"layers"`
		Category   Category   `json:"category"`
		Reason     Reason     `json:"reason,omitempty"`
		Targets    int        `json:"targets,omitempty"`
		Resolved   int        `json:"resolved,omitempty"`
		Remaining  int        `json:"remaining,omitempty"`
		Introduced int        `json:"introduced,omitempty"`
		Newer      *newerFP   `json:"newer_series,omitempty"`
		Rebuild    *rebuildFP `json:"rebuild_check,omitempty"`
	}
	type dfItem struct {
		Key       string            `json:"key"`
		Category  Category          `json:"category"`
		Reason    Reason            `json:"reason,omitempty"`
		Workloads []string          `json:"workloads"`
		Path      string            `json:"path"`
		Base      string            `json:"base,omitempty"`
		Candidate *image            `json:"candidate,omitempty"`
		Entities  []dfEntity        `json:"entities,omitempty"`
		Counts    DockerfileCounts  `json:"counts"`
		Newer     *newerFP          `json:"newer_series,omitempty"`
		Rebuild   *rebuildFP        `json:"rebuild_check,omitempty"`
		Deploy    *BaseUpdateMerged `json:"awaiting_deploy,omitempty"`
	}
	type prUnit struct {
		Key          string       `json:"key"`
		UpdateKey    string       `json:"update_key,omitempty"`
		Status       PRUnitStatus `json:"status"`
		Reason       Reason       `json:"reason,omitempty"`
		Number       int          `json:"number,omitempty"`
		State        PRState      `json:"state,omitempty"`
		UserModified bool         `json:"user_modified,omitempty"`
		ReplacedBy   int          `json:"replaced_by,omitempty"`
		Replaced     []int        `json:"replaced,omitempty"`
		Recheck      bool         `json:"recheck,omitempty"`
	}
	// The removal parts are left out of the record when empty, so a plan
	// without them fingerprints as it always did.
	type rmCheck struct {
		Number  int                 `json:"number"`
		Outcome RemovalCheckOutcome `json:"outcome"`
		Reason  Reason              `json:"reason,omitempty"`
		InUse   []string            `json:"in_use,omitempty"`
		Left    []string            `json:"left,omitempty"`
		Missing []string            `json:"missing,omitempty"`
		Images  []string            `json:"images,omitempty"`
		Noted   bool                `json:"noted,omitempty"`
	}
	type rmItem struct {
		Key       string    `json:"key"`
		Category  Category  `json:"category"`
		Reason    Reason    `json:"reason,omitempty"`
		Workloads []string  `json:"workloads"`
		Remove    []string  `json:"remove,omitempty"`
		Keep      []string  `json:"keep,omitempty"`
		Removed   []string  `json:"removed,omitempty"`
		Findings  int       `json:"findings,omitempty"`
		Checks    []rmCheck `json:"checks,omitempty"`
	}
	type prProblem struct {
		Code   PRProblemCode `json:"code"`
		Repo   string        `json:"repo,omitempty"`
		Target string        `json:"target,omitempty"`
		Reason Reason        `json:"reason,omitempty"`
	}
	type prItem struct {
		Kind     string       `json:"kind"`
		ItemKey  string       `json:"item_key"`
		Workload string       `json:"workload,omitempty"`
		UnitKeys []string     `json:"unit_keys,omitempty"`
		Status   PRItemStatus `json:"status"`
		Reason   Reason       `json:"reason,omitempty"`
	}
	// The rebuild parts are left out of the record when empty, so a plan
	// without them fingerprints as it always did. The request itself is not
	// part of it: a request GitHub refuses again every cycle is one state.
	type rbUnit struct {
		Key    string        `json:"key"`
		Items  []string      `json:"items,omitempty"`
		Commit string        `json:"commit,omitempty"`
		Status RebuildStatus `json:"status"`
		Reason Reason        `json:"reason,omitempty"`
		RunID  int64         `json:"run_id,omitempty"`
		// Run is how the run ended and Progress what the follow-up of the
		// request has to say; both empty until there is something of them.
		Run      RebuildRunState `json:"run,omitempty"`
		Progress string          `json:"progress,omitempty"`
	}
	out := struct {
		Counts       map[Category]int `json:"counts"`
		Items        []item           `json:"items"`
		Language     []langItem       `json:"language,omitempty"`
		Dockerfile   []dfItem         `json:"dockerfile,omitempty"`
		PullRequests []prUnit         `json:"pull_requests,omitempty"`
		PRProblems   []prProblem      `json:"pr_problems,omitempty"`
		PREnabled    *bool            `json:"pull_requests_enabled,omitempty"`
		PRItems      []prItem         `json:"pr_items,omitempty"`
		Removal      []rmItem         `json:"removal,omitempty"`
		Rebuilds     []rbUnit         `json:"rebuilds,omitempty"`
		RBProblems   []Reason         `json:"rebuild_problems,omitempty"`
	}{Counts: map[Category]int{}, PREnabled: p.PullRequestsEnabled}
	for _, u := range rebuilds {
		out.Rebuilds = append(out.Rebuilds, rbUnit{Key: u.Key, Items: sortedCopy(u.Items), Commit: u.PlanCommit, Status: u.Status, Reason: u.Reason, RunID: u.RunID,
			Run: u.Run.ended(), Progress: u.Progress.state()})
	}
	sort.SliceStable(out.Rebuilds, func(i, j int) bool {
		a, b := out.Rebuilds[i], out.Rebuilds[j]
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.RunID < b.RunID
	})
	for _, rp := range p.RebuildProblems {
		out.RBProblems = append(out.RBProblems, rp.Reason)
	}
	sort.Slice(out.RBProblems, func(i, j int) bool { return out.RBProblems[i] < out.RBProblems[j] })
	for _, ri := range p.RemovalItems {
		it := rmItem{Key: ri.Key, Category: ri.Category, Reason: ri.Reason, Workloads: sortedCopy(ri.Workloads),
			Remove: sortedCopy(ri.Remove), Keep: sortedCopy(ri.Keep)}
		for _, pkg := range ri.Removed {
			it.Removed = append(it.Removed, pkg.Name+" "+pkg.Version)
		}
		sort.Strings(it.Removed)
		for _, f := range ri.Findings {
			if !f.Remains {
				it.Findings++
			}
		}
		for _, ch := range ri.Checks {
			c := rmCheck{Number: ch.Number, Outcome: ch.Outcome, Reason: ch.Reason, InUse: sortedCopy(ch.InUse), Missing: sortedCopy(ch.Missing), Noted: ch.Noted}
			for _, pkg := range ch.Left {
				c.Left = append(c.Left, pkg.Name)
			}
			c.Left = append(c.Left, ch.LeftFindings...)
			sort.Strings(c.Left)
			for _, mm := range ch.Mismatches {
				c.Images = append(c.Images, mm.Entity)
			}
			sort.Strings(c.Images)
			it.Checks = append(it.Checks, c)
		}
		sort.Slice(it.Checks, func(i, j int) bool { return it.Checks[i].Number < it.Checks[j].Number })
		out.Removal = append(out.Removal, it)
	}
	sort.Slice(out.Removal, func(i, j int) bool { return out.Removal[i].Key < out.Removal[j].Key })
	for _, pi := range p.PRItems {
		keys := dedupeSorted(pi.UnitKeys)
		if len(keys) == 0 {
			keys = nil
		}
		out.PRItems = append(out.PRItems, prItem{Kind: pi.Kind, ItemKey: pi.ItemKey, Workload: pi.Workload, UnitKeys: keys, Status: pi.Status, Reason: pi.Reason})
	}
	sort.Slice(out.PRItems, func(i, j int) bool {
		a, b := out.PRItems[i], out.PRItems[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.ItemKey != b.ItemKey {
			return a.ItemKey < b.ItemKey
		}
		return a.Workload < b.Workload
	})
	for _, u := range p.PullRequests {
		pu := prUnit{Key: u.Key, UpdateKey: u.UpdateKey, Status: u.Status, Reason: u.Reason, Number: u.Number, State: u.State,
			UserModified: u.UserModified, ReplacedBy: u.ReplacedBy, Replaced: append([]int(nil), u.Replaced...), Recheck: u.Recheck}
		sort.Ints(pu.Replaced)
		out.PullRequests = append(out.PullRequests, pu)
	}
	sort.Slice(out.PullRequests, func(i, j int) bool { return out.PullRequests[i].Key < out.PullRequests[j].Key })
	for _, pp := range p.PRProblems {
		out.PRProblems = append(out.PRProblems, prProblem{Code: pp.Code, Repo: pp.Repo, Target: pp.Target, Reason: pp.Reason})
	}
	sort.Slice(out.PRProblems, func(i, j int) bool {
		a, b := out.PRProblems[i], out.PRProblems[j]
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		return a.Target < b.Target
	})
	for _, di := range p.DockerfileItems {
		fd := dfItem{Key: di.Key, Category: di.Category, Reason: di.Reason, Workloads: append([]string(nil), di.Workloads...),
			Path: di.Source.Path, Base: di.BaseRef, Counts: di.Counts, Newer: newerFingerprint(di.NewerSeries, nil), Rebuild: rebuildFingerprint(di.RebuildCheck), Deploy: di.AwaitingDeploy}
		sort.Strings(fd.Workloads)
		if c := di.Candidate; c != nil {
			fd.Candidate = &image{Ref: c.Ref, Config: c.ConfigDigest, Manifest: c.ManifestDigest, Top: c.TopDigest}
		}
		for _, e := range di.Entities {
			fe := dfEntity{Running: image{Ref: e.Running.Ref, Entity: e.Running.Entity, Config: e.Running.ConfigDigest},
				Layers: e.Layers.Status, Category: e.Category, Reason: e.Reason, Targets: len(e.Targets)}
			if b := e.CurrentBase; b != nil {
				fe.Base = &image{Ref: b.Ref, Config: b.ConfigDigest, Manifest: b.ManifestDigest, Top: b.TopDigest}
			}
			if c := e.CandidateBase; c != nil {
				fe.Candidate = &image{Ref: c.Ref, Config: c.ConfigDigest, Manifest: c.ManifestDigest, Top: c.TopDigest}
			}
			if e.Comparison != nil {
				fe.Resolved, fe.Remaining, fe.Introduced = e.Comparison.Counts()
			}
			fe.Newer = newerFingerprint(e.NewerSeries, e.Targets)
			fe.Rebuild = rebuildFingerprint(e.RebuildCheck)
			fd.Entities = append(fd.Entities, fe)
		}
		sort.Slice(fd.Entities, func(i, j int) bool {
			a, b := fd.Entities[i], fd.Entities[j]
			if a.Running.Ref != b.Running.Ref {
				return a.Running.Ref < b.Running.Ref
			}
			return a.Running.Entity < b.Running.Entity
		})
		out.Dockerfile = append(out.Dockerfile, fd)
	}
	sort.Slice(out.Dockerfile, func(i, j int) bool { return out.Dockerfile[i].Key < out.Dockerfile[j].Key })
	for _, li := range p.LanguageItems {
		fl := langItem{Key: li.Key, Workloads: append([]string(nil), li.Workloads...), Manager: li.Manager, Category: li.Category, Reason: li.Reason}
		sort.Strings(fl.Workloads)
		for _, pk := range li.Packages {
			lp := langPackage{Name: pk.Name, Installed: pk.Installed, Target: pk.SelectionLowerBound, Relation: pk.Relation,
				Action: pk.Action, Reason: pk.Reason, KEV: pk.KEVCount()}
			for _, o := range pk.Occurrences {
				lp.Occurrences = append(lp.Occurrences, fmt.Sprintf("%s\x00%s\x00%t\x00%s\x00%s\x00%s", o.Path, o.Version, o.Direct, o.Marker, o.Constraint, o.ManualReason))
			}
			sort.Strings(lp.Occurrences)
			for _, o := range pk.Origins {
				lp.Origins = append(lp.Origins, o.key())
			}
			sort.Strings(lp.Origins)
			for _, c := range pk.CVEs {
				lp.CVEs = append(lp.CVEs, c.VulnID)
			}
			fl.Packages = append(fl.Packages, lp)
		}
		sort.Slice(fl.Packages, func(i, j int) bool {
			a, b := fl.Packages[i], fl.Packages[j]
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Installed < b.Installed
		})
		out.Language = append(out.Language, fl)
	}
	sort.Slice(out.Language, func(i, j int) bool { return out.Language[i].Key < out.Language[j].Key })
	for _, it := range p.Items {
		out.Counts[it.Category]++
		fi := item{
			Key:      it.Key,
			Category: it.Category,
			Reason:   it.Reason,
			Services: append([]ServiceRef(nil), it.Services...),
			Current:  image{Ref: it.Current.Ref, Entity: it.Current.Entity, Config: it.Current.ConfigDigest},
			Targets:  len(it.Targets),
		}
		sort.Slice(fi.Services, func(i, j int) bool {
			a, b := fi.Services[i], fi.Services[j]
			if a.Project != b.Project {
				return a.Project < b.Project
			}
			if a.Service != b.Service {
				return a.Service < b.Service
			}
			if a.Container != b.Container {
				return a.Container < b.Container
			}
			return a.Workload < b.Workload
		})
		fi.Declared = append([]DeclaredInstance(nil), it.Declared...)
		sort.Slice(fi.Declared, func(i, j int) bool {
			a, b := fi.Declared[i], fi.Declared[j]
			if a.Workload != b.Workload {
				return a.Workload < b.Workload
			}
			if a.Ref != b.Ref {
				return a.Ref < b.Ref
			}
			return a.PullPolicy < b.PullPolicy
		})
		fi.Pull = it.Pull
		fi.Management = append([]WorkloadChains(nil), it.Management...)
		sort.Slice(fi.Management, func(i, j int) bool { return fi.Management[i].Key() < fi.Management[j].Key() })
		if c := it.Candidate; c != nil {
			fi.Candidate = &image{Ref: c.Ref, Config: c.ConfigDigest, Manifest: c.ManifestDigest, Top: c.TopDigest}
		}
		if it.Comparison != nil {
			fi.Resolved, fi.Remaining, fi.Introduced = it.Comparison.Counts()
		}
		fi.Newer = newerFingerprint(it.NewerSeries, it.Targets)
		out.Items = append(out.Items, fi)
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.Category < b.Category
	})
	// encoding/json writes map keys in sorted order, so the bytes are stable.
	data, err := json.Marshal(out)
	if err != nil {
		// Only plain strings, ints and maps of them are marshalled.
		panic(fmt.Sprintf("remediation: fingerprint: %v", err))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// newerFP is what a check of newer series shows, for Fingerprint.
type newerFP struct {
	Status     NewerSeriesStatus `json:"status"`
	Shown      string            `json:"shown,omitempty"`
	Reason     Reason            `json:"reason,omitempty"`
	Candidates []newerCandFP     `json:"candidates,omitempty"`
}

// rebuildFP is what a check against the current base shows: the packages of
// each outcome, in the check's order, without their findings.
type rebuildFP struct {
	Status     RebuildCheckStatus `json:"status"`
	Gone       []string           `json:"gone,omitempty"`
	Remaining  []string           `json:"remaining,omitempty"`
	NotInBase  []string           `json:"not_in_base,omitempty"`
	OnlyInBase []string           `json:"only_in_base,omitempty"`
}

type newerCandFP struct {
	Tag      string             `json:"tag"`
	Status   NewerSeriesStatus  `json:"status"`
	Reason   Reason             `json:"reason,omitempty"`
	Top      string             `json:"top,omitempty"`
	Manifest string             `json:"manifest,omitempty"`
	Counts   *NewerSeriesCounts `json:"counts,omitempty"`
	// Outcomes are the outcomes of the targets, sorted by vulnerability and
	// package.
	Outcomes []string `json:"outcomes,omitempty"`
}

func rebuildFingerprint(c *RebuildCheck) *rebuildFP {
	if c == nil {
		return nil
	}
	names := func(ps []RebuildPackage) []string {
		var out []string
		for _, p := range ps {
			out = append(out, p.Name+"\x00"+p.Version+"\x00"+p.Path+"\x00"+p.BaseVersion)
		}
		return out
	}
	return &rebuildFP{Status: c.Status, Gone: names(c.Gone), Remaining: names(c.Remaining), NotInBase: names(c.NotInBase), OnlyInBase: names(c.OnlyInBase)}
}

func newerFingerprint(ns *NewerSeries, targets []Target) *newerFP {
	if ns == nil {
		return nil
	}
	out := &newerFP{Status: ns.Status, Shown: ns.Shown, Reason: ns.Reason}
	for _, c := range ns.Candidates {
		fc := newerCandFP{Tag: c.Tag, Status: c.Status, Reason: c.Reason, Counts: c.Counts}
		if c.Candidate != nil {
			fc.Top, fc.Manifest = c.Candidate.TopDigest, c.Candidate.ManifestDigest
		}
		if c.Comparison != nil {
			for _, v := range TargetVerdicts(c.Comparison.Verdicts, targets) {
				fc.Outcomes = append(fc.Outcomes, v.VulnID+"|"+string(v.Package.Ecosystem)+"|"+string(v.Package.Class)+"|"+v.Package.Name+"|"+string(v.Outcome))
			}
			sort.Strings(fc.Outcomes)
		}
		out.Candidates = append(out.Candidates, fc)
	}
	return out
}

// TargetVerdicts keeps the verdicts of vs that are about one of the targets:
// a comparison has a verdict for every finding the baseline reported.
func TargetVerdicts(vs []VulnVerdict, targets []Target) []VulnVerdict {
	is := map[verdictKey]bool{}
	for _, t := range targets {
		is[verdictKey{t.VulnID, t.Package}] = true
	}
	var out []VulnVerdict
	for _, v := range vs {
		if is[verdictKey{v.VulnID, v.Package}] {
			out = append(out, v)
		}
	}
	return out
}

// StatusFingerprint extends a plan fingerprint with the plan's status: why no
// plan was produced (unavailable, a fixed code, "" when one was) and whether
// it could not be saved. Without a problem it is the plan fingerprint itself,
// so a healthy cycle is unaffected; with one it is a different value for each
// distinct problem, so a change of status is a change of what is delivered
// while the same problem repeated is not.
func StatusFingerprint(planFingerprint, unavailable string, notSaved bool) string {
	if unavailable == "" && !notSaved {
		return planFingerprint
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("plan=%s\x00unavailable=%s\x00not_saved=%t", planFingerprint, unavailable, notSaved)))
	return hex.EncodeToString(sum[:])
}

// DeliveredStore records the fingerprint of the last plan that was delivered
// in a notification. It sits next to the plan file and is independent of the
// notification state.
type DeliveredStore struct {
	Path string
}

// DefaultDeliveredPath is the delivered-plan file under the remediation
// storage directory.
func DefaultDeliveredPath(storageDir string) string {
	return filepath.Join(storageDir, "delivered.json")
}

type deliveredRecord struct {
	Version     int    `json:"version"`
	Fingerprint string `json:"fingerprint"`
	// SlackFingerprint identifies what the last Slack fix plan message
	// showed. A record without it (written before the message was separate)
	// counts as nothing delivered to Slack.
	SlackFingerprint string `json:"slack_fingerprint,omitempty"`
	// EmailFingerprint identifies what the last email fix plan showed. A
	// record without it counts as nothing delivered to email.
	EmailFingerprint string `json:"email_fingerprint,omitempty"`
}

// read returns the record; it is empty, with a nil error, when the file does
// not exist. An unreadable, corrupt or foreign-version file is an error.
func (s DeliveredStore) read() (deliveredRecord, error) {
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return deliveredRecord{}, nil
	}
	if err != nil {
		return deliveredRecord{}, fmt.Errorf("read delivered plan %s: %w", s.Path, err)
	}
	var rec deliveredRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return deliveredRecord{}, fmt.Errorf("parse delivered plan %s: %w", s.Path, err)
	}
	if rec.Version != deliveredVersion {
		return deliveredRecord{}, fmt.Errorf("%w: %s has version %d, this build reads %d", ErrPlanVersion, s.Path, rec.Version, deliveredVersion)
	}
	return rec, nil
}

// Load returns the delivered fingerprint; it is empty, with a nil error, when
// the file does not exist. An unreadable, corrupt or foreign-version file is
// an error.
func (s DeliveredStore) Load() (string, error) {
	rec, err := s.read()
	return rec.Fingerprint, err
}

// LoadSlack returns the fingerprint of the last Slack fix plan message, with
// the same rules as Load.
func (s DeliveredStore) LoadSlack() (string, error) {
	rec, err := s.read()
	return rec.SlackFingerprint, err
}

// LoadEmail returns the fingerprint of the last email fix plan, with the
// same rules as Load.
func (s DeliveredStore) LoadEmail() (string, error) {
	rec, err := s.read()
	return rec.EmailFingerprint, err
}

// Save replaces the record atomically. A file already there is replaced even
// when it cannot be read: it only says what was last delivered, and keeping
// an unreadable one would announce the same plan every cycle.
func (s DeliveredStore) Save(fingerprint string) error {
	return s.save(func(rec *deliveredRecord) { rec.Fingerprint = fingerprint })
}

// SaveSlack replaces the fingerprint of the last Slack fix plan message and
// keeps the others.
func (s DeliveredStore) SaveSlack(fingerprint string) error {
	return s.save(func(rec *deliveredRecord) { rec.SlackFingerprint = fingerprint })
}

// SaveEmail replaces the fingerprint of the last email fix plan and keeps
// the others.
func (s DeliveredStore) SaveEmail(fingerprint string) error {
	return s.save(func(rec *deliveredRecord) { rec.EmailFingerprint = fingerprint })
}

func (s DeliveredStore) save(set func(*deliveredRecord)) error {
	if s.Path == "" {
		return errors.New("save delivered plan: no path")
	}
	// The other fingerprint is kept; an unreadable record is replaced.
	rec, _ := s.read()
	rec.Version = deliveredVersion
	set(&rec)
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal delivered plan: %w", err)
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create delivered plan dir: %w", err)
	}
	f, err := os.CreateTemp(dir, filepath.Base(s.Path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create delivered plan temp file: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write delivered plan: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync delivered plan: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close delivered plan: %w", err)
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return fmt.Errorf("chmod delivered plan: %w", err)
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		return fmt.Errorf("replace delivered plan: %w", err)
	}
	ok = true
	return nil
}

// standingRebuilds are the units whose state lasts from one cycle to the
// next, the ones a plan is compared on. A unit left to the next cycle for a
// limit has done nothing yet. A unit reported from its record alone is news
// of one cycle: it is delivered once (see RebuildNews) and gone from the next
// plan, which is then no other plan than the one before the news.
func standingRebuilds(us []RebuildUnit) []RebuildUnit {
	var out []RebuildUnit
	for _, u := range us {
		if u.RecordOnly || u.Status == RebuildDeferred {
			continue
		}
		out = append(out, u)
	}
	return out
}

// RebuildNews reports whether the units hold one reported from its record
// alone: an earlier request whose state changed after its items left the
// plan. Such a unit is no part of the plan's fingerprint, so a notification
// is sent for it on this answer.
func RebuildNews(us []RebuildUnit) bool {
	for _, u := range us {
		if u.RecordOnly {
			return true
		}
	}
	return false
}
