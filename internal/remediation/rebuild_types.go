package remediation

import (
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// The rebuild part starts a workflow of the user's own repository when a
// rebuild alone is expected to remove findings: the floating tag of a
// Dockerfile's base moved, and the base it points at now no longer has
// findings the running image has; or the Dockerfile updates every OS package
// when it is built, and a running image has an OS package a fixed version
// exists of. Nothing is built here; the workflow the user named is asked to
// run on the branch the Dockerfile was read from, once for the same source
// commit and the same current base or fixed versions.

// RebuildMapping ties a workload to the workflow of its repository that
// builds its image.
type RebuildMapping struct {
	// Workload is the workload key, Repository, BaseBranch, Path and Target
	// those of the workload's Dockerfile mapping.
	Workload   string
	Repository string
	BaseBranch string
	Path       string
	Target     string
	// Workflow is the file name of the workflow under .github/workflows.
	Workflow string
	// NotReady, when set, is what the workflow lacks to be started: it is
	// reported for the unit and no request is made. Only a workflow that was
	// found from what runs has one; a workflow the user named is started as it
	// is.
	NotReady Reason
	// Found says the workflow was found from what runs, not written by the
	// user in the configuration file. A unit of found mappings only is started
	// while the workflow file declares the input that turns the build cache
	// off; a unit with a mapping the user wrote is started as it is, whatever
	// the others of it lack.
	Found bool
}

// Reasons of the rebuild part.
const (
	// ReasonRebuildNoDispatchTrigger: the workflow has no workflow_dispatch
	// trigger.
	ReasonRebuildNoDispatchTrigger Reason = "rebuild_no_dispatch_trigger"
	// ReasonRebuildNoCacheInput: the workflow_dispatch trigger of a workflow
	// that was found from what runs does not declare the input that turns the
	// build cache off, which is how such a workflow is given to be started.
	ReasonRebuildNoCacheInput Reason = "rebuild_no_cache_input"
	// ReasonRebuildNoBasePull: the build step of a workflow that was found
	// from what runs is not written to pull the base image anew.
	ReasonRebuildNoBasePull Reason = "rebuild_no_base_pull"
	// ReasonRebuildUnexpectedInput: the workflow does not declare an input the
	// request carried.
	ReasonRebuildUnexpectedInput Reason = "rebuild_unexpected_input"
	// ReasonRebuildRequiredInput: the workflow declares an input it requires,
	// and a request carries none.
	ReasonRebuildRequiredInput Reason = "rebuild_required_input"
	// ReasonRebuildTokenRejected: GitHub did not accept the token.
	ReasonRebuildTokenRejected Reason = "rebuild_token_rejected"
	// ReasonRebuildForbidden: the token may not start workflows of the
	// repository.
	ReasonRebuildForbidden Reason = "rebuild_forbidden"
	// ReasonRebuildWorkflowNotFound: GitHub knows no such workflow file, or the
	// token cannot see the repository.
	ReasonRebuildWorkflowNotFound Reason = "rebuild_workflow_not_found"
	// ReasonRebuildRefNotFound: the branch does not exist.
	ReasonRebuildRefNotFound Reason = "rebuild_ref_not_found"
	// ReasonRebuildRejected: GitHub refused the request for another reason.
	ReasonRebuildRejected Reason = "rebuild_rejected"
	// ReasonRebuildRateLimited: GitHub refused the request for its rate limit.
	ReasonRebuildRateLimited Reason = "rebuild_rate_limited"
	// ReasonRebuildCommitsDiffer: the Dockerfile items one request would cover
	// were read from different commits of the branch.
	ReasonRebuildCommitsDiffer Reason = "rebuild_commits_differ"
	// ReasonRebuildHeadMoved: the branch moved on from the commit the plan was
	// made from.
	ReasonRebuildHeadMoved Reason = "rebuild_head_moved"
	// ReasonRebuildHeadUnconfirmed: the head of the branch could not be read
	// just before the request.
	ReasonRebuildHeadUnconfirmed Reason = "rebuild_head_unconfirmed"
	// ReasonRebuildWorkflowUnread: the workflow file could not be read to see
	// whether it takes the input that turns the build cache off.
	ReasonRebuildWorkflowUnread Reason = "rebuild_workflow_unread"
	// ReasonRebuildCycleLimit: the cycle's number of requests was used up.
	ReasonRebuildCycleLimit Reason = "rebuild_cycle_limit"
	// ReasonRebuildNotSent: the request was not sent (the stage's time or the
	// GitHub request budget ran out, or its record could not be saved).
	ReasonRebuildNotSent Reason = "rebuild_not_sent"
	// ReasonRebuildRecordsUnreadable: the rebuild records cannot be read or
	// are locked, so nothing is started.
	ReasonRebuildRecordsUnreadable Reason = "rebuild_records_unreadable"
	// ReasonRebuildRecordsUnsaved: the rebuild records cannot be saved, so
	// nothing is started.
	ReasonRebuildRecordsUnsaved Reason = "rebuild_records_unsaved"
	// ReasonRebuildPlanUnsaved: the fix plan could not be saved, so nothing is
	// started from it.
	ReasonRebuildPlanUnsaved Reason = "rebuild_plan_unsaved"
	// ReasonRebuildOutcomeUnknown: the request went out and no answer says
	// whether GitHub started the workflow. It is not made again.
	ReasonRebuildOutcomeUnknown Reason = "rebuild_outcome_unknown"
)

// RebuildStatus is what the rebuild part did, or found done, for one workflow.
type RebuildStatus string

const (
	// RebuildTriggered: GitHub accepted a request, in this cycle or an earlier
	// one, and it stands for the unit's current items and bases.
	RebuildTriggered RebuildStatus = "triggered"
	// RebuildUnknown: a request went out and it is not known whether a run
	// started. It is not sent again: whether it started one is for the user
	// to look up.
	RebuildUnknown RebuildStatus = "unknown"
	// RebuildRefused: GitHub refused the request. It is tried again in the
	// next cycle.
	RebuildRefused RebuildStatus = "refused"
	// RebuildSkipped: no request was made because the commits do not agree or
	// something the request depends on could not be read. The next cycle
	// decides with a new plan.
	RebuildSkipped RebuildStatus = "skipped"
	// RebuildDeferred: no request was made for a limit; it is left to the
	// next cycle.
	RebuildDeferred RebuildStatus = "deferred"
	// RebuildBlocked: no request was made because the records are unusable.
	RebuildBlocked RebuildStatus = "blocked"
)

// RebuildFinding is one finding a rebuild is expected to remove, with the
// package it is of.
type RebuildFinding struct {
	VulnID  string             `json:"vuln_id"`
	Name    string             `json:"name"`
	Version string             `json:"version"`
	Class   inventory.PkgClass `json:"class,omitempty"`
	Type    string             `json:"type,omitempty"`
	Path    string             `json:"path,omitempty"`
	// Runtime marks a finding of a language runtime the base image carries.
	Runtime bool `json:"runtime,omitempty"`
}

func (f RebuildFinding) key() string {
	rt := "p"
	if f.Runtime {
		rt = "r"
	}
	return strings.Join([]string{rt, f.Type, string(f.Class), f.Name, f.Version, f.Path, f.VulnID}, "\x00")
}

// RebuildWorkload is a workload a request is made for: the images the cycle
// that made the request saw it run and the findings a rebuild is expected to
// remove from them. A finding is followed up in the workloads it is recorded
// for and in no other workload of the request.
type RebuildWorkload struct {
	Workload string `json:"workload"`
	// Entities are the entity keys of the images the workload ran, sorted;
	// EntitiesUnknown says they could not all be established.
	Entities        []string         `json:"entities,omitempty"`
	EntitiesUnknown bool             `json:"entities_unknown,omitempty"`
	Findings        []RebuildFinding `json:"findings,omitempty"`
}

// RebuildPair is one thing of one Dockerfile item a rebuild is requested for.
// A request covers pairs: the same pair of the same source commit is not
// requested again.
//
// A pair is of one of two kinds. With BaseDigest it is the item together with
// the manifest digest of the base its tag points at now, for one platform.
// With Package and Fixed it is the item together with an OS package of a
// running image and the version that fixes findings of it, which the update
// of every OS package in the Dockerfile is expected to install: a fixed
// version that comes out later is another pair.
type RebuildPair struct {
	Item       string `json:"item"`
	BaseDigest string `json:"base_digest,omitempty"`
	Package    string `json:"package,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

// upgrade reports whether the pair is of an OS package and its fixed version.
func (p RebuildPair) upgrade() bool { return p.Package != "" }

// valid reports whether the pair is complete and of exactly one kind.
func (p RebuildPair) valid() bool {
	if p.Item == "" {
		return false
	}
	if p.BaseDigest != "" {
		return p.Package == "" && p.Fixed == ""
	}
	return p.Package != "" && p.Fixed != ""
}

// RebuildUnit is one workflow of one repository on one branch, with what the
// rebuild part did for it this cycle.
type RebuildUnit struct {
	Key        string `json:"key"`
	Repository string `json:"repository"`
	Workflow   string `json:"workflow"`
	BaseBranch string `json:"base_branch"`
	// Items are the keys of the Dockerfile items of the plan the unit is
	// about; empty for a unit reported from its record alone. Workloads are
	// the workloads a request is made for, with their findings. A unit that
	// reports a request holds what that request was made for: of the items,
	// those the request has a pair of.
	Items     []string          `json:"items,omitempty"`
	Workloads []RebuildWorkload `json:"workloads,omitempty"`

	Status RebuildStatus `json:"status"`
	Reason Reason        `json:"reason,omitempty"`
	Detail string        `json:"detail,omitempty"`

	// RecordID names the request the status is taken from, RequestedAt when it
	// was made; both empty when no request stands behind the status. Request
	// is how far that request got.
	RecordID    string              `json:"record_id,omitempty"`
	RequestedAt *time.Time          `json:"requested_at,omitempty"`
	Request     RebuildRequestState `json:"request,omitempty"`
	// NoCache says the request asked the workflow to build without its cache.
	NoCache bool `json:"no_cache,omitempty"`
	// RunID and RunURL identify the run, when GitHub named it in its answer.
	RunID  int64  `json:"run_id,omitempty"`
	RunURL string `json:"run_url,omitempty"`
	// Run is what was last read of that run and FollowUp what the last cycle
	// that followed the request up found of the running images; each nil
	// while there is nothing of it. Progress is what the follow-up ended with,
	// for a notification to say; nil while it goes on.
	Run      *RebuildRun      `json:"run,omitempty"`
	FollowUp *RebuildFollowUp `json:"follow_up,omitempty"`
	Progress *RebuildProgress `json:"progress,omitempty"`
	// PlanCommit is the commit the Dockerfiles were read from.
	PlanCommit string `json:"plan_commit,omitempty"`
	// Pairs are what the unit's request is for.
	Pairs []RebuildPair `json:"pairs,omitempty"`
	// Covered says the request keeps the pairs from being requested again.
	Covered bool `json:"covered,omitempty"`
	// RecordOnly marks a unit that is not about an item of this plan: an
	// earlier request whose state changed and was not reported yet.
	RecordOnly bool `json:"record_only,omitempty"`

	// reported is the state of the request the unit reports (see
	// RebuildRecord.reportState).
	reported string
}

// HasItem reports whether the unit is about the Dockerfile item with key.
func (u RebuildUnit) HasItem(key string) bool { return containsString(u.Items, key) }

// RebuildProblem is a condition that keeps the rebuild part from making any
// request.
type RebuildProblem struct {
	Reason Reason `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

// RebuildUnitKey is the key of a unit: the repository in lower case, the
// workflow file and the branch. Units are listed in the order of their keys.
func RebuildUnitKey(repo, workflow, branch string) string {
	return strings.ToLower(repo) + ":" + workflow + "@" + branch
}

// RebuildRequestState is how far a request got.
type RebuildRequestState string

const (
	// RebuildRequestIntent: the request was about to be sent; nothing after
	// that was recorded.
	RebuildRequestIntent RebuildRequestState = "intent"
	// RebuildRequestAccepted: GitHub accepted it.
	RebuildRequestAccepted RebuildRequestState = "accepted"
	// RebuildRequestUnknown: it went out and no answer says what became of it.
	RebuildRequestUnknown RebuildRequestState = "unknown"
	// RebuildRequestRefused: GitHub refused it.
	RebuildRequestRefused RebuildRequestState = "refused"
)

// RebuildEvent is one step of a request: the intent to send it, the answer,
// a change in how far its run got, and the end of its follow-up.
type RebuildEvent struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"` // intent, result, run or closed
	Outcome string    `json:"outcome,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

// maxRebuildEvents is how many steps one record keeps; the oldest after the
// intent and the answer go first.
const maxRebuildEvents = 16

// RebuildRecord is one request to start a workflow. It never holds a token.
type RebuildRecord struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Workflow   string `json:"workflow"`
	BaseBranch string `json:"base_branch"`
	// PlanCommit is the commit the Dockerfiles of the plan were read from, and
	// the head of the branch when the request was made; it is part of what
	// the record covers.
	PlanCommit string `json:"plan_commit"`
	// Pairs are what the request was made for. Covered says they are not to be
	// requested again for PlanCommit.
	Pairs   []RebuildPair `json:"pairs"`
	Covered bool          `json:"covered"`
	// NoCache says the request carried the input that asks the workflow to
	// build without its cache.
	NoCache bool `json:"no_cache,omitempty"`

	RequestedAt time.Time `json:"requested_at"`

	Request RebuildRequestState `json:"request"`
	// Reason and Detail say why a request was refused or its outcome is not
	// known.
	Reason Reason `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`

	// RunID and RunURL are the run GitHub named in its answer, when it named
	// one.
	RunID  int64  `json:"run_id,omitempty"`
	RunURL string `json:"run_url,omitempty"`

	Workloads []RebuildWorkload `json:"workloads,omitempty"`
	// Run is what was last read of the run GitHub named, and FollowUp what the
	// last cycle that followed the request up found of the images the
	// workloads run; nil until a later cycle looked.
	Run       *RebuildRun      `json:"run,omitempty"`
	FollowUp  *RebuildFollowUp `json:"follow_up,omitempty"`
	Events    []RebuildEvent   `json:"events,omitempty"`
	UpdatedAt time.Time        `json:"updated_at"`
	// Reported is the state of the record that was last delivered in a
	// notification (see reportState).
	Reported string `json:"reported,omitempty"`
}

// sameUnit reports whether the record is a request of the unit.
func (r RebuildRecord) sameUnit(repo, workflow, branch string) bool {
	return strings.EqualFold(r.Repository, repo) && r.Workflow == workflow && r.BaseBranch == branch
}

func (r RebuildRecord) unitKey() string {
	return RebuildUnitKey(r.Repository, r.Workflow, r.BaseBranch)
}

// reportState is what a notification says of the record; a record whose
// reportState differs from Reported has news. It starts with the state of the
// request and its reason. How the run ended and what the images showed follow
// once there is something of them to say; a run that is still going and
// images that are still to be looked at say nothing.
func (r RebuildRecord) reportState() string {
	s := string(r.Request) + "|" + string(r.Reason)
	run, progress := r.Run.ended(), r.progress().state()
	if run == "" && progress == "" {
		return s
	}
	return s + "|" + string(run) + "|" + progress
}

// reportedRequest reads the state of the request and its reason from what was
// noted of a notification (see reportState).
func reportedRequest(reported string) (RebuildRequestState, Reason) {
	parts := strings.SplitN(reported, "|", 3)
	if len(parts) < 2 {
		return RebuildRequestState(parts[0]), ""
	}
	return RebuildRequestState(parts[0]), Reason(parts[1])
}

// addEvent appends a step, dropping the oldest ones after the first two when
// the record is full.
func (r *RebuildRecord) addEvent(at time.Time, kind, outcome, detail string) {
	r.Events = append(r.Events, RebuildEvent{At: at, Kind: kind, Outcome: outcome, Detail: clipDetail(detail)})
	if n := len(r.Events); n > maxRebuildEvents {
		kept := append([]RebuildEvent(nil), r.Events[:2]...)
		r.Events = append(kept, r.Events[n-(maxRebuildEvents-2):]...)
	}
	r.UpdatedAt = at
}

// maxRebuildDetail caps the text kept of an answer.
const maxRebuildDetail = 300

func clipDetail(s string) string {
	if r := []rune(s); len(r) > maxRebuildDetail {
		return string(r[:maxRebuildDetail]) + "..."
	}
	return s
}

// status maps the record to what a unit reports of it.
func (r RebuildRecord) status() (RebuildStatus, Reason) {
	switch r.Request {
	case RebuildRequestRefused:
		return RebuildRefused, r.Reason
	case RebuildRequestAccepted:
		return RebuildTriggered, ""
	}
	// A request no answer came to, or of which only the intent is left.
	return RebuildUnknown, ReasonRebuildOutcomeUnknown
}

// fill copies what the record says of its request into the unit.
func (u *RebuildUnit) fill(r RebuildRecord) {
	u.Status, u.Reason = r.status()
	u.Detail = r.Detail
	u.RecordID = r.ID
	at := r.RequestedAt
	u.RequestedAt = &at
	u.Request = r.Request
	u.NoCache = r.NoCache
	u.RunID, u.RunURL = r.RunID, r.RunURL
	u.Run, u.FollowUp, u.Progress = r.Run, r.FollowUp, r.progress()
	u.PlanCommit = r.PlanCommit
	u.Covered = r.Covered
	u.reported = r.reportState()
}

// describe makes a unit that reports an earlier request say what that request
// was made for, in place of what the cycle's plan gives a reason for: the
// request's workloads with their findings, its pairs, and of the plan's items
// those it has a pair of. Earlier requests can stand for a unit together, each
// for a part of it, and what became of one says nothing of the findings
// another was made for.
func (u *RebuildUnit) describe(r RebuildRecord) {
	u.Workloads = r.Workloads
	u.Pairs = append([]RebuildPair(nil), r.Pairs...)
	var items []string
	for _, k := range u.Items {
		for _, p := range r.Pairs {
			if p.Item == k {
				items = append(items, k)
				break
			}
		}
	}
	u.Items = items
}

func sortPairs(ps []RebuildPair) {
	sort.Slice(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		switch {
		case a.Item != b.Item:
			return a.Item < b.Item
		case a.BaseDigest != b.BaseDigest:
			return a.BaseDigest < b.BaseDigest
		case a.Package != b.Package:
			return a.Package < b.Package
		}
		return a.Fixed < b.Fixed
	})
}
