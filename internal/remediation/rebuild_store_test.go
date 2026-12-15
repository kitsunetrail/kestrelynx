package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/registry"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func rbRecord(id string, at time.Time, covered bool) RebuildRecord {
	r := RebuildRecord{
		ID: id, Repository: "ex/app", Workflow: "build.yml", BaseBranch: "main", PlanCommit: rbCommit,
		Pairs: []RebuildPair{rbPair("df1", '1')}, Covered: covered, RequestedAt: at, Request: RebuildRequestAccepted,
	}
	if !covered {
		r.Request, r.Reason = RebuildRequestRefused, ReasonRebuildForbidden
	}
	return r
}

func TestRebuildStore_RoundTrip(t *testing.T) {
	s := RebuildStore{Dir: filepath.Join(t.TempDir(), "state")}
	if _, found, err := s.Load(); found || err != nil {
		t.Fatalf("no file: found %v, err %v", found, err)
	}
	unlock, err := s.Lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lock(); !errors.Is(err, ErrRebuildStoreLocked) {
		t.Errorf("second lock: %v", err)
	}
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	f := RebuildStoreFile{}
	r := rbRecord(f.newID(), at, true)
	r.RunID, r.RunURL = 42, "https://github.com/ex/app/actions/runs/42"
	r.addEvent(at, "intent", "", "")
	f.Records = append(f.Records, r)
	if err := s.Save(f); err != nil {
		t.Fatal(err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.Load()
	if err != nil || !found || got.Version != RebuildStoreVersion || got.NextID != 1 || len(got.Records) != 1 {
		t.Fatalf("loaded %+v, found %v, err %v", got, found, err)
	}
	if g := got.Records[0]; g.ID != "rb-1" || g.RunID != 42 || !g.RequestedAt.Equal(at) || len(g.Events) != 1 || !g.Covered {
		t.Errorf("record %+v", g)
	}
	if got.newID() != "rb-2" {
		t.Error("the numbering does not continue")
	}
	// A file whose counter is behind its records still numbers a new one apart.
	got.NextID = 0
	if id := got.newID(); id != "rb-2" {
		t.Errorf("the number %s is taken", id)
	}
	// An empty record list is written as a list.
	if err := s.Save(RebuildStoreFile{}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(s.Dir, "rebuilds.json"))
	if !strings.Contains(string(data), `"records": []`) {
		t.Errorf("file %s", data)
	}
}

func TestRebuildStore_UnusableFilesAreNeitherReadNorReplaced(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC).Format(time.RFC3339)
	rec := func(fields string) string {
		return `{"version":1,"records":[{` + fields + `}]}`
	}
	full := `"id":"rb-1","repository":"ex/app","workflow":"build.yml","base_branch":"main","plan_commit":"` + rbCommit + `","pairs":[{"item":"df1","base_digest":"sha256:11"}],"covered":true,"request":"accepted","requested_at":"` + at + `"`
	refused := strings.Replace(strings.Replace(full, `"accepted"`, `"refused"`, 1), `"covered":true,`, "", 1)
	for name, content := range map[string]string{
		"not JSON":                "{",
		"another version":         `{"version":2,"records":[]}`,
		"no version":              `{"records":[]}`,
		"record without an ID":    rec(strings.Replace(full, `"id":"rb-1",`, "", 1)),
		"record without a unit":   rec(strings.Replace(full, `"workflow":"build.yml",`, "", 1)),
		"record without commit":   rec(strings.Replace(full, `"plan_commit":"`+rbCommit+`",`, "", 1)),
		"unknown request state":   rec(strings.Replace(full, `"accepted"`, `"sent"`, 1)),
		"record without a time":   rec(strings.Replace(full, `,"requested_at":"`+at+`"`, "", 1)),
		"two records of one ID":   `{"version":1,"records":[{` + full + `},{` + full + `}]}`,
		"negative record number":  `{"version":1,"records":[],"next_id":-1}`,
		"no record list":          `{"version":1}`,
		"null record list":        `{"version":1,"records":null}`,
		"record without pairs":    rec(strings.Replace(full, `"pairs":[{"item":"df1","base_digest":"sha256:11"}],`, "", 1)),
		"pair without a base":     rec(strings.Replace(full, `,"base_digest":"sha256:11"`, "", 1)),
		"pair without an item":    rec(strings.Replace(full, `"item":"df1",`, "", 1)),
		"accepted, for nothing":   rec(strings.Replace(full, `"covered":true,`, "", 1)),
		"refused, for its pairs":  rec(strings.Replace(refused, `"request"`, `"covered":true,"request"`, 1)),
		"unanswered, dropped":     rec(strings.Replace(strings.Replace(full, `"accepted"`, `"unknown"`, 1), `"covered":true,`, "", 1)),
		"refused, naming a run":   rec(strings.Replace(refused, `"request"`, `"run_id":5,"request"`, 1)),
		"unanswered, with a run":  rec(strings.Replace(strings.Replace(full, `"accepted"`, `"unknown"`, 1), `"request"`, `"run_id":5,"request"`, 1)),
		"an address, no run":      rec(strings.Replace(full, `"request"`, `"run_url":"https://github.com/ex/app/actions/runs/5","request"`, 1)),
		"accepted, with a reason": rec(strings.Replace(full, `"request"`, `"reason":"rebuild_outcome_unknown","request"`, 1)),
		"negative run number":     rec(strings.Replace(full, `"request"`, `"run_id":-3,"request"`, 1)),
	} {
		s := RebuildStore{Dir: t.TempDir()}
		path := filepath.Join(s.Dir, "rebuilds.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, found, err := s.Load(); err == nil || found {
			t.Errorf("%s: loaded (found %v)", name, found)
		}
		if err := s.Save(RebuildStoreFile{}); err == nil {
			t.Errorf("%s: replaced", name)
		}
		if got, _ := os.ReadFile(path); string(got) != content {
			t.Errorf("%s: the file changed", name)
		}
	}
	// The complete records are readable.
	for name, content := range map[string]string{
		"accepted": rec(full), "refused": rec(refused),
		"accepted, naming its run": rec(strings.Replace(full, `"request"`, `"run_id":5,"request"`, 1)),
		"no answer":                rec(strings.Replace(full, `"accepted"`, `"unknown"`, 1)),
		"only the intent":          rec(strings.Replace(full, `"accepted"`, `"intent"`, 1)),
		"no records":               `{"version":1,"records":[]}`,
	} {
		s := RebuildStore{Dir: t.TempDir()}
		if err := os.WriteFile(filepath.Join(s.Dir, "rebuilds.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, found, err := s.Load(); err != nil || !found {
			t.Errorf("%s: found %v, err %v", name, found, err)
		}
	}
	if _, _, err := (RebuildStore{Dir: t.TempDir()}).Load(); err != nil {
		t.Errorf("empty directory: %v", err)
	}
	if err := (RebuildStore{}).Save(RebuildStoreFile{}); err == nil {
		t.Error("saved without a directory")
	}
	if _, err := (RebuildStore{}).Lock(); err == nil {
		t.Error("locked without a directory")
	}
}

// Twenty requests are kept of a unit. The ones that stand for nothing go
// first, so a request GitHub keeps refusing does not push out the ones that
// keep a build from being requested twice.
func TestRebuildStoreFile_Trim(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var f RebuildStoreFile
	for i := 0; i < 15; i++ {
		f.Records = append(f.Records, rbRecord(f.newID(), at.Add(time.Duration(i)*time.Hour), true))
	}
	for i := 0; i < 15; i++ {
		f.Records = append(f.Records, rbRecord(f.newID(), at.Add(time.Duration(100+i)*time.Hour), false))
	}
	other := rbRecord(f.newID(), at.Add(-time.Hour), false)
	other.Workflow = "other.yml"
	f.Records = append(f.Records, other)

	f.trim("")
	covered, refused, others := 0, 0, 0
	for _, r := range f.Records {
		switch {
		case r.Workflow == "other.yml":
			others++
		case r.Covered:
			covered++
		default:
			refused++
			if r.RequestedAt.Before(at.Add(110 * time.Hour)) {
				t.Errorf("an older refused request %s was kept", r.ID)
			}
		}
	}
	if covered != 15 || refused != 5 || others != 1 {
		t.Errorf("%d covering, %d refused, %d of the other unit", covered, refused, others)
	}
	for i := 1; i < len(f.Records); i++ {
		if f.Records[i-1].Workflow == f.Records[i].Workflow && f.Records[i].RequestedAt.Before(f.Records[i-1].RequestedAt) {
			t.Errorf("the order of the records changed at %d", i)
		}
	}

	// With only covering requests the oldest go.
	f = RebuildStoreFile{}
	for i := 0; i < 23; i++ {
		f.Records = append(f.Records, rbRecord(f.newID(), at.Add(time.Duration(i)*time.Hour), true))
	}
	f.trim("")
	if len(f.Records) != maxRebuildRecordsPerUnit || f.Records[0].ID != "rb-4" || f.Records[19].ID != "rb-23" {
		t.Errorf("%d records from %s to %s", len(f.Records), f.Records[0].ID, f.Records[len(f.Records)-1].ID)
	}

	// The times play no part: a request written after the clock was set back
	// is the newest one all the same, and the one about to be sent stays even
	// when it is the only one that stands for nothing yet.
	f = RebuildStoreFile{}
	for i := 0; i < maxRebuildRecordsPerUnit; i++ {
		f.Records = append(f.Records, rbRecord(f.newID(), at.Add(time.Duration(i)*time.Hour), true))
	}
	early := rbRecord(f.newID(), at.Add(-24*time.Hour), true)
	f.Records = append(f.Records, early)
	f.trim("")
	if len(f.Records) != maxRebuildRecordsPerUnit || f.Records[0].ID != "rb-2" || f.index(early.ID) < 0 {
		t.Errorf("after the clock was set back: %d records from %s, the new one at %d", len(f.Records), f.Records[0].ID, f.index(early.ID))
	}
	last := rbRecord(f.newID(), at.Add(-48*time.Hour), false)
	f.Records = append(f.Records, last)
	f.trim(last.ID)
	if len(f.Records) != maxRebuildRecordsPerUnit || f.Records[0].ID != "rb-3" || f.index(last.ID) < 0 {
		t.Errorf("the kept request: %d records from %s, kept at %d", len(f.Records), f.Records[0].ID, f.index(last.ID))
	}
}

func TestRebuildRecord_Events(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	r := rbRecord("rb-1", at, true)
	r.addEvent(at, "intent", "", "")
	r.addEvent(at, "result", "unknown", strings.Repeat("x", 1000))
	for i := 0; i < 40; i++ {
		r.addEvent(at.Add(time.Duration(i)*time.Minute), "result", "unknown", fmt.Sprint(i))
	}
	if len(r.Events) != maxRebuildEvents || r.Events[0].Kind != "intent" || r.Events[1].Kind != "result" || r.Events[len(r.Events)-1].Detail != "39" {
		t.Errorf("%d events: %+v", len(r.Events), r.Events)
	}
	if n := len([]rune(r.Events[1].Detail)); n > maxRebuildDetail+3 {
		t.Errorf("detail of %d characters", n)
	}
	if !r.UpdatedAt.Equal(at.Add(39 * time.Minute)) {
		t.Errorf("updated at %s", r.UpdatedAt)
	}
}

func TestRebuildRecord_Status(t *testing.T) {
	for name, tc := range map[string]struct {
		rec    RebuildRecord
		status RebuildStatus
		reason Reason
	}{
		"accepted":        {RebuildRecord{Request: RebuildRequestAccepted}, RebuildTriggered, ""},
		"refused":         {RebuildRecord{Request: RebuildRequestRefused, Reason: ReasonRebuildForbidden}, RebuildRefused, ReasonRebuildForbidden},
		"no answer":       {RebuildRecord{Request: RebuildRequestUnknown, Reason: ReasonRebuildOutcomeUnknown}, RebuildUnknown, ReasonRebuildOutcomeUnknown},
		"only the intent": {RebuildRecord{Request: RebuildRequestIntent}, RebuildUnknown, ReasonRebuildOutcomeUnknown},
	} {
		if st, rs := tc.rec.status(); st != tc.status || rs != tc.reason {
			t.Errorf("%s: %s/%s, want %s/%s", name, st, rs, tc.status, tc.reason)
		}
	}
}

// originsOf plans the inputs and returns the plan with where the planner says
// each image was built.
func originsOf(t *testing.T, e *dfEnv, composes []ComposeMapping, inputs ...ImageInput) (Plan, map[string]ImageOrigin) {
	t.Helper()
	p, err := NewPlanner(Config{
		Registry: e.reg, Scanner: e.scn, Prepared: prepared, Limits: bigLimits, Budget: registry.NewBudget(100),
		GitHub: e.gh, Composes: composes,
		Now: func() time.Time { return time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := p.Plan(context.Background(), inputs)
	return plan, p.ImageOrigins(context.Background(), plan)
}

func TestImageOrigins(t *testing.T) {
	cm := func(service string) ComposeMapping {
		return ComposeMapping{Workload: "compose/p/" + service, Project: "p", Service: service, Repository: "ex/app", BaseBranch: "main", Path: "compose.yml", ComposeService: service}
	}
	key := func(in ImageInput) string { return in.Scan.Subject.Ref + "|" + entityString(in.Scan.Subject.Key) }
	const file = buildCompose + "  extendsonly:\n    extends:\n      service: pulled\n"

	for name, tc := range map[string]struct {
		in       ImageInput
		composes []ComposeMapping
		setup    func(e *dfEnv)
		want     ImageOrigin
	}{
		"pulled from another registry": {
			localBuildInput("ghcr.io/ex/app:1.2.3", containerdDigests("ghcr.io/ex/app"), "p", "app"), nil, nil, ImageFromRegistry,
		},
		"pulled under a namespace of Docker Hub": {
			localBuildInput("myteam/app:1.2.3", containerdDigests("myteam/app"), "p", "app"), nil, nil, ImageFromRegistry,
		},
		"the Compose labels and the name Compose gives a build": {
			withLabels(localBuildInput("p-web", containerdDigests("p-web"), "p", "web"), "p", "web"), nil, nil, ImageFromHost,
		},
		"no registry digest and no registry in the name": {
			localBuildInput("whatever", nil, "p", "s"), nil, nil, ImageFromHost,
		},
		"a registry in the name and no registry digest": {
			localBuildInput("ghcr.io/ex/app:1.2.3", nil, "p", "app"), nil, nil, ImageFromUnknown,
		},
		"a registry in the name, no registry digest, the registry holds the tag": {
			localBuildInput("ghcr.io/ex/app:1.2.3", nil, "p", "app"), nil,
			func(e *dfEnv) {
				e.reg.tags["ghcr.io/ex/app"] = registry.TagList{Tags: []string{"1.2.3", "1.2.4"}, Pages: 1}
			}, ImageFromUnknown,
		},
		"scanned in a registry": {
			func() ImageInput {
				in := localBuildInput("ghcr.io/ex/app:1.2.3", nil, "p", "app")
				in.Target.Source, in.Scan.Source = scanner.SourceRemote, scanner.SourceRemote
				return in
			}(), nil, nil, ImageFromRegistry,
		},
		"a Compose service with a build section": {
			localBuildInput("ghcr.io/example/both:1.2.3", containerdDigests("ghcr.io/example/both"), "p", "both"), []ComposeMapping{cm("both")},
			func(e *dfEnv) { e.gh.put("ex/app", ".", "compose.yml", buildCompose) }, ImageFromHost,
		},
		"a Compose service without a build section": {
			localBuildInput("ghcr.io/ex/pulled:1.2.3", containerdDigests("ghcr.io/ex/pulled"), "p", "pulled"), []ComposeMapping{cm("pulled")},
			func(e *dfEnv) { e.gh.put("ex/app", ".", "compose.yml", buildCompose) }, ImageFromRegistry,
		},
		"a Compose service that cannot be judged": {
			localBuildInput("ghcr.io/ex/pulled:1.2.3", containerdDigests("ghcr.io/ex/pulled"), "p", "extendsonly"), []ComposeMapping{cm("extendsonly")},
			func(e *dfEnv) { e.gh.put("ex/app", ".", "compose.yml", file) }, ImageFromUnknown,
		},
		"a Compose file that cannot be read": {
			localBuildInput("ghcr.io/ex/pulled:1.2.3", containerdDigests("ghcr.io/ex/pulled"), "p", "pulled"), []ComposeMapping{cm("pulled")},
			nil, ImageFromUnknown,
		},
		"an official name the registry answered for": {
			localBuildInput("nginx:1.25.3", containerdDigests("nginx"), "p", "web"), nil,
			func(e *dfEnv) {
				e.reg.tags["nginx"] = registry.TagList{Tags: []string{"1.25.3"}, Pages: 1}
			}, ImageFromRegistry,
		},
		"an official name Docker Hub refuses anonymously": {
			localBuildInput("kl-web:1.2.3", containerdDigests("kl-web"), "p", "web"), nil,
			func(e *dfEnv) {
				e.reg.tagErr["kl-web"] = &registry.AnonymousDeniedError{Host: "registry-1.docker.io", Path: "library/kl-web"}
			}, ImageFromHost,
		},
		"an official name the registry did not answer for": {
			localBuildInput("kl-web:1.2.3", containerdDigests("kl-web"), "p", "web"), nil,
			func(e *dfEnv) { e.reg.tagErr["kl-web"] = errors.New("registry: timeout") }, ImageFromUnknown,
		},
		"a scan that failed": {
			func() ImageInput {
				in := localBuildInput("ghcr.io/ex/app:1.2.3", containerdDigests("ghcr.io/ex/app"), "p", "app")
				in.Scan.Err = errors.New("scan failed")
				return in
			}(), nil, nil, ImageFromUnknown,
		},
	} {
		e := newDFEnv()
		if tc.setup != nil {
			tc.setup(e)
		}
		_, origins := originsOf(t, e, tc.composes, tc.in)
		if got := origins[key(tc.in)]; got != tc.want {
			t.Errorf("%s: %q, want %q (%v)", name, got, tc.want, origins)
		}
	}
}

// An image with nothing to fix has no plan item; it is asked the same
// question, without a request to a registry.
func TestImageOrigins_ImageWithoutFindings(t *testing.T) {
	clean := func(ref string, digests []string, service string) ImageInput {
		in := input(ref, 'a', prepared)
		in.Scan.RegistryDigests = digests
		in.Services = []ServiceRef{{Project: "p", Service: service}}
		return in
	}
	e := newDFEnv()
	pulled := clean("ghcr.io/ex/app:1.2.3", containerdDigests("ghcr.io/ex/app"), "app")
	built := clean("whatever", nil, "s")
	built.Scan.Subject.Key, built.Scan.ScannedKey = configKey('b'), configKey('b')
	official := clean("nginx:1.25.3", containerdDigests("nginx"), "web")
	official.Scan.Subject.Key, official.Scan.ScannedKey = configKey('c'), configKey('c')
	plan, origins := originsOf(t, e, nil, pulled, built, official)
	if len(plan.Items) != 0 {
		t.Fatalf("plan items %+v", plan.Items)
	}
	if e.reg.listCalls != 0 || len(e.reg.resolveCnt) != 0 {
		t.Errorf("the registry was contacted")
	}
	key := func(in ImageInput) string { return in.Scan.Subject.Ref + "|" + entityString(in.Scan.Subject.Key) }
	if origins[key(pulled)] != ImageFromRegistry || origins[key(built)] != ImageFromHost || origins[key(official)] != ImageFromUnknown {
		t.Errorf("origins %v", origins)
	}
}

func TestImageOrigins_WithoutAPlan(t *testing.T) {
	e := newDFEnv()
	p, err := NewPlanner(Config{Registry: e.reg, Scanner: e.scn, Prepared: prepared, Limits: bigLimits})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.ImageOrigins(context.Background(), Plan{}); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// storeFollowRecord is an accepted request with a run, a read of the run and
// a follow-up, as the stage leaves it.
func storeFollowRecord(at time.Time) RebuildRecord {
	r := rbRecord("rb-1", at, true)
	r.RunID, r.RunURL = 42, "https://github.com/ex/app/actions/runs/42"
	f := func(v, n string) RebuildFinding { return RebuildFinding{VulnID: v, Name: n, Version: "1"} }
	ent := func(c byte) []string { return []string{"config:sha256:" + hex64(c)} }
	r.Workloads = []RebuildWorkload{
		{Workload: "compose/p/app", Entities: ent('a'), Findings: []RebuildFinding{f("CVE-A", "libc")}},
		{Workload: "compose/p/worker", Entities: ent('b'), Findings: []RebuildFinding{f("CVE-B", "zlib")}},
		{Workload: "compose/p/web", Entities: ent('e'), Findings: []RebuildFinding{f("CVE-C", "curl")}},
	}
	r.Run = &RebuildRun{State: RebuildRunSuccess, Conclusion: "success", HeadBranch: "main", HeadSHA: strings.Repeat("a", 40),
		Path: ".github/workflows/build.yml", Actor: "octo", Attempt: 2, CheckedAt: at.Add(time.Hour)}
	// The images of the workloads were all looked at and the request closed:
	// the app was replaced and its finding is gone, the worker still runs its
	// image, and the web workload was replaced by images that cannot show
	// whether its finding is gone.
	closedAt := at.Add(2 * time.Hour)
	r.FollowUp = &RebuildFollowUp{
		CheckedAt: closedAt, Closed: RebuildClosedExpired, ClosedAt: &closedAt,
		Workloads: []RebuildWorkloadCheck{
			{Workload: "compose/p/app", Images: RebuildImagesReplaced, Entities: ent('c'), Gone: []RebuildFinding{f("CVE-A", "libc")}},
			{Workload: "compose/p/worker", Images: RebuildImagesSame, Entities: ent('b')},
			{Workload: "compose/p/web", Images: RebuildImagesReplaced, Entities: ent('f'), Unverified: []RebuildFinding{f("CVE-C", "curl")}},
		},
	}
	return r
}

// The run and the follow-up of a record are kept as they are, and a record
// that holds what it cannot have is refused when it is read and when it is
// saved.
func TestRebuildStore_RunAndFollowUp(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	s := RebuildStore{Dir: t.TempDir()}
	want := storeFollowRecord(at)
	if err := s.Save(RebuildStoreFile{Records: []RebuildRecord{want}, NextID: 1}); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.Load()
	if err != nil || !found || len(got.Records) != 1 {
		t.Fatalf("loaded %+v, found %v, err %v", got, found, err)
	}
	if !reflect.DeepEqual(got.Records[0].Run, want.Run) || !reflect.DeepEqual(got.Records[0].FollowUp, want.FollowUp) {
		t.Errorf("run %+v, follow-up %+v\nwant %+v, %+v", got.Records[0].Run, got.Records[0].FollowUp, want.Run, want.FollowUp)
	}

	// A follow-up is also fine on a request no answer came to, and any state of
	// a run and any value of images and of closing is.
	for _, st := range []RebuildRunState{RebuildRunRunning, RebuildRunSuccess, RebuildRunFailure, RebuildRunCancelled, RebuildRunUnknown} {
		r := storeFollowRecord(at)
		r.Run.State = st
		if err := (RebuildStoreFile{Version: 1, Records: []RebuildRecord{r}}).validate(); err != nil {
			t.Errorf("run state %q: %v", st, err)
		}
	}
	for _, im := range []RebuildImages{RebuildImagesSame, RebuildImagesReplacing, RebuildImagesReplaced, RebuildImagesAbsent, RebuildImagesUnscanned, RebuildImagesUntracked} {
		r := storeFollowRecord(at)
		r.FollowUp.Workloads[0].Images = im
		if err := (RebuildStoreFile{Version: 1, Records: []RebuildRecord{r}}).validate(); err != nil {
			t.Errorf("images %q: %v", im, err)
		}
	}
	for _, cl := range []RebuildClosed{"", RebuildClosedResolved, RebuildClosedRemaining, RebuildClosedSuperseded, RebuildClosedExpired, RebuildClosedUntracked} {
		r := storeFollowRecord(at)
		r.FollowUp.Closed = cl
		if err := (RebuildStoreFile{Version: 1, Records: []RebuildRecord{r}}).validate(); err != nil {
			t.Errorf("closed %q: %v", cl, err)
		}
	}
	unknown := storeFollowRecord(at)
	unknown.Request, unknown.Reason, unknown.RunID, unknown.RunURL, unknown.Run = RebuildRequestUnknown, ReasonRebuildOutcomeUnknown, 0, "", nil
	if err := (RebuildStoreFile{Version: 1, Records: []RebuildRecord{unknown}}).validate(); err != nil {
		t.Errorf("a follow-up of a request no answer came to: %v", err)
	}

	for name, mod := range map[string]func(r *RebuildRecord){
		"a run without a run ID": func(r *RebuildRecord) { r.RunID, r.RunURL = 0, "" },
		"an unknown run state":   func(r *RebuildRecord) { r.Run.State = "exploded" },
		"an empty run state":     func(r *RebuildRecord) { r.Run.State = "" },
		"a follow-up of a refused request": func(r *RebuildRecord) {
			r.Request, r.Covered, r.Reason, r.RunID, r.RunURL, r.Run = RebuildRequestRefused, false, ReasonRebuildForbidden, 0, "", nil
		},
		"a follow-up of an intent": func(r *RebuildRecord) {
			r.Request, r.RunID, r.RunURL, r.Run = RebuildRequestIntent, 0, "", nil
		},
		"an unknown closed value":           func(r *RebuildRecord) { r.FollowUp.Closed = "abandoned" },
		"a workload without a name":         func(r *RebuildRecord) { r.FollowUp.Workloads[0].Workload = "" },
		"a workload with an unknown images": func(r *RebuildRecord) { r.FollowUp.Workloads[0].Images = "mixed" },
		"a workload without images":         func(r *RebuildRecord) { r.FollowUp.Workloads[0].Images = "" },
	} {
		r := storeFollowRecord(at)
		mod(&r)
		file := RebuildStoreFile{Version: RebuildStoreVersion, Records: []RebuildRecord{r}, NextID: 1}

		// It is not saved ...
		store := RebuildStore{Dir: t.TempDir()}
		if err := store.Save(file); err == nil {
			t.Errorf("%s: saved", name)
		}
		if _, found, _ := store.Load(); found {
			t.Errorf("%s: a file was written", name)
		}
		// ... and it is not read.
		data, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(store.Dir, "rebuilds.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.Load(); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestRebuildStoreFile_ValidatesPairs(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		pair RebuildPair
		ok   bool
	}{
		"item and base digest":               {RebuildPair{Item: "df1", BaseDigest: rbBaseDigest('1')}, true},
		"item, package and fixed version":    {RebuildPair{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}, true},
		"item only":                          {RebuildPair{Item: "df1"}, false},
		"package without a fixed version":    {RebuildPair{Item: "df1", Package: "musl"}, false},
		"fixed version without a package":    {RebuildPair{Item: "df1", Fixed: "1.2.4-r1"}, false},
		"base digest with a package":         {RebuildPair{Item: "df1", BaseDigest: rbBaseDigest('1'), Package: "musl"}, false},
		"base digest with a fixed version":   {RebuildPair{Item: "df1", BaseDigest: rbBaseDigest('1'), Fixed: "1.2.4-r1"}, false},
		"base digest with package and fixed": {RebuildPair{Item: "df1", BaseDigest: rbBaseDigest('1'), Package: "musl", Fixed: "1.2.4-r1"}, false},
		"no item, with a base digest":        {RebuildPair{BaseDigest: rbBaseDigest('1')}, false},
		"no item, with a package":            {RebuildPair{Package: "musl", Fixed: "1.2.4-r1"}, false},
		"nothing":                            {RebuildPair{}, false},
	} {
		r := rbRecord("rb-1", at, true)
		r.Pairs = []RebuildPair{tc.pair}
		err := (RebuildStoreFile{Version: 1, Records: []RebuildRecord{r}}).validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: validate returned %v", name, err)
		}
	}
	// One incomplete pair among complete ones fails the file.
	r := rbRecord("rb-1", at, true)
	r.Pairs = []RebuildPair{rbPair("df1", '1'), {Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}, {Item: "df1", Package: "musl"}}
	if err := (RebuildStoreFile{Version: 1, Records: []RebuildRecord{r}}).validate(); err == nil {
		t.Error("a record with an incomplete pair is accepted")
	}
}

// A file with a request for an OS package's fixed version, made with the input
// that turns the build cache off, is read back as it was written.
func TestRebuildStore_UpgradePairAndNoCacheRoundTrip(t *testing.T) {
	s := RebuildStore{Dir: filepath.Join(t.TempDir(), "state")}
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	r := rbRecord("rb-1", at, true)
	r.Pairs = []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}, rbPair("df1", '1')}
	r.NoCache = true
	r.RunID = 42
	f := RebuildStoreFile{Records: []RebuildRecord{r}}
	if err := s.Save(f); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.Load()
	if err != nil || !found || len(got.Records) != 1 {
		t.Fatalf("loaded %+v, found %v, err %v", got, found, err)
	}
	if !reflect.DeepEqual(got.Records[0], r) {
		t.Errorf("read back\n%+v\nwritten\n%+v", got.Records[0], r)
	}
	// The pair of a package carries no base digest in the file, and a record
	// made without the input has no such key.
	data, _ := os.ReadFile(filepath.Join(s.Dir, "rebuilds.json"))
	if !strings.Contains(string(data), `"no_cache": true`) || !strings.Contains(string(data), `"package": "musl"`) || !strings.Contains(string(data), `"fixed": "1.2.4-r1"`) {
		t.Errorf("file %s", data)
	}
	r.NoCache = false
	if err := s.Save(RebuildStoreFile{Records: []RebuildRecord{r}}); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(s.Dir, "rebuilds.json"))
	if strings.Contains(string(data), "no_cache") {
		t.Errorf("file %s", data)
	}
}
