package remediation

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// publicTestMarker is a marker with everything a private repository's one
// holds, and keys that are consistent with each other for a public one.
func publicTestMarker(kind string) PRMarker {
	changes := []FileChange{{Path: "compose.yml", Mode: "100644", BlobSHA: hex40('2')}}
	m := PRMarker{
		V: markerV, Kind: kind, RepoID: testRepoID, BaseBranch: "main", Path: "compose.yml",
		Locations: []string{"services.web.image"}, CurrentRef: "nginx:1.25.3",
		CandidateTag: "1.25.4", CandidateDigest: topDigest('1'),
		BaseSHA: hex40('3'), HeadSHA: hex40('4'), InputBlobSHA: hex40('5'), Changes: changes,
		FixTargets: []FixTarget{{Location: "services.web.image", VulnID: "CVE-1", Package: pkgCoord("p")}},
		Affected:   []string{"deployment/shop/web/app"},
		Lang:       &LangRecord{Manager: "npm"},
		Removal:    &RemovalRecord{Remove: []string{"curl"}},
	}
	if kind == prKindLanguage || kind == prKindRemoval {
		m.CandidateTag, m.CandidateDigest = "", ""
	}
	m.TargetKey = strings.Repeat("b", 64)
	m.UpdateKey = strings.Repeat("c", 64)
	m.AttemptKey = AttemptKey(m.UpdateKey, m.BaseSHA, m.InputBlobSHA, m.Changes)
	return m
}

func TestPublicMarkerLeavesTheMarkerAlone(t *testing.T) {
	m := publicTestMarker("")
	before := publicTestMarker("")
	p := m.forPublic()
	p.Changes[0].Path = "other"
	if !reflect.DeepEqual(m, before) {
		t.Errorf("the marker changed: %+v", m)
	}
}

func TestPublicMarkerRoundTrip(t *testing.T) {
	for _, kind := range []string{"", prKindDockerfile, prKindKubernetes, prKindKustomize, prKindHelm, prKindLanguage, prKindRemoval} {
		m := publicTestMarker(kind)
		got, err := parsePRMarker("text\n" + encodeMarker(m.forPublic()))
		if err != nil {
			t.Errorf("%q: %v", kind, err)
			continue
		}
		if err := got.verify(testRepoID); err != nil {
			t.Errorf("%q: %v", kind, err)
		}
		if !got.Public || got.Kind != kind || got.UpdateKey != m.UpdateKey || got.AttemptKey != m.AttemptKey || len(got.Locations) != 0 || got.Lang != nil || got.Removal != nil {
			t.Errorf("%q: marker %+v", kind, got)
		}
	}
}

// publicMarkerBody is the body holding m's public marker with its JSON
// changed by edit.
func publicMarkerBody(t *testing.T, m PRMarker, edit func(map[string]any)) string {
	t.Helper()
	data, err := json.Marshal(m.forPublic())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	edit(fields)
	return "text\n" + encodeMarker(fields)
}

func TestPublicMarkerRefused(t *testing.T) {
	set := func(key string, value any) func(map[string]any) {
		return func(f map[string]any) { f[key] = value }
	}
	drop := func(key string) func(map[string]any) {
		return func(f map[string]any) { delete(f, key) }
	}
	cases := []struct {
		name   string
		kind   string
		repoID int64
		edit   func(map[string]any)
	}{
		{name: "another attempt key", edit: set("attempt_key", strings.Repeat("d", 64))},
		{name: "another update key", edit: set("update_key", strings.Repeat("d", 64))},
		{name: "a short target key", edit: set("target_key", strings.Repeat("b", 63))},
		{name: "an upper case target key", edit: set("target_key", strings.Repeat("B", 64))},
		{name: "an update key that is not hex", edit: set("update_key", strings.Repeat("g", 64))},
		{name: "an attempt key that is not hex", edit: set("attempt_key", strings.Repeat("z", 64))},
		{name: "locations", edit: set("locations", []string{"services.web.image"})},
		{name: "current reference", edit: set("current_ref", "nginx:1.25.3")},
		{name: "fix targets", edit: set("fix_targets", publicTestMarker("").FixTargets)},
		{name: "affected", kind: prKindKubernetes, edit: set("affected", []string{"deployment/shop/web/app"})},
		{name: "language record", kind: prKindLanguage, edit: set("lang", publicTestMarker("").Lang)},
		{name: "removal record", kind: prKindRemoval, edit: set("removal", publicTestMarker("").Removal)},
		{name: "another repository", repoID: testRepoID + 1, edit: func(map[string]any) {}},
		{name: "a tag update without a tag", edit: drop("candidate_tag")},
		{name: "a language update with a tag", kind: prKindLanguage, edit: set("candidate_tag", "1.25.4")},
		{name: "a removal with a tag", kind: prKindRemoval, edit: set("candidate_tag", "1.25.4")},
		// Without the mark it is read as a marker of a private repository,
		// which needs what a public one does not hold.
		{name: "not marked public", edit: drop("public")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repoID := tc.repoID
			if repoID == 0 {
				repoID = testRepoID
			}
			m, err := parsePRMarker(publicMarkerBody(t, publicTestMarker(tc.kind), tc.edit))
			if err == nil {
				err = m.verify(repoID)
			}
			if err == nil {
				t.Errorf("accepted: %+v", m)
			}
		})
	}
}
