package remediation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// A pull request body ends with one marker line, an HTML comment holding one
// line of JSON with everything needed to recompute the pull request's keys.
// It is how records are rebuilt from GitHub when the record file is lost and
// how an open pull request that is not in the records is recognized. A
// supersede comment carries its own, smaller marker.
const (
	markerPrefix = "<!-- kestrelynx:"
	markerSuffix = " -->"
	markerV      = 1
)

var (
	errMarkerMissing  = errors.New("the body has no kestrelynx marker")
	errMarkerMismatch = errors.New("the marker's keys do not recompute from its inputs")
)

// PRMarker is the marker of a pull request body.
type PRMarker struct {
	V int `json:"v"`
	// Kind is "dockerfile" for a base image update, "language" for a
	// lockfile update and absent for a Compose tag update, so a Compose
	// marker is the same as before the kind existed. For a Dockerfile, Path
	// is the Dockerfile, Locations hold the edited FROM's position and
	// CurrentRef is the base image the FROM names. For a language update,
	// Path is the lockfile, Locations the dependency directory, Lang names
	// the packages and manifest edits, and the reference, tag and digest
	// are empty.
	Kind            string       `json:"kind,omitempty"`
	RepoID          int64        `json:"repo_id"`
	BaseBranch      string       `json:"base_branch"`
	Path            string       `json:"path"`
	Locations       []string     `json:"locations"`
	CurrentRef      string       `json:"current_ref"`
	CandidateTag    string       `json:"candidate_tag"`
	CandidateDigest string       `json:"candidate_digest"`
	BaseSHA         string       `json:"base_sha"`
	HeadSHA         string       `json:"head_sha"`
	InputBlobSHA    string       `json:"input_blob_sha"`
	Changes         []FileChange `json:"changes"`
	TargetKey       string       `json:"target_key"`
	UpdateKey       string       `json:"update_key"`
	AttemptKey      string       `json:"attempt_key"`
	FixTargets      []FixTarget  `json:"fix_targets"`
	Lang            *LangRecord  `json:"lang,omitempty"`
	// Affected is the set of workloads a Kubernetes update changes (workload
	// keys, sorted). It is part of the update key, so it is required in the
	// marker of a Kubernetes update and invalid in any other.
	Affected []string `json:"affected,omitempty"`
	// Removal is what a removal of packages removes and what it was confirmed
	// on. Its names make the update key; the reference, tag and digest are
	// empty, Path is the Dockerfile and Locations hold the build stage.
	Removal *RemovalRecord `json:"removal,omitempty"`
	// Public marks the marker of a pull request of a public repository. It
	// names nothing of what runs where: no locations, reference, fix targets,
	// affected workloads, language record or removal record. Its target and
	// update keys cannot be computed again from what it holds and are taken as
	// they are written; the attempt key still is computed from the update key
	// and the commit.
	Public bool `json:"public,omitempty"`
}

// publicMarker is what a marker of a public repository is written as: the
// fields a PRMarker with Public set may hold, and no other.
type publicMarker struct {
	V               int          `json:"v"`
	Public          bool         `json:"public"`
	Kind            string       `json:"kind,omitempty"`
	RepoID          int64        `json:"repo_id"`
	BaseBranch      string       `json:"base_branch"`
	Path            string       `json:"path"`
	CandidateTag    string       `json:"candidate_tag,omitempty"`
	CandidateDigest string       `json:"candidate_digest,omitempty"`
	BaseSHA         string       `json:"base_sha"`
	HeadSHA         string       `json:"head_sha"`
	InputBlobSHA    string       `json:"input_blob_sha"`
	Changes         []FileChange `json:"changes"`
	TargetKey       string       `json:"target_key"`
	UpdateKey       string       `json:"update_key"`
	AttemptKey      string       `json:"attempt_key"`
}

// forPublic is the marker as a pull request of a public repository carries
// it. It copies the fields that are written and leaves m as it is.
func (m PRMarker) forPublic() publicMarker {
	return publicMarker{
		V: m.V, Public: true, Kind: m.Kind, RepoID: m.RepoID, BaseBranch: m.BaseBranch, Path: m.Path,
		CandidateTag: m.CandidateTag, CandidateDigest: m.CandidateDigest,
		BaseSHA: m.BaseSHA, HeadSHA: m.HeadSHA, InputBlobSHA: m.InputBlobSHA,
		Changes:   append([]FileChange(nil), m.Changes...),
		TargetKey: m.TargetKey, UpdateKey: m.UpdateKey, AttemptKey: m.AttemptKey,
	}
}

// supersedeMarker is the marker of a supersede comment.
type supersedeMarker struct {
	V            int    `json:"v"`
	SupersededBy int    `json:"superseded_by"`
	UpdateKey    string `json:"update_key"`
}

// encodeMarker renders v as a marker line. encoding/json escapes <, > and &,
// so the JSON can never end the HTML comment early.
func encodeMarker(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("remediation: marker: %v", err))
	}
	return markerPrefix + string(data) + markerSuffix
}

// markerLines returns the JSON of every marker line in body.
func markerLines(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, markerPrefix) && strings.HasSuffix(line, markerSuffix) && len(line) >= len(markerPrefix)+len(markerSuffix) {
			out = append(out, line[len(markerPrefix):len(line)-len(markerSuffix)])
		}
	}
	return out
}

// strictDecode decodes exactly one JSON object with no unknown fields.
func strictDecode(data string, v any) error {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the marker object")
	}
	return nil
}

// isSupersedeJSON reports whether a marker's JSON is a supersede marker.
func isSupersedeJSON(data string) bool {
	var probe map[string]json.RawMessage
	if json.Unmarshal([]byte(data), &probe) != nil {
		return false
	}
	_, ok := probe["superseded_by"]
	return ok
}

// parsePRMarker reads the one pull request marker of a body. A body without
// one is errMarkerMissing; more than one, malformed JSON, unknown fields, an
// unknown version or a missing or malformed field is an error.
func parsePRMarker(body string) (PRMarker, error) {
	var found []string
	for _, l := range markerLines(body) {
		if !isSupersedeJSON(l) {
			found = append(found, l)
		}
	}
	switch len(found) {
	case 0:
		return PRMarker{}, errMarkerMissing
	case 1:
	default:
		return PRMarker{}, fmt.Errorf("the body has %d kestrelynx markers", len(found))
	}
	var m PRMarker
	if err := strictDecode(found[0], &m); err != nil {
		return PRMarker{}, fmt.Errorf("the marker is malformed: %v", err)
	}
	if m.V != markerV {
		return PRMarker{}, fmt.Errorf("the marker has version %d, this build reads %d", m.V, markerV)
	}
	// The field's presence is checked apart from its value: a marker of any
	// other kind carries none, not even an empty or null one.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(found[0]), &probe); err != nil {
		return PRMarker{}, fmt.Errorf("the marker is malformed: %v", err)
	}
	has := false
	for key := range probe {
		if strings.EqualFold(key, "affected") {
			if key != "affected" {
				return PRMarker{}, fmt.Errorf("the marker is malformed: the field %q is not spelled \"affected\"", key)
			}
			has = true
		}
	}
	if has != (kindHasAffected(m.Kind) && !m.Public) {
		return PRMarker{}, errors.New("the marker is malformed: the set of affected workloads belongs to a Kubernetes update of a repository that is not public only, which needs one")
	}
	if err := m.wellFormed(); err != nil {
		return PRMarker{}, fmt.Errorf("the marker is malformed: %v", err)
	}
	return m, nil
}

func (m PRMarker) wellFormed() error {
	if m.Public {
		return m.publicWellFormed()
	}
	switch {
	case m.Kind != "" && m.Kind != prKindDockerfile && m.Kind != prKindLanguage && m.Kind != prKindRemoval && !kindHasAffected(m.Kind):
		return fmt.Errorf("unknown kind %q", m.Kind)
	case (m.Kind == prKindRemoval) != (m.Removal != nil):
		return errors.New("the removal record belongs to a removal of packages only")
	case m.Kind == prKindRemoval && (m.CurrentRef != "" || m.CandidateTag != "" || m.CandidateDigest != ""):
		return errors.New("a removal of packages names no reference, candidate tag or digest")
	case kindHasAffected(m.Kind) != (len(m.Affected) > 0):
		return errors.New("the set of affected workloads belongs to a Kubernetes update only, which needs one")
	case (m.Kind == prKindLanguage) != (m.Lang != nil):
		return errors.New("the language record belongs to a language update only")
	case m.RepoID <= 0:
		return errors.New("no repository ID")
	case !github.ValidBranch(m.BaseBranch):
		return errors.New("invalid base branch")
	case !github.ValidPath(m.Path, false):
		return errors.New("invalid path")
	case len(m.Locations) == 0:
		return errors.New("no locations")
	case m.Kind != prKindLanguage && m.Kind != prKindRemoval && (m.CurrentRef == "" || m.CandidateTag == "" || m.CandidateDigest == ""):
		return errors.New("no reference, candidate tag or digest")
	case !isSHA(m.BaseSHA) || !isSHA(m.HeadSHA) || !isSHA(m.InputBlobSHA):
		return errors.New("a commit or blob SHA is malformed")
	case len(m.Changes) == 0:
		return errors.New("no changes")
	case m.TargetKey == "" || m.UpdateKey == "" || m.AttemptKey == "":
		return errors.New("a key is missing")
	}
	for i, w := range m.Affected {
		if _, err := inventory.ParseKubernetesWorkloadKey(w); err != nil || (i > 0 && m.Affected[i-1] >= w) {
			return errors.New("the affected workloads are not sorted, distinct Kubernetes workload keys")
		}
	}
	for _, c := range m.Changes {
		if !github.ValidPath(c.Path, false) || !isSHA(c.BlobSHA) || (c.Mode != "100644" && c.Mode != "100755") {
			return errors.New("a change is malformed")
		}
	}
	if m.Lang != nil {
		return m.Lang.wellFormed()
	}
	if m.Removal != nil {
		return m.Removal.wellFormed()
	}
	return nil
}

// publicWellFormed checks the marker of a pull request of a public
// repository: it holds what such a marker is written with and nothing else.
func (m PRMarker) publicWellFormed() error {
	image := m.Kind != prKindLanguage && m.Kind != prKindRemoval
	switch {
	case m.Kind != "" && m.Kind != prKindDockerfile && m.Kind != prKindLanguage && m.Kind != prKindRemoval && !kindHasAffected(m.Kind):
		return fmt.Errorf("unknown kind %q", m.Kind)
	case len(m.Locations) > 0 || m.CurrentRef != "" || len(m.FixTargets) > 0 || len(m.Affected) > 0 || m.Lang != nil || m.Removal != nil:
		return errors.New("a marker of a public repository holds something only another marker holds")
	case m.RepoID <= 0:
		return errors.New("no repository ID")
	case !github.ValidBranch(m.BaseBranch):
		return errors.New("invalid base branch")
	case !github.ValidPath(m.Path, false):
		return errors.New("invalid path")
	case image && (m.CandidateTag == "" || m.CandidateDigest == ""):
		return errors.New("no candidate tag or digest")
	case !image && (m.CandidateTag != "" || m.CandidateDigest != ""):
		return errors.New("a language update or a removal of packages names no candidate tag or digest")
	case !isSHA(m.BaseSHA) || !isSHA(m.HeadSHA) || !isSHA(m.InputBlobSHA):
		return errors.New("a commit or blob SHA is malformed")
	case len(m.Changes) == 0:
		return errors.New("no changes")
	case !isKey(m.TargetKey) || !isKey(m.UpdateKey) || !isKey(m.AttemptKey):
		return errors.New("a key is missing or malformed")
	}
	for _, c := range m.Changes {
		if !github.ValidPath(c.Path, false) || !isSHA(c.BlobSHA) || (c.Mode != "100644" && c.Mode != "100755") {
			return errors.New("a change is malformed")
		}
	}
	return nil
}

// wellFormed checks the language record of a marker.
func (l LangRecord) wellFormed() error {
	switch DependencyManager(l.Manager) {
	case ManagerNpm, ManagerPnpm, ManagerUv, ManagerPip, ManagerGo, ManagerMaven, ManagerGradle, ManagerCargo, ManagerBundler, ManagerComposer:
	default:
		return fmt.Errorf("unknown manager %q", l.Manager)
	}
	if len(l.Packages) == 0 {
		return errors.New("no packages")
	}
	cargo := DependencyManager(l.Manager) == ManagerCargo
	bundler := DependencyManager(l.Manager) == ManagerBundler
	composer := DependencyManager(l.Manager) == ManagerComposer
	for _, p := range l.Packages {
		if p.Ecosystem == "" || p.Name == "" || (p.Adopted == "" && !p.Removed) {
			return errors.New("a package has no ecosystem, name or version")
		}
		if p.Removed && (!((cargo && p.Ecosystem == typeCargo) || (composer && p.Ecosystem == typeComposerVendor)) || p.Adopted != "" || p.From == "") {
			return errors.New("a package no longer used is not a Cargo crate or a Composer package with the version it is taken from and none it is updated to")
		}
	}
	for _, x := range l.Remaining {
		if x.Ecosystem == "" || x.Name == "" || x.Reason == "" {
			return errors.New("a remaining package has no ecosystem, name or reason")
		}
		if len(x.CargoHolds) > 0 && x.From == "" {
			return errors.New("a remaining package names declarations that hold it back without its version")
		}
		if x.Detail != "" && !(cargo && x.Ecosystem == typeCargo && (x.Reason == ReasonCargoFixHeldByDependents || x.Planned)) && !(bundler && x.Ecosystem == typeGemspec && x.Planned) && !(composer && x.Ecosystem == typeComposerVendor && x.Planned) {
			return errors.New("a remaining package has a detail that only a Cargo crate held back by its dependents or left to a person, or a gem or a Composer package left to a person, has")
		}
		for _, h := range x.CargoHolds {
			if !cargo || x.Ecosystem != typeCargo || x.Reason != ReasonCargoFixHeldByDependents || h.Name != x.Name || h.From != x.From || h.Parent == "" || h.ParentVersion == "" || h.Req == "" {
				return errors.New("a remaining package names a declaration that holds it back without its reason, crate or requirement")
			}
		}
		if x.Planned && !(cargo && x.Ecosystem == typeCargo && x.From != "" && x.Reason == ReasonCargoFixInOtherSeries) && !(bundler && x.Ecosystem == typeGemspec && x.From == "") && !(composer && x.Ecosystem == typeComposerVendor && x.From != "") {
			return errors.New("a remaining package the plan left to a person is not a Cargo crate fixed only in other series, a gem or a Composer package")
		}
		if b := x.MavenBOM; b != nil && (x.Reason != ReasonMavenBOMSeriesUnreached || b.BOM == "" || b.From == "" || b.To == "" || b.Manages == "") {
			return errors.New("a remaining package names a BOM release without its reason, name or versions")
		}
	}
	if r := l.Runtime; r != nil && (r.ID == "" || r.Version == "") {
		return errors.New("the runtime record has no id or version")
	}
	if t := l.Tool; t != nil && (t.Name == "" || t.Version == "" || t.SHA256 == "") {
		return errors.New("the tool record has no name, version or hash")
	}
	for _, c := range l.Chain {
		if c.Name == "" || c.To == "" {
			return errors.New("a chain move has no name or version")
		}
		if cargo && (c.From == "" || c.From == c.To || c.Held != "" || c.HeldRange != "" || c.HeldBy != "") {
			return errors.New("a chain move of a Cargo update is not a crate that moved from one version to another")
		}
	}
	for _, e := range l.ManifestEdits {
		if !github.ValidPath(e.File, false) || e.Section == "" || e.Name == "" || e.From == "" || e.To == "" {
			return errors.New("a manifest edit is malformed")
		}
	}
	return nil
}

// verify recomputes the keys from the marker's inputs and checks that the
// marker belongs to the repository.
func (m PRMarker) verify(repoID int64) error {
	if m.RepoID != repoID {
		return fmt.Errorf("the marker names repository ID %d, the repository is %d", m.RepoID, repoID)
	}
	if m.Public {
		// What the target and update keys are made of is not in the marker.
		if AttemptKey(m.UpdateKey, m.BaseSHA, m.InputBlobSHA, m.Changes) != m.AttemptKey {
			return errMarkerMismatch
		}
		return nil
	}
	tk := TargetKeyOf(kindOf(m.Kind), m.RepoID, m.BaseBranch, m.Path, m.Locations)
	var uk string
	if m.Lang != nil {
		uk = m.Lang.updateKey(tk)
	} else if m.Removal != nil {
		uk = m.Removal.updateKey(tk)
	} else if kindHasAffected(m.Kind) {
		uk = KubernetesUpdateKey(tk, m.CurrentRef, m.CandidateTag, m.CandidateDigest, m.Affected)
	} else {
		uk = UpdateKey(tk, m.CurrentRef, m.CandidateTag, m.CandidateDigest)
	}
	ak := AttemptKey(uk, m.BaseSHA, m.InputBlobSHA, m.Changes)
	if tk != m.TargetKey || uk != m.UpdateKey || ak != m.AttemptKey {
		return errMarkerMismatch
	}
	return nil
}

// branchMatches reports whether a head ref is a branch of the marker's
// attempt: a branch of its kind ending in the attempt key's 12 hex digits.
func (m PRMarker) branchMatches(ref string) bool {
	return len(m.AttemptKey) >= 12 && strings.HasPrefix(ref, branchPrefixOf(kindOf(m.Kind))) && strings.HasSuffix(ref, "-"+m.AttemptKey[:12])
}

// supersedeComment is the comment posted on a pull request being replaced.
func supersedeComment(newNumber int, newURL, updateKey string) string {
	return fmt.Sprintf("Superseded by #%d (%s)\n\n%s", newNumber, newURL,
		encodeMarker(supersedeMarker{V: markerV, SupersededBy: newNumber, UpdateKey: updateKey}))
}

// hasSupersedeMarker reports whether a comment body carries the supersede
// marker for the given new pull request and update.
func hasSupersedeMarker(body string, newNumber int, updateKey string) bool {
	for _, l := range markerLines(body) {
		var m supersedeMarker
		if strictDecode(l, &m) == nil && m.V == markerV && m.SupersededBy == newNumber && m.UpdateKey == updateKey {
			return true
		}
	}
	return false
}

// supersededByIn returns the pull request number named by any supersede
// marker in body, 0 when there is none.
func supersededByIn(body string) int {
	for _, l := range markerLines(body) {
		var m supersedeMarker
		if strictDecode(l, &m) == nil && m.V == markerV && m.SupersededBy > 0 {
			return m.SupersededBy
		}
	}
	return 0
}

// isKey reports whether s has the form of a target, update or attempt key.
func isKey(s string) bool {
	if len(s) != 64 {
		return false
	}
	return bytes.IndexFunc([]byte(s), func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) < 0
}

func isSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	return bytes.IndexFunc([]byte(s), func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) < 0
}
