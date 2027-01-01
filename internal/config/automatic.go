package config

import (
	"strconv"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// AutomaticEntry is the Entry of a mapping that is not written in
// remediation.mappings.
const AutomaticEntry = -1

// Why WithAutomaticMappings left a mapping out.
const (
	// RefusedWritten: the workload has a mapping written in the configuration,
	// which is then the only one it has.
	RefusedWritten = "the configuration maps the workload"
	// RefusedRepository: the configuration maps a workload to the
	// repository. What is fixed in a repository the configuration names is
	// what the configuration says and nothing more: a mapping decided beside
	// it could join the files the written one fixes and change what becomes
	// of them.
	RefusedRepository = "the configuration maps a workload to the repository, and a repository it names is fixed only as it says"
	// RefusedInvalid: the mapping cannot be used as one.
	RefusedInvalid = "the mapping is not one the configuration could hold"
	// RefusedByConfiguration: the mapping cannot stand beside a mapping
	// written in the configuration.
	RefusedByConfiguration = "it collides with a mapping of the configuration"
	// RefusedByAnother: the mapping cannot stand beside another one that was
	// decided, and neither is chosen over the other.
	RefusedByAnother = "it collides with the mapping decided for another workload"
)

// RefusedMapping is a mapping WithAutomaticMappings left out.
type RefusedMapping struct {
	Mapping RemediationMapping
	Reason  string
}

// WithAutomaticMappings returns the mappings a cycle uses: the ones written
// in the configuration followed by those of auto that can stand beside them,
// in the order given. The mappings of the configuration are never changed
// and never left out. A mapping of auto is left out when its workload or its
// repository has a written mapping, when it is not a valid mapping, or when
// the checks the configuration is held to refuse it together with a written
// one; two mappings of auto that those checks refuse together are both left
// out, so that the order they come in decides nothing.
//
// A mapping of auto is held to one check more than a written one: it may not
// name the container of an object in a manifest file that another mapping
// names for a workload of another namespace. The object of a file that
// writes no namespace is the same for both, and a pull request for either
// would then be refused for both.
//
// Each mapping is compared by what it claims, and not with every other one: a
// host may run many workloads.
func (c Config) WithAutomaticMappings(auto []RemediationMapping) (all []RemediationMapping, refused []RefusedMapping) {
	written := c.Remediation.Mappings
	kube := c.Kubernetes.Enabled
	has, repos := map[string]bool{}, map[string]bool{}
	taken := claims{}
	for i, m := range written {
		has[m.Workload] = true
		repos[strings.ToLower(m.Repository)] = true
		taken.add(m, i)
	}

	var fits []RemediationMapping
	decided := claims{}
	for _, m := range auto {
		m.Entry = AutomaticEntry
		switch {
		case has[m.Workload]:
			refused = append(refused, RefusedMapping{m, RefusedWritten})
		case repos[strings.ToLower(m.Repository)]:
			refused = append(refused, RefusedMapping{m, RefusedRepository})
		case validateMappings([]RemediationMapping{m}, kube) != nil:
			refused = append(refused, RefusedMapping{m, RefusedInvalid})
		case taken.refuse(m):
			refused = append(refused, RefusedMapping{m, RefusedByConfiguration})
		default:
			decided.add(m, len(fits))
			fits = append(fits, m)
		}
	}
	var kept []RemediationMapping
	for _, m := range fits {
		if decided.clash(m) {
			refused = append(refused, RefusedMapping{m, RefusedByAnother})
		} else {
			kept = append(kept, m)
		}
	}
	all = append(append([]RemediationMapping(nil), written...), kept...)
	if len(kept) > 0 && validateMappings(all, kube) != nil {
		// What is left still does not pass as a whole: none is used.
		for _, m := range kept {
			refused = append(refused, RefusedMapping{m, RefusedByAnother})
		}
		all = all[:len(written):len(written)]
	}
	return all, refused
}

// claim is something mappings have to agree on: two mappings with the same
// key stand beside each other only when their values are the same. What one
// mapping alone may hold has a value no other mapping has.
type claim struct{ key, value string }

// claims holds the claims of a number of mappings by key.
type claims map[string]*claimed

type claimed struct {
	value string
	// mixed is set when the mappings do not agree.
	mixed bool
}

// add takes the claims of m, which is number n of the mappings.
func (c claims) add(m RemediationMapping, n int) {
	for _, cl := range claimsOf(m, strconv.Itoa(n)) {
		if held, ok := c[cl.key]; !ok {
			c[cl.key] = &claimed{value: cl.value}
		} else if held.value != cl.value {
			held.mixed = true
		}
	}
}

// refuse reports whether m, which is none of the mappings, cannot stand
// beside them.
func (c claims) refuse(m RemediationMapping) bool {
	for _, cl := range claimsOf(m, "") {
		if held, ok := c[cl.key]; ok && (held.mixed || held.value != cl.value) {
			return true
		}
	}
	return false
}

// clash reports whether m, one of the mappings, cannot stand beside another
// one of them.
func (c claims) clash(m RemediationMapping) bool {
	for _, cl := range claimsOf(m, "") {
		if c[cl.key].mixed {
			return true
		}
	}
	return false
}

// claimsOf returns what m claims, own being what sets it apart from every
// other mapping. They are the checks validateMappings holds mappings against
// each other to, for the sources a decided mapping has.
func claimsOf(m RemediationMapping, own string) []claim {
	var out []claim
	key := func(value string, parts ...string) {
		out = append(out, claim{strings.Join(parts, "\x00"), value})
	}
	repo := strings.ToLower(m.Repository)
	if m.Compose != nil {
		key(own, "tag", m.Workload)
		key(own, "service", repo, m.Compose.Path, m.Compose.Service)
	}
	if m.Manifest != nil {
		key(own, "tag", m.Workload)
		if site := manifestSite(m); site != "" {
			key(own, "object", site)
		}
	}
	// The containers an entry acts on have their image decided by it.
	if m.Kustomize != nil {
		key(own, "tag", m.Workload)
		for _, w := range m.Kustomize.Affects {
			key(own, "tag", w)
		}
	}
	if m.HelmValues != nil {
		key(own, "tag", m.Workload)
		for _, w := range m.HelmValues.Affects {
			key(own, "tag", w)
		}
	}
	if m.Dockerfile != nil {
		key(own, "dockerfile", m.Workload)
		key(m.BaseBranch, "dockerfile branch", repo, m.Dockerfile.Path)
	}
	if m.Dependencies != nil {
		key(own, "dependencies", m.Workload)
		key(m.BaseBranch, "dependencies branch", repo, m.Dependencies.Directory)
	}
	return out
}

// manifestSite names the container of the object a manifest mapping edits,
// without the namespace of its workload; "" for a mapping without a manifest.
func manifestSite(m RemediationMapping) string {
	if m.Manifest == nil {
		return ""
	}
	kw, err := inventory.ParseKubernetesWorkloadKey(m.Workload)
	if err != nil {
		return ""
	}
	kind, name := m.Manifest.ObjectKind, m.Manifest.ObjectName
	if kind == "" {
		kind = manifestObjectKinds[kw.Kind]
	}
	if name == "" {
		name = kw.Name
	}
	return strings.Join([]string{strings.ToLower(m.Repository), m.BaseBranch, m.Manifest.Path, kind, name, kw.Container}, "\x00")
}

// ManifestObjectKind returns the kind an object that defines a workload of
// the given kind has in a manifest, "" for a kind that is no Kubernetes
// workload.
func ManifestObjectKind(kind inventory.WorkloadKind) string {
	return manifestObjectKinds[kind]
}
