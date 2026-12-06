package remediation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ComposerLockChange is what a checked update did to composer.lock.
type ComposerLockChange struct {
	// Targets are the packages asked for, before and after.
	Targets []ComposerPackageChange `json:"targets"`
	// Others are the packages other than the targets whose version changed
	// (both versions set), that were added (From empty) or that were removed
	// (To empty).
	Others []ComposerPackageChange `json:"others,omitempty"`
	// PluginAPIFrom and PluginAPITo are the plugin-api-version of the lock
	// before and after, set when the update changed it.
	PluginAPIFrom string `json:"plugin_api_from,omitempty"`
	PluginAPITo   string `json:"plugin_api_to,omitempty"`
	// NewExtensions are the PHP extensions and system libraries (ext-*,
	// lib-*) the versions the update brings in require that nothing in the
	// lock or in composer.json required before. Whether the image that runs
	// the project has them is not checked.
	NewExtensions []string `json:"new_extensions,omitempty"`
	// ComposerRequirements are what the versions the update brings in ask of
	// Composer itself where that differs from the version they replace.
	ComposerRequirements []ComposerToolRequirement `json:"composer_requirements,omitempty"`
}

// ComposerPackageChange is a package whose version changed, appeared or went
// away.
type ComposerPackageChange struct {
	Name string `json:"name"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

// ComposerToolRequirement is a requirement a package has on Composer
// (composer, composer-plugin-api or composer-runtime-api).
type ComposerToolRequirement struct {
	Package    string `json:"package"`
	Version    string `json:"version"`
	Name       string `json:"name"`
	Constraint string `json:"constraint"`
}

// composerUpdateTarget is a package the update takes from one version to
// another, both as written (From in the lock, To by Packagist). Key is what
// the item's update set calls the package.
type composerUpdateTarget struct{ Name, From, To, Key string }

// composerToolNames are the names by which a package asks for a Composer.
var composerToolNames = map[string]bool{"composer": true, "composer-plugin-api": true, "composer-runtime-api": true}

// release is the release of a package at a version as Packagist lists it,
// for a package whose other releases are not needed: only the one release is
// kept, so that a lock of hundreds of packages does not keep every release
// of each. found is false when Packagist has no such package or lists no
// such version.
func (r *composerRun) release(ctx context.Context, idx PackagistIndex, name, version string) (rel PackagistRelease, found bool, err error) {
	if m, ok := r.meta[name]; ok {
		if m == nil {
			return rel, false, nil
		}
		rel, found = m.release(version)
		return rel, found, nil
	}
	key := name + "\x00" + version
	if c, ok := r.one[key]; ok {
		return c.rel, c.found, nil
	}
	m, err := r.fetch(ctx, idx, name)
	switch {
	case errors.Is(err, ErrReleaseNotFound):
		return rel, false, nil
	case err != nil:
		return rel, false, err
	}
	rel, found = m.release(version)
	r.one[key] = composerOneRelease{rel, found}
	return rel, found, nil
}

// composerOneRelease is the answer release keeps for a name and a version.
type composerOneRelease struct {
	rel   PackagistRelease
	found bool
}

// composerLookupFailure maps an error of a Packagist lookup to the outcome of
// the item: what is over a limit is left to a person, anything else is tried
// again in a later run.
func composerLookupFailure(ctx context.Context, err error, what string) *updateFailure {
	if errors.Is(err, errPackagistOverLimit) || errors.Is(err, errPackagistNames) || errors.Is(err, errPackagistTotal) {
		return manualFailure(ReasonRegistryCheckLimit, "%s could not be read within the limits: %v", what, clip(err.Error(), 200))
	}
	return lookupFailure(ctx, err, what)
}

// composerOrigins says of every entry of the lock whether it is the release
// Packagist lists under its name and version. An entry that is taken from
// where Packagist says and declares other dependencies than the release is
// refused: the lock then points at Packagist's distribution with
// declarations that are not its own. The others that are not shown to come
// from Packagist are outside entries, which an update leaves as they are.
func composerOrigins(ctx context.Context, idx PackagistIndex, run *composerRun, g *composerGraph) (map[string]composerEntryOrigin, *updateFailure) {
	out := make(map[string]composerEntryOrigin, len(g.order))
	for i, n := range g.order {
		if i%32 == 0 && ctx.Err() != nil {
			return nil, &updateFailure{category: CategoryDeferred, reason: ReasonCycleDeadline, detail: ctx.Err().Error()}
		}
		name := n.pkg.Name
		if n.ver.devBranch() {
			out[name] = composerEntryOutside
			continue
		}
		rel, found, err := run.release(ctx, idx, name, n.pkg.Version)
		if err != nil {
			return nil, composerLookupFailure(ctx, err, "the Packagist metadata of "+name)
		}
		if !found {
			out[name] = composerEntryOutside
			continue
		}
		origin, why := composerOriginOf(n.pkg, n.ver, &PackagistMetadata{Name: name, Releases: []PackagistRelease{rel}})
		if origin == composerEntryMismatch {
			return nil, manualFailure(ReasonComposerReleaseUnverifiable, "the entry of %s %s in composer.lock points at the release Packagist lists, but %s", name, n.pkg.Version, why)
		}
		out[name] = origin
	}
	return out, nil
}

// composerEntryLimits bound a field of a release when it is read to compare
// a lock entry with it.
var composerEntryLimits = cjLimits{MaxBytes: 4 << 20, MaxDepth: 32, MaxValues: 200000, MaxStringBytes: 1 << 20}

// composerEntryDiffers compares a lock entry with the entry Composer writes
// for a release of Packagist, and says what differs, "" when nothing does.
//
// Composer writes the fields of the release's metadata as they are, except
// that it leaves out version_normalized and the fields that are empty (null,
// an empty string, list or object), sorts keywords, and adds
// notification-url, the address the root file of the repository gives. The
// entry has to be exactly that as a JSON value: no field more or fewer, and
// nothing different inside one. Only the order of keywords is free, and an
// empty list is the same as an empty object.
func composerEntryDiffers(entry *cjValue, rel PackagistRelease, notify string) (string, error) {
	if entry == nil || entry.Kind != cjObject {
		return "it is not an object", nil
	}
	want := make(map[string]*cjValue, len(rel.fields)+1)
	for k, raw := range rel.fields {
		// notification-url is never taken from the release: Composer writes
		// the address of the repository's root file.
		if k == "version_normalized" || k == "notification-url" {
			continue
		}
		v, err := parseStrictJSON(raw, composerEntryLimits)
		if err != nil {
			return "", fmt.Errorf("the field %s of the release Packagist lists cannot be read: %v", clip(k, 40), clip(err.Error(), 160))
		}
		if v.Kind == cjNull || (v.Kind == cjString && v.Str == "") || cjEmptyContainer(v) {
			continue
		}
		want[k] = v
	}
	if notify != "" {
		want["notification-url"] = &cjValue{Kind: cjString, Str: notify}
	}
	for _, m := range entry.Obj {
		w, ok := want[m.Key]
		if !ok {
			return fmt.Sprintf("it has the field %s, which the release Packagist lists does not lead to", clip(m.Key, 40)), nil
		}
		same := cjSame(m.Value, w, true)
		if !same && m.Key == "keywords" {
			same = cjSameStringSet(m.Value, w)
		}
		if !same {
			return fmt.Sprintf("its %s is not what Packagist lists for the release", clip(m.Key, 40)), nil
		}
	}
	if len(entry.Obj) != len(want) {
		for k := range want {
			if entry.get(k) == nil {
				return fmt.Sprintf("it lacks the field %s of the release Packagist lists", clip(k, 40)), nil
			}
		}
	}
	return "", nil
}

// cjSameStringSet reports whether two values are lists of the same strings,
// in any order.
func cjSameStringSet(a, b *cjValue) bool {
	if a.Kind != cjArray || b.Kind != cjArray || len(a.Arr) != len(b.Arr) {
		return false
	}
	read := func(v *cjValue) ([]string, bool) {
		out := make([]string, len(v.Arr))
		for i, e := range v.Arr {
			if e.Kind != cjString {
				return nil, false
			}
			out[i] = e.Str
		}
		sort.Strings(out)
		return out, true
	}
	x, okX := read(a)
	y, okY := read(b)
	return okX && okY && sameStrings(x, y)
}

// soleSupplier is the one package in scope that supplies a requirement, when
// exactly one thing does and it could be told to. A requirement more than one
// package may supply (the package of the name and one that provides it, say)
// gives no ground to say which package an update had to move.
func (g *composerGraph) soleSupplier(l composerLink, in func(*composerLockNode) bool) *composerLockNode {
	sups := g.suppliers(l, in)
	if len(sups) != 1 || sups[0].node == nil || !sups[0].judged {
		return nil
	}
	return sups[0].node
}

// soleReach are the packages in scope reached from the start packages and
// the start requirements through requirements with a sole supplier. The
// supplier has to be the only one in the whole lock, not only within the
// scope, and be in scope itself. The requirements of a package follow does
// not accept are not gone into.
func (g *composerGraph) soleReach(starts []string, links []composerLink, in, follow func(*composerLockNode) bool) map[string]bool {
	out := map[string]bool{}
	var queue []*composerLockNode
	add := func(n *composerLockNode) {
		if n != nil && in(n) && !out[n.pkg.Name] {
			out[n.pkg.Name] = true
			queue = append(queue, n)
		}
	}
	for _, name := range starts {
		add(g.nodes[name])
	}
	for _, l := range links {
		add(g.soleSupplier(l, composerScopeAll))
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if !follow(n) {
			continue
		}
		for _, l := range n.require {
			add(g.soleSupplier(l, composerScopeAll))
		}
	}
	return out
}

// composerEdgeKey tells a requirement apart for the comparison of a lock
// before and after an update: who asks (and at which version, "" for
// composer.json), for what, within which scope, and a digest of what stands
// in for it, each at its version. The same situation before and after has
// the same key. The strings are those of the graphs, not copies.
type composerEdgeKey struct {
	scope, from, fromVersion, name, constraint string
	suppliers                                  [sha256.Size]byte
}

// less orders the keys by their parts.
func (k composerEdgeKey) less(o composerEdgeKey) bool {
	x := [5]string{k.scope, k.from, k.fromVersion, k.name, k.constraint}
	y := [5]string{o.scope, o.from, o.fromVersion, o.name, o.constraint}
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return bytes.Compare(k.suppliers[:], o.suppliers[:]) < 0
}

func (k composerEdgeKey) String() string {
	who := k.from
	if k.fromVersion != "" {
		who += " " + k.fromVersion
	}
	return fmt.Sprintf("%s requires %s %s, and whether what the lock holds for it meets it cannot be told", clip(who, 120), clip(k.name, 80), clip(k.constraint, 60))
}

// composerOpenEdges are the requirements, of composer.json and of the
// packages in scope, that are met only by suppliers that could not be told
// to meet them: a requirement of a form that is not compared, a package
// locked at a branch, or the root package when composer.json states no
// version for it.
func (g *composerGraph) composerOpenEdges(scope string, roots []composerLink, in func(*composerLockNode) bool) map[composerEdgeKey]bool {
	out := map[composerEdgeKey]bool{}
	visit := func(from, fromVersion string, links []composerLink) {
		for _, l := range links {
			if composerPlatformName(l.Name) {
				continue
			}
			sups := g.suppliers(l, in)
			if len(sups) == 0 {
				continue
			}
			var ids []string
			firm := false
			for _, s := range sups {
				if s.judged {
					firm = true
					break
				}
				if s.node == nil {
					ids = append(ids, "\x00")
				} else {
					ids = append(ids, s.node.pkg.Name+"\x00"+s.node.pkg.Version)
				}
			}
			if firm {
				continue
			}
			sort.Strings(ids)
			h := sha256.New()
			for _, id := range ids {
				h.Write([]byte(id))
				h.Write([]byte{1})
			}
			k := composerEdgeKey{scope: scope, from: from, fromVersion: fromVersion, name: l.Name, constraint: l.Constraint}
			h.Sum(k.suppliers[:0])
			out[k] = true
		}
	}
	visit("composer.json", "", roots)
	for _, n := range g.order {
		if in(n) {
			visit(n.pkg.Name, n.pkg.Version, n.require)
		}
	}
	return out
}

// composerHitKey is a conflict a package declares (from "composer.json" and
// no version for the root) and something of the lock it is, or may be, hit
// by: a package at its version, or the root package (with "" and no
// version). The strings are those of the graphs, not copies.
type composerHitKey struct {
	from, fromVersion, name, constraint, with, withVersion string
}

func (k composerHitKey) String() string {
	who, with := k.from, "the root package"
	if k.fromVersion != "" {
		who += " " + k.fromVersion
	}
	if k.with != "" {
		with = k.with + " " + k.withVersion
	}
	return fmt.Sprintf("%s conflicts with %s %s, and the lock holds %s", clip(who, 120), clip(k.name, 80), clip(k.constraint, 60), clip(with, 120))
}

// composerConflictHits are the conflicts declared by composer.json and by
// the packages of the lock, each with what it hits: the package of the name,
// one that replaces or provides the name, or the root package. The value
// says whether the hit was judged; one that could not be (a range that is
// not compared, a package at a branch, the root package without a stated
// version) is listed too, as not judged.
func (g *composerGraph) composerConflictHits() map[composerHitKey]bool {
	out := map[composerHitKey]bool{}
	check := func(from, fromVersion string, self *composerLockNode, links []composerLink) {
		for _, l := range links {
			if composerPlatformName(l.Name) {
				continue
			}
			want, ok := g.constraint(l.Constraint)
			if !g.spend(1 + len(g.replaces[l.Name]) + len(g.provides[l.Name])) {
				return
			}
			put := func(n *composerLockNode, judged bool) {
				k := composerHitKey{from: from, fromVersion: fromVersion, name: l.Name, constraint: l.Constraint}
				if n != nil {
					k.with, k.withVersion = n.pkg.Name, n.pkg.Version
				}
				out[k] = out[k] || judged
			}
			if n := g.nodes[l.Name]; n != nil && n != self {
				switch {
				case !ok || n.ver.devBranch():
					put(n, false)
				case want.matches(n.ver):
					put(n, true)
				}
			}
			if self != nil && l.Name == g.rootName && g.rootName != "" {
				switch {
				case !ok || !g.rootVersionOK || g.rootVersion.devBranch():
					put(nil, false)
				case want.matches(g.rootVersion):
					put(nil, true)
				}
			}
			for _, decls := range [][]composerDecl{g.replaces[l.Name], g.provides[l.Name]} {
				for _, d := range decls {
					if d.node == self {
						continue
					}
					if fits, judged := g.declFits(d, want, ok); fits {
						put(d.node, judged)
					}
				}
			}
		}
	}
	check("composer.json", "", nil, g.rootConflict)
	for _, n := range g.order {
		check(n.pkg.Name, n.pkg.Version, n, n.conflict)
	}
	return out
}

// judgedConflict is the first conflict of the lock, in order, that was
// judged to apply; ok is false when there is none.
func (g *composerGraph) judgedConflict() (composerHitKey, bool) {
	return firstHit(g.composerConflictHits(), func(_ composerHitKey, judged bool) bool { return judged })
}

// firstHit is the first key, in order, that take accepts.
func firstHit(hits map[composerHitKey]bool, take func(composerHitKey, bool) bool) (composerHitKey, bool) {
	var best composerHitKey
	found := false
	less := func(a, b composerHitKey) bool {
		x := []string{a.from, a.fromVersion, a.name, a.constraint, a.with, a.withVersion}
		y := []string{b.from, b.fromVersion, b.name, b.constraint, b.with, b.withVersion}
		for i := range x {
			if x[i] != y[i] {
				return x[i] < y[i]
			}
		}
		return false
	}
	for k, judged := range hits {
		if take(k, judged) && (!found || less(k, best)) {
			best, found = k, true
		}
	}
	return best, found
}

// composerCheckInput is what the check of an update works from.
type composerCheckInput struct {
	// Before is the graph of the original lock, Origins what each of its
	// entries is against Packagist and PluginAPIBefore its
	// plugin-api-version.
	Before          *composerGraph
	Origins         map[string]composerEntryOrigin
	PluginAPIBefore string
	Man             *composerManifest
	// Assembly is the lock of the pull request (see assembleComposerLock).
	Assembly *composerAssembly
	Targets  []composerUpdateTarget
	// PHP is the PHP version of the project, with the text and the origin of
	// it for the messages.
	PHP              composerVersion
	PHPText, PHPFrom string
	// Flex is the range extra.symfony.require holds the symfony packages to.
	Flex     composerConstraint
	HasFlex  bool
	FlexText string
	Malware  PackagistMalware
	// NotifyBatch is the address Composer writes into each entry it takes
	// from Packagist.
	NotifyBatch string
	// CooldownSeconds is the cooldown period of composer.json, 0 for none.
	CooldownSeconds int64
	Now             time.Time
	// The Composer of the work image: its version and the versions of its
	// plugin and runtime interfaces.
	ComposerVersion, PluginAPI, RuntimeAPI string
	// HasRepositories says composer.json names repositories besides
	// Packagist.
	HasRepositories bool
}

// composerCheck is the state of one check.
type composerCheck struct {
	ctx           context.Context
	idx           PackagistIndex
	run           *composerRun
	in            composerCheckInput
	before, after *composerGraph
	// changed, added and removed are the packages by name; moved are the
	// changed and the added ones together, in order.
	changed, added, removed map[string]bool
	moved                   []string
	target                  map[string]composerUpdateTarget
	// rels are the releases of the moved packages, by name.
	rels map[string]PackagistRelease
}

// checkComposerUpdate judges the lock assembled from what a work container
// returned. The container decides only which packages are at which version,
// which were added or removed and in which section each is: every entry is
// the original's or the one Packagist leads to. A nil failure means that
//
//   - only the targets and what they depend on changed, each to a release of
//     Packagist that is not below the one it replaces, the targets to the
//     versions asked for;
//   - every requirement is met, no declared conflict applies and no name is
//     held twice, within the packages installed without the development ones
//     and within all of them;
//   - every version brought in is a plain release that Packagist lists
//     nothing against, fits the project's PHP and the Composer the update
//     ran with, and is old enough for the cooldown period.
//
// Which versions Composer would have picked is not worked out.
func checkComposerUpdate(ctx context.Context, idx PackagistIndex, run *composerRun, in composerCheckInput) (*ComposerLockChange, *updateFailure) {
	if idx == nil || run == nil || in.Before == nil || in.Assembly == nil || in.Man == nil {
		return nil, failedFailure(ReasonUpdateInputInvalid, "the composer.lock check has no Packagist client, lookup record or inputs")
	}
	c := &composerCheck{ctx: ctx, idx: idx, run: run, in: in, before: in.Before,
		changed: map[string]bool{}, added: map[string]bool{}, removed: map[string]bool{},
		target: map[string]composerUpdateTarget{}, rels: map[string]PackagistRelease{}}
	after, err := newComposerGraph(in.Assembly.After, in.Man)
	if err != nil {
		return nil, manualFailure(ReasonOutputFilesInvalid, "the updated composer.lock: %v", clip(err.Error(), 300))
	}
	c.after = after
	for _, step := range []func() *updateFailure{c.versions, c.entries, c.scope, c.graph, c.releases} {
		if fail := step(); fail != nil {
			return nil, fail
		}
	}
	if err := c.after.overworked(); err != nil {
		return nil, manualFailure(ReasonUnexplainedDiff, "the updated composer.lock: %v", err)
	}
	if fail := c.cooldown(); fail != nil {
		return nil, fail
	}
	return c.change(), nil
}

func composerRefused(format string, args ...any) *updateFailure {
	return manualFailure(ReasonUnexplainedDiff, format, args...)
}

// versions classifies the packages and checks what needs no lookup: the
// targets, the versions that changed, and the packages composer.json
// requires itself.
func (c *composerCheck) versions() *updateFailure {
	asm := c.in.Assembly
	for _, n := range asm.Changed {
		c.changed[n] = true
	}
	for _, n := range asm.Added {
		c.added[n] = true
	}
	for _, n := range asm.Removed {
		c.removed[n] = true
	}
	c.moved = append(append([]string(nil), asm.Changed...), asm.Added...)
	sort.Strings(c.moved)
	for _, t := range c.in.Targets {
		if _, dup := c.target[t.Name]; dup {
			return failedFailure(ReasonUpdateInputInvalid, "%s is a target twice", t.Name)
		}
		c.target[t.Name] = t
		was, now := c.before.nodes[t.Name], c.after.nodes[t.Name]
		switch {
		case was == nil || was.pkg.Version != t.From:
			return failedFailure(ReasonUpdateInputInvalid, "composer.lock does not hold %s %s, which the update starts from", t.Name, t.From)
		case now == nil:
			return pkgFailure(t.Key, ReasonTargetRemoved, "%s is no longer in the updated composer.lock", t.Name)
		case !sameComposerVersion(now.pkg.Version, t.To):
			return pkgFailure(t.Key, ReasonTargetNotUpdated, "%s is at %s in the updated composer.lock, not at the target %s", t.Name, now.pkg.Version, t.To)
		}
	}
	direct := c.before.directNames()
	for _, name := range asm.Changed {
		was, now := c.before.nodes[name], c.after.nodes[name]
		if now.ver.compare(was.ver) <= 0 {
			return composerRefused("the update took %s from %s to %s, which is not a higher version", name, was.pkg.Version, now.pkg.Version)
		}
	}
	for _, list := range [][]string{asm.Changed, asm.Removed, asm.Added} {
		for _, name := range list {
			if _, isTarget := c.target[name]; direct[name] && !isTarget {
				return composerRefused("the update changed %s, which composer.json requires itself and the update was not for", name)
			}
		}
	}
	if c.in.HasRepositories && len(asm.Added) > 0 {
		return composerRefused("the update adds %s, and composer.json names repositories besides Packagist, which may hold the name", asm.Added[0])
	}
	for _, name := range c.moved {
		v := c.after.nodes[name].ver
		if !v.plain() || v.hasPatchSuffix() || !composerPlainTagRE.MatchString(c.after.nodes[name].pkg.Version) {
			return composerRefused("the update brings in %s %s, which is not a plain release", name, clip(c.after.nodes[name].pkg.Version, 40))
		}
	}
	return nil
}

// entries requires every package that changed or went away to have been a
// release of Packagist before, and every entry the update brings in to be
// the one Packagist leads to.
func (c *composerCheck) entries() *updateFailure {
	for _, name := range append(append([]string(nil), c.in.Assembly.Changed...), c.in.Assembly.Removed...) {
		if o, ok := c.in.Origins[name]; !ok || o != composerEntryPackagist {
			return composerRefused("the update changed %s, whose entry in the original composer.lock is not shown to come from Packagist", name)
		}
	}
	if len(c.moved) > maxComposerIndexNames {
		return manualFailure(ReasonRegistryCheckLimit, "the update brings in %d packages, more than one update looks up", len(c.moved))
	}
	for i, name := range c.moved {
		if i%32 == 0 && c.ctx.Err() != nil {
			return &updateFailure{category: CategoryDeferred, reason: ReasonCycleDeadline, detail: c.ctx.Err().Error()}
		}
		n := c.after.nodes[name]
		// The whole file is read: what Packagist lists against the version is
		// looked at too (see releases).
		meta, err := c.run.metadata(c.ctx, c.idx, name)
		switch {
		case err == nil:
		case errors.Is(err, ErrReleaseNotFound):
			return manualFailure(ReasonDistributionMismatch, "the update brings in %s, and Packagist has no package of the name", name)
		default:
			return composerLookupFailure(c.ctx, err, "the Packagist metadata of "+name)
		}
		rel, ok := meta.release(n.pkg.Version)
		if !ok || rel.Version != n.pkg.Version {
			return manualFailure(ReasonDistributionMismatch, "the update brings in %s %s, a version Packagist does not list", name, clip(n.pkg.Version, 40))
		}
		diff, err := composerEntryDiffers(n.pkg.Raw, rel, c.in.NotifyBatch)
		if err != nil {
			return manualFailure(ReasonDistributionMismatch, "the entry of %s %s could not be compared with Packagist: %v", name, n.pkg.Version, err)
		}
		if diff != "" {
			return manualFailure(ReasonDistributionMismatch, "the entry of %s %s in the updated composer.lock is not the one Packagist leads to: %s", name, n.pkg.Version, diff)
		}
		c.rels[name] = rel
	}
	return nil
}

// packagistAfter reports whether a package of the updated lock is a release
// of Packagist: one the update brought in (entries checked it), or one that
// stayed and was one before.
func (c *composerCheck) packagistAfter(n *composerLockNode) bool {
	name := n.pkg.Name
	if c.changed[name] || c.added[name] {
		return true
	}
	return c.in.Origins[name] == composerEntryPackagist
}

// scope requires everything that changed to be a target or among what the
// targets depend on: the packages reached from the versions the targets had,
// in the original lock, and from the versions they have now, in the updated
// one. Only the requirements of releases of Packagist are followed, and only
// those with a sole supplier.
func (c *composerCheck) scope() *updateFailure {
	starts := make([]string, 0, len(c.target))
	for name := range c.target {
		starts = append(starts, name)
	}
	sort.Strings(starts)
	wasPackagist := func(n *composerLockNode) bool { return c.in.Origins[n.pkg.Name] == composerEntryPackagist }
	scope := c.before.soleReach(starts, nil, composerScopeAll, wasPackagist)
	for name := range c.after.soleReach(starts, nil, composerScopeAll, c.packagistAfter) {
		scope[name] = true
	}
	for _, list := range [][]string{c.in.Assembly.Changed, c.in.Assembly.Added, c.in.Assembly.Removed} {
		for _, name := range list {
			if !scope[name] {
				return composerRefused("the update changed %s, which is not among what the packages it was for depend on", name)
			}
		}
	}
	return nil
}

// graph checks the updated lock as a whole: its two sections are closed and
// reached from what composer.json requires, no name is held twice, and the
// update brings in no requirement that cannot be told to be met and no
// conflict, judged or not.
func (c *composerCheck) graph() *updateFailure {
	if err := c.after.checkSections(); err != nil {
		return composerRefused("the updated %v", clip(err.Error(), 300))
	}
	if err := c.after.checkNames(); err != nil {
		return composerRefused("the updated %v", clip(err.Error(), 300))
	}
	// A name that is new among the packages installed without the
	// development ones has to be led to by what composer.json requires, by
	// requirements only one package can supply: a package that only a
	// development requirement needs is otherwise placed there through a name
	// it provides.
	var entering []string
	for _, n := range c.after.order {
		if was := c.before.nodes[n.pkg.Name]; !n.pkg.Dev && (was == nil || was.pkg.Dev) {
			entering = append(entering, n.pkg.Name)
		}
	}
	if len(entering) > 0 {
		// The supplier has to be the only one in the whole lock, and be among
		// those packages itself.
		reach := c.after.soleReach(nil, c.after.rootRequire, composerScopeProd, func(*composerLockNode) bool { return true })
		for _, name := range entering {
			if !reach[name] {
				return composerRefused("the update places %s among the packages installed without the development ones, and nothing composer.json requires is shown to lead to it", name)
			}
		}
	}
	for _, sc := range []struct {
		name  string
		roots func(*composerGraph) []composerLink
		in    func(*composerLockNode) bool
	}{
		{"prod", func(g *composerGraph) []composerLink { return g.rootRequire }, composerScopeProd},
		{"all", func(g *composerGraph) []composerLink { return g.rootLinks() }, composerScopeAll},
	} {
		was := c.before.composerOpenEdges(sc.name, sc.roots(c.before), sc.in)
		now := c.after.composerOpenEdges(sc.name, sc.roots(c.after), sc.in)
		var first composerEdgeKey
		found := false
		for k := range now {
			if !was[k] && (!found || k.less(first)) {
				first, found = k, true
			}
		}
		if found {
			return composerRefused("after the update, %s", first)
		}
	}
	// A conflict that was judged to apply is refused whether the update
	// brought it in or not (the original lock was required to have none
	// before the container was started). One that could not be judged is
	// refused when the update brought it in; between packages the update left
	// as they were it is the situation the project was in.
	was, now := c.before.composerConflictHits(), c.after.composerConflictHits()
	if k, ok := firstHit(now, func(_ composerHitKey, judged bool) bool { return judged }); ok {
		return composerRefused("after the update, %s", k)
	}
	if k, ok := firstHit(now, func(k composerHitKey, _ bool) bool { _, old := was[k]; return !old }); ok {
		return composerRefused("after the update, %s, and whether the conflict applies cannot be told", k)
	}
	if err := c.before.overworked(); err != nil {
		return manualFailure(ReasonUnsupportedLockfile, "%v", err)
	}
	return nil
}

// releases checks every version the update brings in on its own, whatever
// the Composer in the work container judged of it.
func (c *composerCheck) releases() *updateFailure {
	in := c.in
	// The names of PHP builds, extensions and libraries that something
	// required before the update.
	had := map[string]bool{}
	for _, l := range c.before.rootLinks() {
		had[l.Name] = true
	}
	for _, n := range c.before.order {
		for _, l := range n.require {
			had[l.Name] = true
		}
	}
	tool := map[string]composerVersion{}
	for name, text := range map[string]string{"composer": in.ComposerVersion, "composer-plugin-api": in.PluginAPI, "composer-runtime-api": in.RuntimeAPI} {
		v, ok := parseComposerVersion(text)
		if !ok || !v.plain() {
			return failedFailure(ReasonUpdateInputInvalid, "the runtime of the update gives %q as its %s, which is not a version number", clip(text, 40), name)
		}
		tool[name] = v
	}
	for _, name := range c.moved {
		n := c.after.nodes[name]
		where := name + " " + n.pkg.Version
		meta, err := c.run.metadata(c.ctx, c.idx, name)
		if err != nil {
			return composerLookupFailure(c.ctx, err, "the Packagist metadata of "+name)
		}
		ids, known := meta.advisoryHits(n.ver)
		switch {
		case len(ids) > 0:
			return composerRefused("the update brings in %s, which the security advisory %s of Packagist affects", where, ids[0])
		case !known:
			return composerRefused("the update brings in %s, and a security advisory Packagist lists for the package has a range that cannot be read", where)
		}
		switch flagged, known := in.Malware.flags(name, n.ver); {
		case flagged:
			return composerRefused("the update brings in %s, which Packagist has flagged as malware", where)
		case !known:
			return composerRefused("the update brings in %s, and what Packagist's list of flagged versions says of the package cannot be read", where)
		}
		if gaps := c.after.composerPHPFits(where, n.require, n.conflict, in.PHP, composerPHPName); len(gaps) > 0 {
			return composerRefused("the update brings in a version the PHP of the project does not fit: %s, and the PHP of the project is %s (from %s)", gaps[0], in.PHPText, in.PHPFrom)
		}
		for _, l := range n.require {
			if (composerPHPName(l.Name) && l.Name != "php" || l.Name == "hhvm") && !had[l.Name] {
				return manualFailure(ReasonComposerFixPHPUnsatisfied, "the update brings in %s, which requires %s, which nothing the project had installed requires, and whether the PHP of the project has it is not known", where, l.Name)
			}
		}
		for _, f := range []struct {
			links    []composerLink
			conflict bool
		}{{n.require, false}, {n.conflict, true}} {
			for _, l := range f.links {
				have, isTool := tool[l.Name]
				if !isTool {
					continue
				}
				want, ok := c.after.constraint(l.Constraint)
				switch {
				case !ok:
					return composerRefused("the update brings in %s, whose requirement on %s (%s) cannot be compared", where, l.Name, clip(l.Constraint, 60))
				case !f.conflict && !want.matches(have):
					return composerRefused("the update brings in %s, which requires %s %s, and the Composer the update ran with has %s", where, l.Name, clip(l.Constraint, 60), have)
				case f.conflict && want.matches(have):
					return composerRefused("the update brings in %s, which conflicts with %s %s, and the Composer the update ran with has %s", where, l.Name, clip(l.Constraint, 60), have)
				}
			}
		}
		if in.HasFlex && strings.HasPrefix(name, "symfony/") && !in.Flex.matches(n.ver) {
			return manualFailure(ReasonComposerFixOutsideRequirement, "the update brings in %s, and extra.symfony.require of composer.json (%s) holds the symfony packages to a range it is outside", where, clip(in.FlexText, 60))
		}
		if n.pkg.Type == "composer-plugin" {
			if was := c.before.nodes[name]; was == nil || was.pkg.Type != "composer-plugin" {
				if _, named := in.Man.AllowPlugins[name]; !named {
					return manualFailure(ReasonComposerPluginAdded, "the update brings in the Composer plugin %s, and config.allow-plugins of composer.json neither allows nor refuses it by name, so an install without a terminal may stop to ask", where)
				}
			}
		}
	}
	return nil
}

// cooldown requires every version the update brings in to be as old as the
// cooldown period of composer.json asks. When some are not, the update waits
// until the youngest is.
func (c *composerCheck) cooldown() *updateFailure {
	period := c.in.CooldownSeconds
	if period <= 0 {
		return nil
	}
	var young []string
	var retry time.Time
	for _, name := range c.moved {
		rel := c.rels[name]
		if !rel.PublishedOK {
			return manualFailure(ReasonComposerReleaseUnverifiable, "Packagist gives no time of publication for %s %s, which the update brings in, so the cooldown period composer.json sets cannot be applied", name, rel.Version)
		}
		if at := rel.Published.Add(time.Duration(period) * time.Second); c.in.Now.Before(at) {
			young = append(young, name+" "+rel.Version)
			if at.After(retry) {
				retry = at
			}
		}
	}
	if len(young) == 0 {
		return nil
	}
	return &updateFailure{category: CategoryDeferred, reason: ReasonReleaseTooNew,
		detail: fmt.Sprintf("%s was published less than %s ago, the cooldown period composer.json sets; it is tried again after %s", strings.Join(firstN(young, 5), ", "), composerPeriodText(period), retry.UTC().Format(time.RFC3339)),
		wait:   &langWaitIntent{Kind: releaseAgeWait, RetryAfter: retry}}
}

// change describes the update.
func (c *composerCheck) change() *ComposerLockChange {
	ch := &ComposerLockChange{}
	versionOf := func(g *composerGraph, name string) string {
		if n := g.nodes[name]; n != nil {
			return n.pkg.Version
		}
		return ""
	}
	for name := range c.target {
		ch.Targets = append(ch.Targets, ComposerPackageChange{Name: name, From: versionOf(c.before, name), To: versionOf(c.after, name)})
	}
	sort.Slice(ch.Targets, func(i, j int) bool { return ch.Targets[i].Name < ch.Targets[j].Name })
	var others []string
	for _, set := range []map[string]bool{c.changed, c.added, c.removed} {
		for name := range set {
			if _, isTarget := c.target[name]; !isTarget {
				others = append(others, name)
			}
		}
	}
	sort.Strings(others)
	for _, name := range others {
		ch.Others = append(ch.Others, ComposerPackageChange{Name: name, From: versionOf(c.before, name), To: versionOf(c.after, name)})
	}
	if was, now := c.in.PluginAPIBefore, c.in.Assembly.After.PluginAPIVersion; was != now {
		ch.PluginAPIFrom, ch.PluginAPITo = was, now
	}
	had := map[string]bool{}
	for _, l := range c.before.rootLinks() {
		had[l.Name] = true
	}
	for _, n := range c.before.order {
		for _, l := range n.require {
			had[l.Name] = true
		}
	}
	ext := map[string]bool{}
	for _, name := range c.moved {
		n := c.after.nodes[name]
		for _, l := range n.require {
			if (strings.HasPrefix(l.Name, "ext-") || strings.HasPrefix(l.Name, "lib-")) && !had[l.Name] {
				ext[l.Name] = true
			}
			if !composerToolNames[l.Name] {
				continue
			}
			old := ""
			if was := c.before.nodes[name]; was != nil {
				for _, o := range was.require {
					if o.Name == l.Name {
						old = o.Constraint
					}
				}
			}
			if old != l.Constraint {
				ch.ComposerRequirements = append(ch.ComposerRequirements, ComposerToolRequirement{Package: name, Version: n.pkg.Version, Name: l.Name, Constraint: l.Constraint})
			}
		}
	}
	for name := range ext {
		ch.NewExtensions = append(ch.NewExtensions, name)
	}
	sort.Strings(ch.NewExtensions)
	return ch
}
