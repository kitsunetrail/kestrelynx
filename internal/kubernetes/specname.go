package kubernetes

import (
	"context"
	"sync"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
)

// ImageResolver says what a tag or a digest of a repository is for a platform.
// *registry.Client is one.
type ImageResolver interface {
	Resolve(ctx context.Context, repo, tagOrDigest string, platform inventory.Platform) (registry.Resolution, error)
}

const (
	// maxSpecNameChecks is how many names one listing asks the registry
	// about. The ones left over stay under the name the status reports and
	// are asked about in a later listing.
	maxSpecNameChecks = 20
	// specNameTimeout bounds the registry requests of one listing.
	specNameTimeout = 30 * time.Second
	// maxSpecNamesKept is how many confirmed names are remembered.
	maxSpecNamesKept = 4096
)

// specName is one question to the registry: whether what the spec names in
// the repository (a tag or a digest) is the image of the running digest on
// the platform.
type specName struct {
	repo     string // the normalized repository
	named    string // the spec's digest, or its tag
	running  string // the digest the status reports
	platform inventory.Platform
}

// specNames remembers the names the registry confirmed, and the ones a
// failure was logged for. A confirmed name stays one: it says what the
// container was started from, which a tag that moves afterwards does not
// change, and the registry is not asked again every cycle.
type specNames struct {
	mu        sync.Mutex
	confirmed map[specName]bool
	warned    map[specName]bool
}

func (n *specNames) isConfirmed(k specName) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.confirmed[k]
}

func (n *specNames) confirm(k specName) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.confirmed == nil || len(n.confirmed) >= maxSpecNamesKept {
		n.confirmed = map[specName]bool{}
	}
	n.confirmed[k] = true
}

// firstWarning reports whether no failure was logged for k yet, and notes
// that one is now.
func (n *specNames) firstWarning(k specName) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.warned[k] {
		return false
	}
	if n.warned == nil || len(n.warned) >= maxSpecNamesKept {
		n.warned = map[specName]bool{}
	}
	n.warned[k] = true
	return true
}

// nameAsSpecs gives a container the image name of its Pod spec where its
// status reports another name of the same repository. A runtime that holds
// one image under several tags reports any one of them, so the status may
// name a tag the spec does not. The spec's name is taken only when the
// registry shows it to be the image that runs: the digest the spec names is
// the running one, or the spec's tag and the running digest come to the same
// image manifest for the node's platform. Everything else, and every failure
// to ask, leaves the name the status reports. The init containers the Pod
// describes are named the same way.
func (c *Client) nameAsSpecs(ctx context.Context, containers []inventory.Container) {
	if c.Resolver == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, specNameTimeout)
	defer cancel()
	p := &specNamePass{c: c, ctx: ctx, asked: map[specName]bool{}}
	described := map[*inventory.PodInit]bool{}
	for i := range containers {
		ct := &containers[i]
		if ct.Declared != nil {
			p.name(ct.Name, &ct.Image, ct.Declared.Ref)
		}
		if d := ct.PodInit; d != nil && !described[d] {
			described[d] = true
			for j := range d.Containers {
				if o := &d.Containers[j]; o.HasStatus {
					p.name(ct.Name+" (init container "+o.Name+")", &o.Image, o.Declared.Ref)
				}
			}
		}
	}
	if p.left > 0 {
		c.log().Info("image names of pod specs: some were not compared with the registry in this listing and stay as the status reports them", "left", p.left, "limit", maxSpecNameChecks)
	}
}

// specNamePass is one listing's questions to the registry.
type specNamePass struct {
	c   *Client
	ctx context.Context
	// asked holds the answers of this listing, false for a failure too.
	asked map[specName]bool
	// left counts the names the listing's limit left unasked.
	left int
}

// name rewrites img.Ref to the spec's name when that is confirmed. The
// repository keeps the spelling of the status, as every other container has
// it; the tag and the digest are the spec's. Whichever of the two names is
// not used is kept as img.OtherRef, confirmed or not: a container that is
// named by one in a listing and by the other in a later one is the same
// container of the same workload.
func (p *specNamePass) name(container string, img *inventory.RunningImage, spec string) {
	if spec == "" || img.Ref == "" || inventory.SameReference(spec, img.Ref) {
		return
	}
	repo, ok := inventory.RepositoryOf(img.Ref)
	if !ok {
		return
	}
	key, _ := inventory.RepositoryKey(img.Ref)
	if specKey, ok := inventory.RepositoryKey(spec); !ok || specKey != key {
		return
	}
	tag, digest := inventory.TagOf(spec), inventory.DigestOf(spec)
	if tag == "" && digest == "" {
		tag = "latest"
	}
	name := repo
	if tag != "" {
		name += ":" + tag
	}
	if digest != "" {
		name += "@" + digest
	}
	if name == img.Ref {
		return
	}
	img.OtherRef = name
	d := img.Registry.Digest
	if !img.Platform.Known() || d.Kind != inventory.DigestRegistry || !d.Valid() {
		return
	}
	if pulled, ok := inventory.RepositoryKey(img.Registry.Repository); !ok || pulled != key {
		return
	}
	k := specName{repo: key, named: digest, running: d.String(), platform: inventory.Platform{OS: img.Platform.OS, Architecture: img.Platform.Architecture}}
	if k.named == "" {
		k.named = tag
	}
	if !p.confirmed(k, repo, container, spec, img.Ref) {
		return
	}
	img.Ref, img.OtherRef = name, img.Ref
}

func (p *specNamePass) confirmed(k specName, repo, container, spec, reported string) bool {
	if k.named == k.running || p.c.specNames.isConfirmed(k) {
		return true
	}
	if same, done := p.asked[k]; done {
		return same
	}
	if len(p.asked) >= maxSpecNameChecks {
		p.left++
		return false
	}
	same, err := p.ask(k, repo)
	p.asked[k] = same && err == nil
	switch {
	case err != nil:
		if p.c.specNames.firstWarning(k) {
			p.c.log().Warn("image names of pod specs: the image the spec names could not be compared with the running one; it stays under the name the status reports",
				"container", container, "spec", spec, "reported", reported, "err", err)
		}
		return false
	case same:
		p.c.specNames.confirm(k)
		p.c.log().Info("image names of pod specs: the status reports another name of the image the spec names; the spec's name is used",
			"container", container, "spec", spec, "reported", reported)
	}
	return same
}

// ask compares what the spec names with the running digest in the registry.
func (p *specNamePass) ask(k specName, repo string) (bool, error) {
	named, err := p.c.Resolver.Resolve(p.ctx, repo, k.named, k.platform)
	if err != nil {
		return false, err
	}
	if named.TopDigest == k.running || named.ManifestDigest == k.running {
		return true, nil
	}
	running, err := p.c.Resolver.Resolve(p.ctx, repo, k.running, k.platform)
	if err != nil {
		return false, err
	}
	return named.ManifestDigest != "" && named.ManifestDigest == running.ManifestDigest, nil
}
