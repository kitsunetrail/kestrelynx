package remediation

import (
	"context"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// ImageOrigin says where a running image was built, as far as that is known.
type ImageOrigin string

const (
	// ImageFromRegistry: nothing says the image was built on its host, and
	// nothing leaves the question open.
	ImageFromRegistry ImageOrigin = "registry"
	// ImageFromHost: the image was built on its host.
	ImageFromHost ImageOrigin = "host"
	// ImageFromUnknown: whether the image was built on its host cannot be told.
	ImageFromUnknown ImageOrigin = "unknown"
)

// ImageOrigins continues the pass of the last Plan call and says of every
// running image of the cycle where it was built, keyed as the items of the
// plan are: the reference, "|" and the entity. plan is that call's plan with
// any later changes. An image built on its host is not one a workflow of a
// repository builds, so a rebuild is never requested for the workloads that
// run it.
//
// An image with a plan item that says it was built on its host is. Any other
// image, with an item or without one, is asked the question the plan asks
// before it looks an image up (see locallyBuilt), over every workload that
// runs it, so an image with nothing to fix gets the same answer as one with a
// finding. No registry request is made for it. What that question leaves open
// stays unknown unless a plan item shows a registry answering for the image:
// an image in the host's image store without a registry digest, which was
// not pulled under its name, and a name like a Docker Official Image's, which
// only Docker Hub can tell from one given to a build on the host.
//
// The build sections of the Compose files are read through the pass's GitHub
// reader and caches, within ctx. Without a Plan call the result is empty.
func (p *Planner) ImageOrigins(ctx context.Context, plan Plan) map[string]ImageOrigin {
	out := map[string]ImageOrigin{}
	r := p.last
	if r == nil {
		return out
	}
	r.ctx, r.outer = ctx, nil
	r.addComposeBuilds(r.inputs)

	items := map[string]*Item{}
	for i := range plan.Items {
		if it := &plan.Items[i]; items[it.Key] == nil {
			items[it.Key] = it
		}
	}
	for _, in := range r.inputs {
		ref := in.Scan.Subject.Ref
		if ref == "" {
			ref = in.Scan.Image
		}
		k := ref + "|" + entityString(in.Scan.Subject.Key)
		o := r.imageOrigin(ref, in, items[k])
		// Two scans of one image agree unless one of them could not tell; the
		// more careful answer stands.
		if prev, seen := out[k]; seen && originRank(prev) >= originRank(o) {
			continue
		}
		out[k] = o
	}
	return out
}

func originRank(o ImageOrigin) int {
	switch o {
	case ImageFromHost:
		return 2
	case ImageFromUnknown:
		return 1
	}
	return 0
}

// imageOrigin answers for one running image; it is the image's plan item, nil
// when it has none.
func (r *run) imageOrigin(refStr string, in ImageInput, it *Item) ImageOrigin {
	if it != nil && it.Reason == ReasonLocallyBuilt {
		return ImageFromHost
	}
	ref := ParseImageRef(refStr)
	if ref.Repository == "" || in.Scan.Err != nil {
		// The reference cannot be read, or the scan that says whether the image
		// has a registry digest failed.
		return ImageFromUnknown
	}
	switch verdict, _, _ := r.locallyBuilt(ref, in); verdict {
	case builtLocally:
		return ImageFromHost
	case localUnknown:
		return ImageFromUnknown
	}
	// An image scanned in the host's image store that has no registry digest
	// was not pulled under its name, whatever registry the name says and
	// whatever that registry holds under it.
	source := in.Scan.Source
	if source == "" {
		source = in.Target.Source
	}
	if source == scanner.SourceLocal && len(in.Scan.RegistryDigests) == 0 {
		return ImageFromUnknown
	}
	if registryAnswered(it) {
		return ImageFromRegistry
	}
	// No registry is known to hold the image, and a name like a Docker
	// Official Image's is one a build on the host also gets.
	if isOfficialImage(ref.Repository) {
		return ImageFromUnknown
	}
	return ImageFromRegistry
}

// registryAnswered reports whether the plan item shows that the registry
// holds the image's repository: its tag resolved, or its tags were listed.
// An item that ended before any registry request, or whose request failed,
// does not.
func registryAnswered(it *Item) bool {
	if it == nil {
		return false
	}
	return it.Candidate != nil || it.Reason == ReasonSameContent || it.Reason == ReasonNoNewerTag
}
