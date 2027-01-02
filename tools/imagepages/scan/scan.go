// Package scan runs one collection of the image comparison data: it selects
// the tags, stores the content of new images and evaluates every stored one.
package scan

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/intel"
	imagekind "github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/config"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/evaluate"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/inventory"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/tags"
)

// Registry lists and resolves the tags of a repository.
type Registry interface {
	ListTags(ctx context.Context, repo string) (registry.TagList, error)
	Resolve(ctx context.Context, repo, tagOrDigest string, platform imagekind.Platform) (registry.Resolution, error)
}

// Trivy runs the Trivy commands of a run.
type Trivy interface {
	inventory.Fetcher
	DownloadDB(ctx context.Context) error
	Version(ctx context.Context) (version string, dbUpdatedAt time.Time, err error)
	ScanSBOM(ctx context.Context, path string) ([]byte, error)
}

// Enricher looks up KEV and EPSS data.
type Enricher interface {
	Lookup(ctx context.Context, ids []string) (map[string]intel.Enrichment, intel.Freshness, error)
}

// Refresher loads the advisory data of a language runtime.
type Refresher interface {
	Refresh(ctx context.Context) error
}

// Runner holds what a run needs. State is the only place it writes to.
type Runner struct {
	Config   config.Config
	State    string
	Registry Registry
	// Library returns an official-images library file.
	Library func(ctx context.Context, name string) ([]byte, error)
	// Select chooses the tags of an image from its library file and the
	// registry's tag list.
	Select     func(library []byte, registryTags []string, pastLimit int) (tags.Selection, error)
	Trivy      Trivy
	Intel      Enricher
	Refreshers map[string]Refresher // by name, for the log
	Runtimes   []evaluate.Runtime
	Now        func() time.Time
	// FetchTime is how long a run may spend on storing new contents; zero
	// means no limit.
	FetchTime time.Duration
	Log       *slog.Logger
	// Out receives the warning lines.
	Out io.Writer

	// limited is set once the registry keeps refusing requests for their
	// rate; the run then asks it nothing more.
	limited bool
}

// SelectTags is the tag selection of package tags.
func SelectTags(library []byte, registryTags []string, pastLimit int) (tags.Selection, error) {
	entries, err := tags.ParseLibrary(library)
	if err != nil {
		return tags.Selection{}, err
	}
	return tags.Select(entries, registryTags, pastLimit), nil
}

var platform = imagekind.Platform{OS: "linux", Architecture: "amd64"}

// plan is what a run knows about one image before it fetches anything.
type plan struct {
	img       config.Image
	selection tags.Selection
	// resolved holds the digest each selected tag points to now, "" when the
	// registry did not answer.
	resolved []string
	// previous maps a tag to the digest the data file in place was made from.
	previous map[string]string
	err      error
}

// Run processes images, fetching at most newDigests image contents for the
// first time, and writes the run summary. keep names the images whose entry
// of the previous summary stays when this run does not process them. Run
// returns an error when the setup failed, the summary could not be written or
// no image could be evaluated.
func (r *Runner) Run(ctx context.Context, images []config.Image, keep []string, newDigests int) error {
	r.limited = false
	if err := r.Trivy.DownloadDB(ctx); err != nil {
		return fmt.Errorf("download vulnerability database: %w", err)
	}
	version, dbUpdatedAt, err := r.Trivy.Version(ctx)
	if err != nil {
		return err
	}
	// Without its advisories a runtime goes unchecked, and the counts of its
	// images would come out too low.
	for name, rf := range r.Refreshers {
		if err := rf.Refresh(ctx); err != nil {
			return fmt.Errorf("load %s advisories: %w", name, err)
		}
	}

	indexPath := filepath.Join(r.State, "data", "index.json")
	previousIndex, err := data.ReadIndex(indexPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read the previous summary: %w", err)
	}

	store := inventory.Store{Dir: filepath.Join(r.State, "inventory")}
	plans := make([]*plan, len(images))
	for i, img := range images {
		plans[i] = r.plan(ctx, img)
	}
	r.fetch(ctx, store, plans, newDigests)

	index := data.Index{TrivyVersion: version, DBUpdatedAt: dbUpdatedAt, Images: []data.IndexImage{}}
	complete := map[string]bool{}
	for _, entry := range previousIndex.Images {
		complete[entry.Name] = entry.Complete
	}
	evaluated := 0
	for _, p := range plans {
		path := filepath.Join(r.State, "data", p.img.Name+".json")
		entry := data.IndexImage{Name: p.img.Name}
		var result data.Image
		err := p.err
		if err == nil {
			result, entry.Pending, err = r.image(ctx, store, p)
		}
		if err == nil {
			err = data.WriteImage(path, result)
		}
		if err != nil {
			entry.Error = err.Error()
			r.warn("image %s: %v", p.img.Name, err)
			if previous, rerr := data.ReadImage(path); rerr == nil {
				entry.EvaluatedAt = previous.EvaluatedAt
			}
		} else {
			entry.OK = true
			entry.EvaluatedAt = result.EvaluatedAt
			evaluated++
			// While the content of some tag is not known, the stored content
			// that the results do not name may be that tag's.
			if !p.unknown() {
				if err := store.Prune(p.img.Name, digestsOf(result)); err != nil {
					r.Log.Warn("prune failed", "image", p.img.Name, "err", err)
				}
			}
		}
		entry.Complete = complete[p.img.Name] || entry.OK && entry.Pending == 0
		index.Images = append(index.Images, entry)
	}
	for _, entry := range previousIndex.Images {
		processed := slices.ContainsFunc(images, func(i config.Image) bool { return i.Name == entry.Name })
		if !processed && slices.Contains(keep, entry.Name) {
			entry.OK = false
			index.Images = append(index.Images, entry)
		}
	}

	index.GeneratedAt = r.Now().UTC()
	if err := data.WriteIndex(indexPath, index); err != nil {
		return fmt.Errorf("write index: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if evaluated == 0 {
		return errors.New("no image could be evaluated")
	}
	return nil
}

// warn prints a warning line in the form GitHub Actions picks up.
func (r *Runner) warn(format string, args ...any) {
	msg := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(fmt.Sprintf(format, args...))
	fmt.Fprintf(r.Out, "::warning::%s\n", msg)
}

// plan selects the tags of one image and asks the registry what they point
// to.
func (r *Runner) plan(ctx context.Context, img config.Image) *plan {
	p := &plan{img: img, previous: map[string]string{}}
	if r.limited {
		p.err = errors.New("the registry keeps limiting requests")
		return p
	}
	library, err := r.Library(ctx, img.Library)
	if err != nil {
		p.err = fmt.Errorf("library file: %w", err)
		return p
	}
	list, err := r.Registry.ListTags(ctx, img.Source)
	if err != nil {
		r.noteLimit(err)
		p.err = fmt.Errorf("list tags: %w", err)
		return p
	}
	if list.Truncated {
		// Past tags would be missing from a partial list.
		p.err = fmt.Errorf("list tags: the list of %s is longer than %d pages", img.Source, list.Pages)
		return p
	}
	if p.selection, err = r.Select(library, list.Tags, r.Config.PastTags); err != nil {
		p.err = fmt.Errorf("select tags: %w", err)
		return p
	}
	// A current tag the registry does not list yet, or a list that came back
	// short, would drop tags that the data file in place has.
	for _, t := range p.selection.Tags {
		if t.Current && !slices.Contains(list.Tags, t.Name) {
			p.err = fmt.Errorf("the registry does not list the current tag %s", t.Name)
			return p
		}
	}
	previous, err := data.ReadImage(filepath.Join(r.State, "data", img.Name+".json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		p.err = fmt.Errorf("read the previous results: %w", err)
		return p
	}
	for _, t := range previous.Tags {
		p.previous[t.Name] = t.Digest
	}
	if err := checkList(list.Tags, previous); err != nil {
		p.err = err
		return p
	}
	p.resolved = make([]string, len(p.selection.Tags))
	day := r.Now().UTC().Unix() / (24 * 60 * 60)
	for i, t := range p.selection.Tags {
		// A past tag is no longer rebuilt, so the registry is asked about it
		// again only now and then.
		if digest := p.previous[t.Name]; digest != "" && !t.Current && !recheck(img.Name, t.Name, day) {
			p.resolved[i] = digest
			continue
		}
		if r.limited || ctx.Err() != nil {
			break
		}
		res, err := r.Registry.Resolve(ctx, img.Source, t.Name, platform)
		if err != nil {
			r.Log.Warn("resolve failed", "image", img.Name, "tag", t.Name, "err", err)
			r.noteLimit(err)
			continue
		}
		p.resolved[i] = res.ManifestDigest
	}
	return p
}

// unknown reports whether the run knows no content for some selected tag:
// the registry was not asked about it or did not answer, and the previous
// results do not have it.
func (p *plan) unknown() bool {
	for i, t := range p.selection.Tags {
		if p.resolved[i] == "" && p.previous[t.Name] == "" {
			return true
		}
	}
	return false
}

// recheckDays is the number of days after which a past tag is asked about
// again.
const recheckDays = 7

// recheck spreads the past tags over the days, so that each day asks about a
// share of them.
func recheck(image, tag string, day int64) bool {
	h := fnv.New32a()
	h.Write([]byte(image + ":" + tag))
	return (int64(h.Sum32())+day)%recheckDays == 0
}

// noteLimit stops the run from asking the registry anything more once a
// request stays refused for its rate after the retries: the waits of every
// further request would add up to hours.
func (r *Runner) noteLimit(err error) {
	var limited *registry.RateLimitedError
	if errors.As(err, &limited) && !r.limited {
		r.limited = true
		r.warn("the registry keeps limiting requests; the tags not asked about keep their stored content")
	}
}

// checkList refuses a tag list that lacks a tag of the previous results: the
// list came back short, and selecting from it would replace such tags with
// older ones. A registry does not take the tags of these images away; if one
// ever does, the image stays as it is until its data file is removed.
func checkList(list []string, previous data.Image) error {
	for _, t := range previous.Tags {
		if !slices.Contains(list, t.Name) {
			return fmt.Errorf("the registry does not list the tag %s of the previous results", t.Name)
		}
	}
	return nil
}

// fetch stores the contents that are not stored yet, up to newDigests of
// them. The current tags of every image come before any past tag, as a
// release line without its current tag has nothing to compare with.
func (r *Runner) fetch(ctx context.Context, store inventory.Store, plans []*plan, newDigests int) {
	if r.limited {
		return
	}
	budget := &inventory.Budget{Remaining: newDigests}
	failed := map[string]bool{} // image and digest
	start := r.Now()
	for _, current := range []bool{true, false} {
		for _, p := range plans {
			if p.err != nil {
				continue
			}
			for i, t := range p.selection.Tags {
				digest := p.resolved[i]
				key := p.img.Name + "@" + digest
				if t.Current != current || digest == "" || failed[key] {
					continue
				}
				if ctx.Err() != nil {
					return
				}
				if r.FetchTime > 0 && r.Now().Sub(start) > r.FetchTime && budget.Remaining > 0 {
					r.Log.Warn("time for storing new contents is up", "left", budget.Remaining)
					budget.Remaining = 0
				}
				if _, err := store.Ensure(ctx, r.Trivy, budget, p.img.Name, p.img.Source, digest); err != nil {
					failed[key] = true
					r.Log.Warn("fetch failed", "image", p.img.Name, "tag", t.Name, "err", err)
				}
			}
		}
	}
}

// digestsOf returns the digests the result was made from.
func digestsOf(result data.Image) []string {
	var digests []string
	for _, t := range result.Tags {
		digests = append(digests, t.Digest)
	}
	return digests
}

// image evaluates one image. pending is the number of selected tags that are
// left out because no content of theirs is stored. A tag whose present
// content is not stored yet is evaluated from the content the data file in
// place was made from.
func (r *Runner) image(ctx context.Context, store inventory.Store, p *plan) (result data.Image, pending int, err error) {
	img := p.img
	result = data.Image{
		Name:     img.Name,
		Source:   img.Source,
		Series:   append([]string{}, p.selection.Series...),
		Variants: append([]string{}, p.selection.Variants...),
		Tags:     []data.Tag{},
	}
	evaluations := map[string]evaluate.Result{} // by digest
	for i, t := range p.selection.Tags {
		digest, err := stored(store, img.Name, p.resolved[i], p.previous[t.Name])
		if err != nil {
			return result, pending, fmt.Errorf("stored content of %s: %w", t.Name, err)
		}
		if digest == "" {
			// A tag of the previous results has lost its stored content;
			// leaving it out would drop it from the results.
			if _, had := p.previous[t.Name]; had {
				return result, pending, fmt.Errorf("the stored content of %s is missing", t.Name)
			}
			pending++
			continue
		}
		ev, ok := evaluations[digest]
		if !ok {
			if ev, err = r.evaluate(ctx, store, img.Name, digest); err != nil {
				return result, pending, fmt.Errorf("evaluate %s: %w", t.Name, err)
			}
			if len(ev.Unchecked) > 0 {
				r.Log.Warn("runtime not checked", "image", img.Name, "tag", t.Name, "runtimes", ev.Unchecked)
			}
			evaluations[digest] = ev
		}
		result.Tags = append(result.Tags, r.tag(img.Name, t, digest, ev))
	}
	if len(result.Tags) == 0 {
		return result, pending, fmt.Errorf("none of the %d selected tags has a stored SBOM", len(p.selection.Tags))
	}

	var ids []string
	seen := map[string]bool{}
	for _, t := range result.Tags {
		for _, c := range t.CVEs {
			if !seen[c.ID] {
				seen[c.ID] = true
				ids = append(ids, c.ID)
			}
		}
	}
	found, fresh, err := r.Intel.Lookup(ctx, ids)
	if err != nil {
		return result, pending, fmt.Errorf("KEV and EPSS data: %w", err)
	}
	if !fresh.KEVOK || !fresh.EPSSOK {
		return result, pending, fmt.Errorf("KEV and EPSS data is incomplete (KEV %t, EPSS %t)", fresh.KEVOK, fresh.EPSSOK)
	}
	for i := range result.Tags {
		evaluate.ApplyIntel(result.Tags[i].CVEs, found)
	}
	result.EvaluatedAt = r.Now().UTC()
	return result, pending, nil
}

// stored returns the first of digests whose content is stored, "" when none
// is.
func stored(store inventory.Store, image string, digests ...string) (string, error) {
	for _, digest := range digests {
		if digest == "" {
			continue
		}
		has, err := store.Has(image, digest)
		if err != nil {
			return "", err
		}
		if has {
			return digest, nil
		}
	}
	return "", nil
}

// evaluate runs Trivy on the stored SBOM of one image content.
func (r *Runner) evaluate(ctx context.Context, store inventory.Store, image, digest string) (evaluate.Result, error) {
	var none evaluate.Result
	meta, err := store.Meta(image, digest)
	if err != nil {
		return none, err
	}
	tmp := filepath.Join(r.State, "cache", "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return none, err
	}
	f, err := os.CreateTemp(tmp, "sbom-*.cdx.json")
	if err != nil {
		return none, err
	}
	defer os.Remove(f.Name())
	err = store.Extract(image, digest, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return none, err
	}
	raw, err := r.Trivy.ScanSBOM(ctx, f.Name())
	if err != nil {
		return none, err
	}
	return evaluate.Report(raw, meta, r.Runtimes)
}

// tag builds the entry of one tag. The results of a tag with a data source
// that is not allowed are withheld.
func (r *Runner) tag(image string, t tags.Tag, digest string, ev evaluate.Result) data.Tag {
	out := data.Tag{
		Name: t.Name, Version: t.Version, Series: t.Series, Variant: t.Variant, Current: t.Current,
		Digest:  digest,
		Sources: []string{},
		CVEs:    []data.CVE{},
	}
	if denied := evaluate.Disallowed(ev.Sources, r.Config.AllowedSources); len(denied) > 0 {
		out.Blocked = "data sources not allowed: " + strings.Join(denied, ", ")
		r.warn("image %s: tag %s blocked: %s", image, t.Name, out.Blocked)
		return out
	}
	out.Created = ev.Created
	out.OSFamily, out.OSName, out.OSEOSL = ev.OSFamily, ev.OSName, ev.OSEOSL
	out.Sources = append(out.Sources, ev.Sources...)
	// Tags sharing a digest each get their own slice, as ApplyIntel sorts it.
	out.CVEs = append(out.CVEs, ev.CVEs...)
	out.Counts = evaluate.Count(out.CVEs)
	return out
}
