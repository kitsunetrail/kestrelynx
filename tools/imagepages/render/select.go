package render

import (
	"slices"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
)

// catalog is the part of an image the pages show.
type catalog struct {
	image data.Image
	tags  []data.Tag // in the order of the data file
	// series and variants are those of the image that have a shown tag.
	series   []string // newest first
	variants []string
}

// newCatalog leaves out blocked tags and every line and variant that has no
// current tag. The second result lists the tags whose line or variant the
// image does not declare, which are left out too.
func newCatalog(img data.Image) (catalog, []string) {
	c := catalog{image: img}
	var unknown []string
	var usable []data.Tag
	current := map[[2]string]bool{}
	for _, t := range img.Tags {
		if t.Blocked != "" {
			continue
		}
		if !slices.Contains(img.Series, t.Series) || !slices.Contains(img.Variants, t.Variant) {
			unknown = append(unknown, t.Name)
			continue
		}
		usable = append(usable, t)
		if t.Current {
			current[[2]string{t.Series, t.Variant}] = true
		}
	}
	for _, t := range usable {
		if current[[2]string{t.Series, t.Variant}] {
			c.tags = append(c.tags, t)
		}
	}
	for _, s := range img.Series {
		if slices.ContainsFunc(c.tags, func(t data.Tag) bool { return t.Series == s }) {
			c.series = append(c.series, s)
		}
	}
	for _, v := range img.Variants {
		if slices.ContainsFunc(c.tags, func(t data.Tag) bool { return t.Variant == v }) {
			c.variants = append(c.variants, v)
		}
	}
	return c, unknown
}

// current returns the current tag of a line and variant.
func (c catalog) current(series, variant string) (data.Tag, bool) {
	for _, t := range c.tags {
		if t.Current && t.Series == series && t.Variant == variant {
			return t, true
		}
	}
	return data.Tag{}, false
}

// past returns the tags of a line and variant that are not current.
func (c catalog) past(series, variant string) []data.Tag {
	var out []data.Tag
	for _, t := range c.tags {
		if !t.Current && t.Series == series && t.Variant == variant {
			out = append(out, t)
		}
	}
	return out
}

func (c catalog) mainVariant() string {
	if len(c.image.Variants) == 0 || slices.Contains(c.image.Variants, "") {
		return ""
	}
	return c.image.Variants[0]
}

// newestTag is the current tag of the main variant in the newest line of the
// image, the line the update targets call the newest too.
func (c catalog) newestTag() (data.Tag, bool) {
	if len(c.image.Series) == 0 {
		return data.Tag{}, false
	}
	return c.current(c.image.Series[0], c.mainVariant())
}

type targetKind int

const (
	sameLine targetKind = iota
	nextLine
	newestLine
)

type target struct {
	tag  data.Tag
	kind targetKind
}

// targets returns the tags t can be updated to, all of the same variant: the
// latest of its line, of the next newer line and of the newest line.
func (c catalog) targets(t data.Tag) []target {
	var out []target
	add := func(series string, kind targetKind) {
		to, ok := c.current(series, t.Variant)
		if !ok || to.Name == t.Name {
			return
		}
		for i := range out {
			if out[i].tag.Name == to.Name {
				// The next line is also the newest one.
				if out[i].kind == nextLine {
					out[i].kind = kind
				}
				return
			}
		}
		out = append(out, target{to, kind})
	}
	if !t.Current {
		add(t.Series, sameLine)
	}
	// Lines are listed from the newest.
	if i := slices.Index(c.image.Series, t.Series); i > 0 {
		add(c.image.Series[i-1], nextLine)
		add(c.image.Series[0], newestLine)
	}
	return out
}

// upgrades returns the pairs of current tags of a variant that move a line to a
// newer one, the next newer and the newest. The pairs are ordered by the line
// they start from and then by the target, newest first.
func (c catalog) upgrades(variant string) [][2]data.Tag {
	all := c.image.Series
	var out [][2]data.Tag
	for i := 1; i < len(all); i++ {
		from, ok := c.current(all[i], variant)
		if !ok {
			continue
		}
		dsts := []string{all[0]}
		if i > 1 {
			dsts = append(dsts, all[i-1])
		}
		for _, s := range dsts {
			if to, ok := c.current(s, variant); ok {
				out = append(out, [2]data.Tag{from, to})
			}
		}
	}
	return out
}
