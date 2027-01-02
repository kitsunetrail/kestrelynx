package render

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/diff"
)

// page is what the templates take.
type page struct {
	Template    string // name of the template of the content
	T           texts
	Title, Lead string
	Description string // of the page, for search engines
	Crumbs      []link // after the link to the list
	Meta        []meta
	ListHref    string // "" on the list itself
	SourcesHref string
	SetupHref   string

	Index *indexView
	Image *imageView
	Tag   *tagView
}

type link struct{ Label, Href string }

type meta struct{ Key, Value string }

// newPage fills what follows from the depth of a page: 1 for the list, 2 for an
// image and the sources, 3 for a tag.
func newPage(template string, t texts, depth int) page {
	p := page{
		Template: template,
		T:        t,
		// The language root is also the root the documentation is under.
		SetupHref: strings.Repeat("../", depth) + "documentation/getting-started/",
	}
	p.ListHref = strings.Repeat("../", depth-1)
	p.SourcesHref = p.ListHref + "sources/"
	return p
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// comma formats n with thousands separators.
func comma(n int) string {
	s := strconv.Itoa(n)
	sign := ""
	if strings.HasPrefix(s, "-") {
		sign, s = "-", s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return sign + s
}

func date(created string) string {
	if len(created) < 10 {
		return "-"
	}
	return created[:10]
}

func osName(t data.Tag) string {
	family := t.OSFamily
	if family != "" {
		family = strings.ToUpper(family[:1]) + family[1:]
	}
	if s := strings.TrimSpace(family + " " + t.OSName); s != "" {
		return s
	}
	return "-"
}

func shortDigest(d string) string {
	hex, ok := strings.CutPrefix(d, "sha256:")
	if !ok {
		return "-"
	}
	return "sha256:" + hex[:min(12, len(hex))] + "…"
}

// indexRow is one image in the list.
type indexRow struct {
	Name, Tags, Newest string
}

type indexView struct {
	Rows          []indexRow
	Count         string // every image is shown
	CountTemplate string // "{n}" stands for the number shown
}

func newIndexRow(c catalog) indexRow {
	n := 0
	for _, t := range c.tags {
		if t.Current {
			n++
		}
	}
	r := indexRow{Name: c.image.Name, Tags: comma(n), Newest: "-"}
	if t, ok := c.newestTag(); ok {
		r.Newest = t.Name
	}
	return r
}

func indexPage(t texts, rows []indexRow, generated time.Time) page {
	p := newPage("list", t, 1)
	total := comma(len(rows))
	p.Title = t.XTitle
	p.Lead = fmt.Sprintf(t.XLead, total)
	p.Description = fmt.Sprintf(t.XDesc, total)
	p.Meta = []meta{{t.Updated, day(generated)}, {"", t.Arch}}
	p.Index = &indexView{
		Rows:          rows,
		Count:         fmt.Sprintf(t.XCount, total, total),
		CountTemplate: fmt.Sprintf(t.XCount, total, "{n}"),
	}
	return p
}

func sourcesPage(t texts) page {
	p := newPage("sources", t, 2)
	p.Title, p.Lead, p.Description = t.LTitle, t.LLead, t.LDesc
	p.Crumbs = []link{{Label: t.SourcesMore}}
	return p
}

// share is one bar of resolved, remaining and new CVEs.
type share struct{ Resolved, Remaining, New int }

// diffRow is one row of a table that compares two tags.
type diffRow struct {
	From, To, Released, Kind string

	CVEs, Resolved, Severe, Remaining, New string

	Bar share
}

func newDiffRow(from, to data.Tag) diffRow {
	d := diff.Compare(from, to)
	return diffRow{
		From: from.Name, To: to.Name, Released: date(from.Created),
		CVEs:     comma(from.Counts.Total),
		Resolved: comma(len(d.Resolved)), Severe: comma(d.ResolvedSevere()),
		Remaining: comma(len(d.Remaining)), New: comma(len(d.New)),
		Bar: share{len(d.Resolved), len(d.Remaining), len(d.New)},
	}
}

type currentRow struct {
	Line, Tag, OS                       string
	Total, Critical, High, FixAvailable string
}

type option struct {
	Value, Label string
	On           bool
}

type panel struct {
	Series, Variant string
	Heading         string
	Before, After   string // around the latest tag
	Latest          string
	Rows            []diffRow
	On              bool // selected when the page opens
}

type imageView struct {
	Current []currentRow

	Series, Variants []option
	Past             []panel

	UpgradeVariants []option
	Upgrades        []panel
}

func variantLabel(t texts, v string) string {
	if v == "" {
		return t.DefaultVariant
	}
	return v
}

func currentRows(c catalog) []currentRow {
	var out []currentRow
	for _, series := range c.series {
		line := series // named on its first row only
		for _, variant := range c.variants {
			for _, tag := range c.tags {
				if !tag.Current || tag.Series != series || tag.Variant != variant {
					continue
				}
				out = append(out, currentRow{
					Line: line, Tag: tag.Name, OS: osName(tag),
					Total: comma(tag.Counts.Total), Critical: comma(tag.Counts.Critical),
					High: comma(tag.Counts.High), FixAvailable: comma(tag.Counts.Fixable),
				})
				line = ""
			}
		}
	}
	return out
}

// addPast fills the tables of past tags and the switches that choose one.
func (v *imageView) addPast(t texts, c catalog) {
	for _, series := range c.series {
		for _, variant := range c.variants {
			to, ok := c.current(series, variant)
			past := c.past(series, variant)
			if !ok || len(past) == 0 {
				continue
			}
			name := t.DefaultVariantName
			if variant != "" {
				name = fmt.Sprintf(t.VariantName, variant)
			}
			pn := panel{
				Series: series, Variant: variant,
				Heading: fmt.Sprintf(t.PanelLine, series) + t.PanelSep + fmt.Sprintf(t.PanelVariant, variantLabel(t, variant)),
				Before:  fmt.Sprintf(t.PastToBefore, series, name), Latest: to.Name, After: t.PastToAfter,
			}
			for _, from := range past {
				pn.Rows = append(pn.Rows, newDiffRow(from, to))
			}
			v.Past = append(v.Past, pn)
		}
	}
	if len(v.Past) == 0 {
		return
	}
	// The newest line and the main variant, or else the first panel.
	on := max(0, slices.IndexFunc(v.Past, func(pn panel) bool {
		return pn.Series == c.series[0] && pn.Variant == c.mainVariant()
	}))
	v.Past[on].On = true
	for _, s := range c.series {
		v.Series = append(v.Series, option{s, s, s == v.Past[on].Series})
	}
	for _, vr := range c.variants {
		v.Variants = append(v.Variants, option{vr, variantLabel(t, vr), vr == v.Past[on].Variant})
	}
}

// addUpgrades fills the tables of newer lines and the switch between them.
func (v *imageView) addUpgrades(t texts, c catalog) {
	for _, variant := range c.variants {
		pn := panel{Variant: variant, Heading: fmt.Sprintf(t.PanelVariant, variantLabel(t, variant))}
		for _, pair := range c.upgrades(variant) {
			pn.Rows = append(pn.Rows, newDiffRow(pair[0], pair[1]))
		}
		if len(pn.Rows) > 0 {
			v.Upgrades = append(v.Upgrades, pn)
		}
	}
	if len(v.Upgrades) == 0 {
		return
	}
	on := max(0, slices.IndexFunc(v.Upgrades, func(pn panel) bool { return pn.Variant == c.mainVariant() }))
	v.Upgrades[on].On = true
	for i, pn := range v.Upgrades {
		v.UpgradeVariants = append(v.UpgradeVariants, option{pn.Variant, variantLabel(t, pn.Variant), i == on})
	}
}

func imagePage(c catalog) func(texts) page {
	return func(t texts) page {
		name := c.image.Name
		p := newPage("image", t, 2)
		p.Title = fmt.Sprintf(t.ITitle, name)
		p.Lead = fmt.Sprintf(t.ILead, name)
		p.Description = fmt.Sprintf(t.IDesc, name)
		p.Crumbs = []link{{Label: name}}
		p.Meta = []meta{{t.Source, c.image.Source}, {t.Scanned, day(c.image.EvaluatedAt)}, {"", t.Arch}}
		p.Image = &imageView{Current: currentRows(c)}
		p.Image.addPast(t, c)
		p.Image.addUpgrades(t, c)
		return p
	}
}

type cveRow struct {
	ID, URL, Packages, Severity, Class, EPSS, KEV string
}

// An ID of another form is shown without a link.
var (
	cveIDRE  = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	ghsaIDRE = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)
)

func newCVERow(c data.CVE) cveRow {
	r := cveRow{ID: c.ID, EPSS: "-", KEV: "-"}
	switch {
	case cveIDRE.MatchString(c.ID):
		r.URL = "https://www.cve.org/CVERecord?id=" + c.ID
	case ghsaIDRE.MatchString(c.ID):
		r.URL = "https://github.com/advisories/" + c.ID
	}
	r.Packages = strings.Join(c.Packages[:min(3, len(c.Packages))], ", ")
	if c.PackageCount > 3 {
		r.Packages += " +" + comma(c.PackageCount-3)
	}
	if s := strings.ToLower(c.Severity); s != "" {
		r.Severity = strings.ToUpper(s[:1]) + s[1:]
		if s == "critical" || s == "high" {
			r.Class = "kl-img-sev--" + s
		}
	}
	if c.EPSS != nil {
		r.EPSS = fmt.Sprintf("%.1f%%", *c.EPSS*100)
	}
	if c.KEV {
		r.KEV = "KEV"
	}
	return r
}

type cveTable struct {
	Head, Lead string
	Rows       []cveRow
	More       string // "" when every row is shown
}

func newCVETable(t texts, head, lead string, cves []data.CVE, limit int) cveTable {
	out := cveTable{Head: head, Lead: lead}
	for _, c := range cves[:min(limit, len(cves))] {
		out.Rows = append(out.Rows, newCVERow(c))
	}
	if n := len(cves) - len(out.Rows); n > 0 {
		out.More = fmt.Sprintf(t.More, comma(n))
	}
	return out
}

type tagView struct {
	Total, Critical, High, FixAvailable, Released, OS string

	Targets []diffRow
	Tables  []cveTable
}

func tagPage(c catalog, tag data.Tag, limit int) func(texts) page {
	return func(t texts) page {
		name := c.image.Name
		p := newPage("tag", t, 3)
		p.Title = fmt.Sprintf(t.TTitle, name+":"+tag.Name)
		p.Lead, p.Description = t.TLead, t.TDesc
		p.Crumbs = []link{{Label: name, Href: "../"}, {Label: tag.Name}}
		p.Meta = []meta{
			{t.Source, c.image.Source + ":" + tag.Name},
			{t.Digest, shortDigest(tag.Digest)},
			{t.Scanned, day(c.image.EvaluatedAt)},
		}
		v := &tagView{
			Total: comma(tag.Counts.Total), Critical: comma(tag.Counts.Critical), High: comma(tag.Counts.High),
			FixAvailable: comma(tag.Counts.Fixable), Released: date(tag.Created), OS: osName(tag),
		}
		p.Tag = v

		targets := c.targets(tag)
		kinds := map[targetKind]string{sameLine: t.SameLine, nextLine: t.NextLine, newestLine: t.NewestLine}
		for _, to := range targets {
			r := newDiffRow(tag, to.tag)
			r.Kind = kinds[to.kind]
			v.Targets = append(v.Targets, r)
		}
		add := func(head, lead string, cves []data.CVE) {
			if len(cves) > 0 {
				v.Tables = append(v.Tables, newCVETable(t, head, lead, cves, limit))
			}
		}
		if len(targets) == 0 {
			add(t.InHead, "", tag.CVEs)
		} else {
			to := targets[0].tag
			d := diff.Compare(tag, to)
			add(fmt.Sprintf(t.RHead, to.Name), t.RLead, d.Resolved)
			add(fmt.Sprintf(t.SHead, to.Name), "", d.Remaining)
			add(fmt.Sprintf(t.NHead, to.Name), "", d.New)
		}
		return p
	}
}
