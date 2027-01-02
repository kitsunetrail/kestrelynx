package render

import (
	"errors"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"
)

const marker = "<!-- kl-images:content -->"

// metaElement is a meta element that carries the title or the description.
type metaElement struct {
	description bool
	re          *regexp.Regexp
}

func newMetaElement(key string, description bool) metaElement {
	re := regexp.MustCompile(`(<meta (?:name|property)="` + regexp.QuoteMeta(key) + `" content=")[^"]*(")`)
	return metaElement{description, re}
}

var metaElements = []metaElement{
	newMetaElement("description", true),
	newMetaElement("og:title", false),
	newMetaElement("og:description", true),
	newMetaElement("og:image:alt", false),
	newMetaElement("twitter:title", false),
	newMetaElement("twitter:description", true),
	newMetaElement("twitter:image:alt", false),
}

var (
	titleRE     = regexp.MustCompile(`<title>([^<]*)</title>`)
	canonicalRE = regexp.MustCompile(`<link rel="canonical" href="([^"]*)">`)
	alternateRE = regexp.MustCompile(`<link rel="alternate" href="([^"]*)" hreflang="(en|ja)">`)
	prevNextRE  = regexp.MustCompile(`[ \t]*<link rel="(?:prev|next)"[^>]*>\n?`)
	ogURLRE     = regexp.MustCompile(`<meta property="og:url" content="([^"]*)"`)
	langLinkRE  = regexp.MustCompile(`<a href="([^"]*)" hreflang="(en|ja)"`)
	relativeRE  = regexp.MustCompile(`(\s(?:href|src)=")(\.\.?(?:/[^"]*)?")`)
	urlAttrRE   = regexp.MustCompile(`(?i)\s(?:href|src)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]*)`)
	urlValueRE  = regexp.MustCompile(`^\s(?:href|src)="([^"]*)"$`)
	absoluteRE  = regexp.MustCompile(`^(?:https?:|mailto:|data:|#)`)
	configRE    = regexp.MustCompile(`(?s)<script id="__config" type="application/json">.*?</script>`)
)

// The files of these pages, as the frame refers to them.
var ownFiles = []string{
	`href="../assets/imagepages/imagepages.css"`,
	`src="../assets/imagepages/imagepages.js"`,
}

const (
	scopeExpr    = `__md_scope=new URL("..",location)`
	configBase   = `"base": ".."`
	configSearch = `"search": "../`
)

// frame is the page MkDocs built for one language, around which every page of
// that language is written.
type frame struct {
	html         string
	titleSuffix  string // from the last " - " of the title
	urlEN, urlJA string // of the frame page in each language
}

// loadFrame reads a frame and checks that everything a page rewrites is there.
func loadFrame(path, lang string) (frame, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return frame{}, fmt.Errorf("read frame: %w", err)
	}
	f, err := parseFrame(string(b), lang)
	if err != nil {
		return frame{}, fmt.Errorf("frame %s: %w", path, err)
	}
	return f, nil
}

func parseFrame(s, lang string) (frame, error) {
	f := frame{html: s}
	if n := strings.Count(s, marker); n != 1 {
		return f, fmt.Errorf("want the marker %s once, found %d", marker, n)
	}
	m := titleRE.FindStringSubmatch(s)
	if m == nil {
		return f, errors.New("no <title>")
	}
	i := strings.LastIndex(m[1], " - ")
	if i < 0 {
		return f, fmt.Errorf("title %q has no \" - \"", m[1])
	}
	f.titleSuffix = m[1][i:]
	for _, e := range metaElements {
		if !e.re.MatchString(s) {
			return f, fmt.Errorf("no meta element matching %s", e.re)
		}
	}
	for _, a := range alternateRE.FindAllStringSubmatch(s, -1) {
		if a[2] == "en" {
			f.urlEN = a[1]
		} else {
			f.urlJA = a[1]
		}
	}
	if !strings.HasSuffix(f.urlEN, "/images/") || !strings.HasSuffix(f.urlJA, "/images/") {
		return f, errors.New("no alternate links to the en and ja images pages")
	}
	c := canonicalRE.FindStringSubmatch(s)
	if c == nil {
		return f, errors.New("no canonical link")
	}
	own := f.urlEN
	if lang == "ja" {
		own = f.urlJA
	}
	if c[1] != own {
		return f, fmt.Errorf("canonical %q differs from the %s alternate %q", c[1], lang, own)
	}
	if og := ogURLRE.FindStringSubmatch(s); og == nil || og[1] != own {
		return f, fmt.Errorf("no og:url with %q", own)
	}
	links := map[string]string{}
	for _, l := range langLinkRE.FindAllStringSubmatch(s, -1) {
		links[l[2]] = l[1]
	}
	if links["en"] != f.urlEN || links["ja"] != f.urlJA {
		return f, errors.New("the language links differ from the alternate links")
	}
	// Every URL is either moved with the page or left as it is. MkDocs writes
	// the attributes in one form; another form means its output has changed.
	for _, a := range urlAttrRE.FindAllString(s, -1) {
		v := urlValueRE.FindStringSubmatch(a)
		if v == nil {
			return f, fmt.Errorf("the attribute%s is not written as name=\"value\"", a)
		}
		if !relativeRE.MatchString(a) && !absoluteRE.MatchString(v[1]) {
			return f, fmt.Errorf("the URL %q is neither absolute nor starts with a dot", v[1])
		}
	}
	for _, own := range ownFiles {
		if !strings.Contains(s, own) {
			return f, fmt.Errorf("no %s", own)
		}
	}
	cfg := configRE.FindString(s)
	if !strings.Contains(cfg, configBase) || !strings.Contains(cfg, configSearch) {
		return f, errors.New("no __config with base and search")
	}
	if !strings.Contains(s, scopeExpr) {
		return f, errors.New("no __md_scope")
	}
	return f, nil
}

// head is what differs in the frame between pages.
type head struct {
	depth              int // directories below the language root: 1 for images/
	title, description string
	path               string // below images/, "" or ending in "/"
}

// page returns the frame rewritten for one page, with content in place of the
// marker.
func (f frame) page(h head, content string) string {
	s := prevNextRE.ReplaceAllString(f.html, "")

	// The frame is one directory below the language root.
	up := strings.Repeat("../", h.depth-1)
	s = relativeRE.ReplaceAllString(s, "${1}"+up+"${2}")
	s = configRE.ReplaceAllStringFunc(s, func(cfg string) string {
		cfg = strings.Replace(cfg, configBase, `"base": "`+up+`.."`, 1)
		return strings.Replace(cfg, configSearch, `"search": "`+up+`../`, 1)
	})
	s = strings.Replace(s, scopeExpr, `__md_scope=new URL("`+up+`..",location)`, 1)

	s = titleRE.ReplaceAllLiteralString(s, "<title>"+html.EscapeString(h.title)+f.titleSuffix+"</title>")
	for _, e := range metaElements {
		v := h.title
		if e.description {
			v = h.description
		}
		s = e.re.ReplaceAllStringFunc(s, func(el string) string {
			m := e.re.FindStringSubmatch(el)
			return m[1] + html.EscapeString(v) + m[2]
		})
	}

	// Canonical, alternate, og:url and the language links of the header.
	s = strings.NewReplacer(
		`"`+f.urlEN+`"`, `"`+html.EscapeString(f.urlEN+h.path)+`"`,
		`"`+f.urlJA+`"`, `"`+html.EscapeString(f.urlJA+h.path)+`"`,
	).Replace(s)

	return strings.Replace(s, marker, content, 1)
}
