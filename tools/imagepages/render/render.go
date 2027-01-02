// Package render writes the image comparison pages into a built site from the
// result files of a scan.
package render

import (
	"bytes"
	_ "embed"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"time"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/config"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
)

// Options configure one run.
type Options struct {
	State  string // state directory of the scan
	Site   string // root of the built site
	Config config.Config
	Log    *slog.Logger // nil discards
}

// Image and tag names become path segments.
var (
	imageNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	tagNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// reservedImages are names a page or file under images/ already has.
var reservedImages = map[string]bool{"sources": true, "index.html": true, "sitemap.xml": true}

//go:embed templates.html
var templatesSource string

// switchView is one row of buttons that chooses between panels.
type switchView struct {
	Label, Key string
	Options    []option
}

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"switchOf": func(label, key string, options []option) switchView { return switchView{label, key, options} },
}).Parse(templatesSource))

// site writes pages in both languages.
type site struct {
	root   string
	en, ja frame
	maps   [2]sitemap // en, ja
}

// Run writes the pages. The frames and all data are checked before the first
// file is written. The list pages replace the frames and are written last, so a
// run that stops halfway can be repeated.
func Run(opts Options) error {
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if opts.Config.CVERows < 1 {
		return errors.New("cve_rows must be at least 1")
	}
	dataDir := filepath.Join(opts.State, "data")
	index, err := data.ReadIndex(filepath.Join(dataDir, "index.json"))
	if err != nil {
		return fmt.Errorf("read index: %w", err)
	}
	s := &site{root: opts.Site}
	if s.en, err = loadFrame(filepath.Join(opts.Site, "images", "index.html"), "en"); err != nil {
		return err
	}
	if s.ja, err = loadFrame(filepath.Join(opts.Site, "ja", "images", "index.html"), "ja"); err != nil {
		return err
	}
	if s.en.urlEN != s.ja.urlEN || s.en.urlJA != s.ja.urlJA {
		return errors.New("the en and ja frames name different pages as each other's translation")
	}

	// First pass: check every image, keeping one in memory at a time.
	var names []string
	seen := map[string]bool{}
	for _, img := range index.Images {
		switch {
		case !imageNameRE.MatchString(img.Name):
			return fmt.Errorf("image name %q must match %s", img.Name, imageNameRE)
		case reservedImages[img.Name]:
			return fmt.Errorf("image name %q is reserved", img.Name)
		case seen[img.Name]:
			return fmt.Errorf("image %q is listed twice", img.Name)
		}
		seen[img.Name] = true
		if !img.Complete {
			log.Info("tags still waiting for their first evaluation, image left out", "image", img.Name, "pending", img.Pending)
			continue
		}
		c, unknown, err := readCatalog(dataDir, img.Name)
		if errors.Is(err, fs.ErrNotExist) {
			log.Warn("no data file, image skipped", "image", img.Name)
			continue
		}
		if err != nil {
			return err
		}
		if len(unknown) > 0 {
			log.Warn("tags of an undeclared line or variant left out", "image", img.Name, "tags", unknown)
		}
		if len(c.tags) == 0 {
			log.Warn("no tag to show, image skipped", "image", img.Name)
			continue
		}
		names = append(names, img.Name)
	}
	if len(names) == 0 {
		return errors.New("no image to show")
	}

	generated := index.GeneratedAt
	s.addURL("", generated)
	pages := 2 // the list and the sources
	var rows []indexRow
	for _, name := range names {
		// The pages and the row of the list come from this one reading.
		c, _, err := readCatalog(dataDir, name)
		if err != nil {
			return err
		}
		if len(c.tags) == 0 {
			return fmt.Errorf("image %s: the data file changed during the run", name)
		}
		rows = append(rows, newIndexRow(c))
		if err := s.write(2, name+"/", c.image.EvaluatedAt, imagePage(c)); err != nil {
			return err
		}
		for _, t := range c.tags {
			if err := s.write(3, name+"/"+t.Name+"/", c.image.EvaluatedAt, tagPage(c, t, opts.Config.CVERows)); err != nil {
				return err
			}
		}
		pages += 1 + len(c.tags)
	}
	if err := s.write(2, "sources/", generated, sourcesPage); err != nil {
		return err
	}
	if err := s.writeSitemaps(); err != nil {
		return err
	}
	if err := s.writePage(1, "", func(t texts) page { return indexPage(t, rows, generated) }); err != nil {
		return err
	}
	log.Info("rendered", "images", len(names), "pages_per_language", pages)
	return nil
}

// readCatalog reads an image and checks its tags.
func readCatalog(dir, name string) (catalog, []string, error) {
	img, err := data.ReadImage(filepath.Join(dir, name+".json"))
	if err != nil {
		return catalog{}, nil, fmt.Errorf("read image %s: %w", name, err)
	}
	img.Name = name
	c, unknown := newCatalog(img)
	if err := checkTags(c); err != nil {
		return catalog{}, nil, fmt.Errorf("image %s: %w", name, err)
	}
	return c, unknown, nil
}

// checkTags reports a tag that cannot have a page of its own.
func checkTags(c catalog) error {
	seen := map[string]bool{}
	for _, t := range c.tags {
		if !tagNameRE.MatchString(t.Name) || t.Name == "index.html" {
			return fmt.Errorf("tag name %q cannot be used as a path", t.Name)
		}
		if seen[t.Name] {
			return fmt.Errorf("tag %q is listed twice", t.Name)
		}
		seen[t.Name] = true
	}
	return nil
}

// write writes a page and lists it in the sitemaps.
func (s *site) write(depth int, path string, modified time.Time, build func(texts) page) error {
	s.addURL(path, modified)
	return s.writePage(depth, path, build)
}

func (s *site) addURL(path string, modified time.Time) {
	for i, base := range []string{s.en.urlEN, s.ja.urlJA} {
		s.maps[i].URLs = append(s.maps[i].URLs, sitemapURL{base + path, day(modified)})
	}
}

// writePage writes images/<path>index.html in both languages.
func (s *site) writePage(depth int, path string, build func(texts) page) error {
	for _, l := range []struct {
		dir   string
		frame frame
		text  texts
	}{{"images", s.en, textEN}, {"ja/images", s.ja, textJA}} {
		p := build(l.text)
		var content bytes.Buffer
		if err := templates.ExecuteTemplate(&content, p.Template, p); err != nil {
			return fmt.Errorf("page %s%s: %w", l.dir, path, err)
		}
		out := l.frame.page(head{depth: depth, title: p.Title, description: p.Description, path: path}, content.String())
		file := filepath.Join(s.root, filepath.FromSlash(l.dir), filepath.FromSlash(path), "index.html")
		if err := data.WriteFileAtomic(file, []byte(out)); err != nil {
			return err
		}
	}
	return nil
}

type sitemap struct {
	XMLName xml.Name     `xml:"http://www.sitemaps.org/schemas/sitemap/0.9 urlset"`
	URLs    []sitemapURL `xml:"url"`
}

type sitemapURL struct {
	Loc     string `xml:"loc"`
	LastMod string `xml:"lastmod"`
}

func (s *site) writeSitemaps() error {
	for i, dir := range []string{"images", filepath.Join("ja", "images")} {
		b, err := xml.MarshalIndent(s.maps[i], "", "  ")
		if err != nil {
			return fmt.Errorf("sitemap: %w", err)
		}
		out := append([]byte(xml.Header), append(b, '\n')...)
		if err := data.WriteFileAtomic(filepath.Join(s.root, dir, "sitemap.xml"), out); err != nil {
			return err
		}
	}
	return nil
}
