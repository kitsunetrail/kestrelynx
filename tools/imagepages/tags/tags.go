// Package tags decides which tags of a public image the comparison pages
// cover: the current tags an official-images library file defines, and a
// bounded number of past tags from the registry for each release line and
// variant.
package tags

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Entry is one entry of an official-images library file: one image content
// with its aliases.
type Entry struct {
	// Aliases are the entry's Tags followed by its SharedTags, in file order.
	Aliases []string
	// Architectures are the entry's own architectures, or the file's default
	// ones, or amd64 when neither is given.
	Architectures []string
}

// Tag is one tag the pages cover.
type Tag struct {
	Name    string // the tag as pulled, e.g. "26.15.1-alpine"
	Version string // the numeric version, e.g. "26.15.1"
	Series  string // the release line, e.g. "26"
	Variant string // the part after the version without its leading "-", e.g. "alpine"; "" is the default variant
	Current bool   // true for the newest tag of its series and variant
}

// Selection is the set of tags chosen for one image.
type Selection struct {
	Series   []string // newest first
	Variants []string // in library file order; "" is the default variant
	Tags     []Tag    // grouped by series (newest first), then variant (Variants order), then version (newest first)
}

// ParseLibrary reads an official-images library file.
func ParseLibrary(data []byte) ([]Entry, error) {
	paragraphs, err := parseParagraphs(data)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	// The first paragraph is the file header.
	for i := 1; i < len(paragraphs); i++ {
		p := paragraphs[i]
		tags, hasTags := p["Tags"]
		shared, hasShared := p["SharedTags"]
		if !hasTags && !hasShared {
			continue
		}
		architectures := splitList(p["Architectures"])
		if len(architectures) == 0 {
			architectures = splitList(paragraphs[0]["Architectures"])
		}
		if len(architectures) == 0 {
			architectures = []string{"amd64"}
		}
		entries = append(entries, Entry{
			Aliases:       append(splitList(tags), splitList(shared)...),
			Architectures: architectures,
		})
	}
	if len(entries) == 0 {
		return nil, errors.New("library file has no entries")
	}
	return entries, nil
}

// parseParagraphs splits the file into blank-line separated sets of
// "Key: value" lines. Comment lines are skipped.
func parseParagraphs(data []byte) ([]map[string]string, error) {
	var paragraphs []map[string]string
	var current map[string]string
	key := ""
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, " \t\r")
		switch {
		case line == "":
			current, key = nil, ""
		case strings.HasPrefix(line, "#"):
		case line[0] == ' ' || line[0] == '\t':
			if key == "" {
				return nil, fmt.Errorf("library file line %d: continuation line without a key", i+1)
			}
			current[key] += " " + strings.TrimSpace(line)
		default:
			name, value, found := strings.Cut(line, ":")
			if !found || name == "" {
				return nil, fmt.Errorf("library file line %d: not a \"Key: value\" line", i+1)
			}
			if current == nil {
				current = map[string]string{}
				paragraphs = append(paragraphs, current)
			}
			key = name
			current[key] = strings.TrimSpace(value)
		}
	}
	return paragraphs, nil
}

// splitList splits a comma separated value, dropping empty items.
func splitList(value string) []string {
	var items []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

// Select chooses the current tags from the library entries and up to
// pastLimit past tags for each series and variant from the registry's tag
// list.
func Select(entries []Entry, registryTags []string, pastLimit int) Selection {
	current := currentTags(entries)

	var sel Selection
	for _, tag := range current {
		if !slices.Contains(sel.Series, tag.Series) {
			sel.Series = append(sel.Series, tag.Series)
		}
		if !slices.Contains(sel.Variants, tag.Variant) {
			sel.Variants = append(sel.Variants, tag.Variant)
		}
	}
	slices.SortStableFunc(sel.Series, func(a, b string) int { return compareVersions(b, a) })

	for _, series := range sel.Series {
		for _, variant := range sel.Variants {
			for _, tag := range current {
				if tag.Series == series && tag.Variant == variant {
					sel.Tags = append(sel.Tags, tag)
					sel.Tags = append(sel.Tags, pastTags(tag, registryTags, pastLimit)...)
				}
			}
		}
	}
	return sel
}

// candidate is a library entry that takes part in the selection.
type candidate struct {
	representative alias
	// considered are the entry's aliases that are versioned, final and do not
	// name an OS release.
	considered []alias
}

// newCandidate reports false for an entry that is not covered.
func newCandidate(entry Entry) (candidate, bool) {
	if !slices.Contains(entry.Architectures, "amd64") {
		return candidate{}, false
	}
	var c candidate
	detail, detailPrerelease := 0, false
	for _, name := range entry.Aliases {
		if developmentChannels[name] {
			return candidate{}, false
		}
		a, ok := splitAlias(name)
		if !ok {
			continue
		}
		// The most detailed versions of all aliases tell whether the content
		// is a prerelease, even when coarser aliases do not say so.
		switch n := componentCount(a.version); {
		case n > detail:
			detail, detailPrerelease = n, a.prerelease
		case n == detail:
			detailPrerelease = detailPrerelease || a.prerelease
		}
		if !a.prerelease && !a.namesOSRelease() {
			c.considered = append(c.considered, a)
		}
	}
	if len(c.considered) == 0 || detailPrerelease {
		return candidate{}, false
	}
	c.representative = c.considered[0]
	for _, a := range c.considered[1:] {
		best := c.representative
		n, m := componentCount(a.version), componentCount(best.version)
		if n > m || (n == m && len(a.variant) < len(best.variant)) {
			c.representative = a
		}
	}
	return c, true
}

// series is the shortest version among the entry's aliases of its own variant
// that no entry of another version falls under, or the entry's own version.
func (c candidate) series(all []candidate) string {
	own := c.representative.version
	series := own
	for _, a := range c.considered {
		if a.variant != c.representative.variant || componentCount(a.version) >= componentCount(series) {
			continue
		}
		shared := slices.ContainsFunc(all, func(other candidate) bool {
			version := other.representative.version
			return version != own && strings.HasPrefix(version, a.version+".")
		})
		if !shared {
			series = a.version
		}
	}
	return series
}

// currentTags returns one tag for each series and variant, in file order.
func currentTags(entries []Entry) []Tag {
	var candidates []candidate
	for _, entry := range entries {
		if c, ok := newCandidate(entry); ok {
			candidates = append(candidates, c)
		}
	}
	all := make([]Tag, len(candidates))
	newest := map[[2]string]int{} // series and variant to index in all
	for i, c := range candidates {
		r := c.representative
		all[i] = Tag{Name: r.name, Version: r.version, Series: c.series(candidates), Variant: r.variant, Current: true}
		key := [2]string{all[i].Series, all[i].Variant}
		if j, ok := newest[key]; !ok || compareVersions(all[i].Version, all[j].Version) > 0 {
			newest[key] = i
		}
	}
	var tags []Tag
	for i, tag := range all {
		if newest[[2]string{tag.Series, tag.Variant}] == i {
			tags = append(tags, tag)
		}
	}
	return tags
}

// pastTags returns up to limit registry tags of the current tag's series,
// variant and version precision that are older than it, newest first.
func pastTags(current Tag, registryTags []string, limit int) []Tag {
	if limit <= 0 {
		return nil
	}
	var past []Tag
	for _, name := range registryTags {
		a, ok := splitAlias(name)
		if !ok || a.prerelease || a.variant != current.Variant ||
			!strings.HasPrefix(a.version, current.Series+".") ||
			componentCount(a.version) != componentCount(current.Version) ||
			compareVersions(a.version, current.Version) >= 0 {
			continue
		}
		past = append(past, Tag{Name: name, Version: a.version, Series: current.Series, Variant: current.Variant})
	}
	// The name breaks ties, which also puts repeated names next to each other.
	slices.SortFunc(past, func(a, b Tag) int {
		if n := compareVersions(b.Version, a.Version); n != 0 {
			return n
		}
		return strings.Compare(a.Name, b.Name)
	})
	past = slices.Compact(past)
	return past[:min(limit, len(past))]
}
