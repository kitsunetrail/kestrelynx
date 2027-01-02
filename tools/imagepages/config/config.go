// Package config reads the image list and limits of the imagepages tool.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the content of images.yml.
type Config struct {
	PastTags         int      `yaml:"past_tags"`
	NewDigestsPerRun int      `yaml:"new_digests_per_run"`
	AllowedSources   []string `yaml:"allowed_sources"`
	CVERows          int      `yaml:"cve_rows"` // rows of a CVE table on a tag page
	Images           []Image  `yaml:"images"`
}

// Image is one image the pages cover.
type Image struct {
	Name    string `yaml:"name"`
	Source  string `yaml:"source"`  // registry repository
	Library string `yaml:"library"` // official-images library file name
	Stage   int    `yaml:"stage"`
}

// nameRE keeps names usable as a file name and a URL path segment.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// Load reads and validates a configuration file.
func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	c, err := Parse(b)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return c, nil
}

// Parse decodes and validates a configuration. Unknown keys are errors.
func Parse(b []byte) (Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, err
	}
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) validate() error {
	if c.PastTags < 0 {
		return errors.New("past_tags must not be negative")
	}
	if c.NewDigestsPerRun < 0 {
		return errors.New("new_digests_per_run must not be negative")
	}
	if c.CVERows < 1 {
		return errors.New("cve_rows must be at least 1")
	}
	seen := map[string]bool{}
	for i, img := range c.Images {
		switch {
		case !nameRE.MatchString(img.Name):
			return fmt.Errorf("images[%d]: name %q must match %s", i, img.Name, nameRE)
		case img.Name == "index":
			// data/index.json is the run summary.
			return fmt.Errorf("images[%d]: name %q is reserved", i, img.Name)
		case seen[img.Name]:
			return fmt.Errorf("images[%d]: duplicate name %q", i, img.Name)
		case strings.TrimSpace(img.Source) == "":
			return fmt.Errorf("image %s: source is empty", img.Name)
		case !nameRE.MatchString(img.Library):
			// The library name becomes part of a URL.
			return fmt.Errorf("image %s: library %q must match %s", img.Name, img.Library, nameRE)
		}
		seen[img.Name] = true
	}
	return nil
}
