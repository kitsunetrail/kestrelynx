package main

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// A ruby row is run in a work Pod like the Rust one: the official image's
// repository names it, it declares no volume, and the gem directory the image
// leaves open to everyone is left alone because the root of the Pod is read
// only.
func TestKubernetesRunsTheRubyRows(t *testing.T) {
	imageFor := kubernetesImageFor("", "linux/amd64")
	seen := 0
	for _, spec := range worker.Runtimes() {
		if spec.Kind != worker.KindRuby || !spec.HasImage() {
			continue
		}
		seen++
		if cover, ok := kubernetesCover(spec); !ok || cover != "" {
			t.Errorf("%s: cover %q, %v", spec.ID, cover, ok)
		}
		img, ok := imageFor(spec.ID)
		if !ok || img != "docker.io/library/ruby@"+spec.IndexDigest {
			t.Errorf("%s: image %q, %v", spec.ID, img, ok)
		}
		if got := kubernetesWorkImageRef(spec, "registry.example.com/dockerhub"); got != "registry.example.com/dockerhub/library/ruby@"+spec.IndexDigest {
			t.Errorf("%s: with a mirror %s", spec.ID, got)
		}
	}
	if seen == 0 {
		t.Fatal("no ruby row with an image")
	}
	probed := false
	for _, img := range kubernetesProbeImages(imageFor) {
		probed = probed || strings.HasPrefix(img, "docker.io/library/ruby@")
	}
	if !probed {
		t.Error("the admission check does not try a ruby image")
	}
}
