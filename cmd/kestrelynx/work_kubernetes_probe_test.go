package main

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// The images the admission check is tried with are never the alpine ones: an
// alpine row runs no job in a work Pod.
func TestKubernetesProbeImagesOfferNoAlpineImage(t *testing.T) {
	var asked []string
	var apkRows int
	for _, spec := range worker.Runtimes() {
		if spec.Kind == worker.KindApk {
			apkRows++
		}
	}
	if apkRows == 0 {
		t.Fatal("the table in use has no alpine row to leave out")
	}
	imageFor := func(key string) (string, bool) {
		asked = append(asked, key)
		spec, ok := worker.LookupRuntime(key)
		if !ok {
			return "", false
		}
		return "docker.io/library/" + spec.ImageRef(), true
	}
	probes := kubernetesProbeImages(imageFor)
	if len(probes) == 0 {
		t.Fatal("no probe image")
	}
	for _, key := range asked {
		if spec, _ := worker.LookupRuntime(key); spec.Kind == worker.KindApk {
			t.Errorf("an image was asked for the alpine row %s", key)
		}
	}
	for _, img := range probes {
		if strings.Contains(img, "/alpine") {
			t.Errorf("probe image %s is an alpine one", img)
		}
	}

	// Every other kind is offered once.
	kinds := map[worker.RuntimeKind]bool{}
	for _, spec := range worker.Runtimes() {
		if spec.Kind != worker.KindApk && spec.HasImage() {
			kinds[spec.Kind] = true
		}
	}
	if len(probes) != len(kinds) {
		t.Errorf("%d probe images for %d kinds: %v", len(probes), len(kinds), probes)
	}

	// With nothing but alpine images to give, none is offered.
	onlyApk := func(key string) (string, bool) {
		if spec, ok := worker.LookupRuntime(key); ok && spec.Kind == worker.KindApk {
			return "docker.io/library/" + spec.ImageRef(), true
		}
		return "", false
	}
	if got := kubernetesProbeImages(onlyApk); len(got) != 0 {
		t.Errorf("probe images from alpine rows only: %v", got)
	}
}
