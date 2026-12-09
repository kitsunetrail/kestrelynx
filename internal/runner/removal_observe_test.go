package runner

import (
	"context"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// An image the removal cannot work on still hands on what its containers were
// seen to use, with the reason it cannot be worked on and nothing to read or
// to judge usage with.
func TestAttachRemoval_ObservationIsHandedOnForAnImageThatCannotBeWorkedOn(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*scanner.ImageScan)
		want   remediation.Reason
	}{
		{"the configuration is too large", func(s *scanner.ImageScan) { s.ConfigOversize = true }, remediation.ReasonRemovalConfigIncomplete},
		{"the packages are not managed by apk", func(s *scanner.ImageScan) { s.OSFamily = "debian" }, remediation.ReasonRemovalNotApplicable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scan := removalScan()
			tc.mutate(&scan)
			files := &fakeRemovalFiles{out: apkFilesComplete()}
			inputs := []remediation.ImageInput{removalInput(scan)}
			containers := []inventory.Container{removalContainer(hex64('c'), "web-1", "app:1", hex64('a'))}
			removalRunner(files).attachRemoval(inputs, containers, removalView(scan, hex64('c')))
			rm := inputs[0].Removal
			if rm == nil || rm.Reason != tc.want || rm.Detail == "" {
				t.Fatalf("Removal = %+v, want reason %s with a detail", rm, tc.want)
			}
			if rm.Usage != nil {
				t.Errorf("Removal = %+v, want no way to judge usage", rm)
			}
			if len(rm.Containers) != 1 || rm.Containers[0].Name != "web-1" || len(rm.Containers[0].InUse) != 1 || rm.Containers[0].InUse[0].Name != "openssl" {
				t.Errorf("Containers = %+v, want web-1 with the package it was seen to use", rm.Containers)
			}
			if files.calls != 0 {
				t.Errorf("the image was read %d times", files.calls)
			}
		})
	}
}

// The package records of an image of apk can be read whatever its
// configuration: a merged removal is checked against them. Nothing is judged
// from such an image, and nothing is read until someone asks.
func TestAttachRemoval_TheRecordsOfAnImageWhoseConfigurationIsTooLargeCanStillBeRead(t *testing.T) {
	scan := removalScan()
	scan.ConfigOversize = true
	files := &fakeRemovalFiles{out: apkFilesComplete()}
	inputs := []remediation.ImageInput{removalInput(scan)}
	removalRunner(files).attachRemoval(inputs, nil, removalView(scan, hex64('c')))
	rm := inputs[0].Removal
	if rm == nil || rm.Reason != remediation.ReasonRemovalConfigIncomplete || rm.Usage != nil {
		t.Fatalf("Removal = %+v", rm)
	}
	if rm.Read == nil || files.calls != 0 {
		t.Fatalf("Read = %v after %d reads, want a reader that was not used yet", rm.Read != nil, files.calls)
	}
	if rec := rm.Read(context.Background()); rec.Reason != "" || len(rec.Installed) == 0 || files.calls != 1 {
		t.Errorf("records = %+v after %d reads", rec, files.calls)
	}
}

// An image whose scan has no valid key cannot be matched to a container, so
// no container is handed on, whatever else is wrong with the image.
func TestAttachRemoval_NoContainersForAScanWithoutAValidKey(t *testing.T) {
	for name, mutate := range map[string]func(*scanner.ImageScan){
		"usable otherwise":            func(*scanner.ImageScan) {},
		"configuration too large":     func(s *scanner.ImageScan) { s.ConfigOversize = true },
		"packages not managed by apk": func(s *scanner.ImageScan) { s.OSFamily = "debian" },
	} {
		t.Run(name, func(t *testing.T) {
			scan := removalScan()
			scan.Subject.Key = inventory.EntityKey{}
			mutate(&scan)
			view := removalView(removalScan(), hex64('c'))
			inputs := []remediation.ImageInput{removalInput(scan)}
			containers := []inventory.Container{removalContainer(hex64('c'), "web-1", "app:1", hex64('a'))}
			removalRunner(&fakeRemovalFiles{out: apkFilesComplete()}).attachRemoval(inputs, containers, view)
			rm := inputs[0].Removal
			if rm == nil {
				t.Fatal("Removal = nil")
			}
			if len(rm.Containers) != 0 {
				t.Errorf("Containers = %+v, want none", rm.Containers)
			}
			if rm.Read != nil || rm.Usage != nil {
				t.Errorf("Removal = %+v, want nothing to read and no way to judge usage", rm)
			}
		})
	}
}
