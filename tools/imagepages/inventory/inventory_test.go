package inventory

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

type fakeFetcher struct {
	calls   []string
	sbomErr error
}

func (f *fakeFetcher) ImageMetadata(_ context.Context, ref string) ([]byte, error) {
	f.calls = append(f.calls, "meta "+ref)
	return []byte(`{"ImageID":"x"}`), nil
}

func (f *fakeFetcher) ImageSBOM(_ context.Context, ref string) ([]byte, error) {
	f.calls = append(f.calls, "sbom "+ref)
	return []byte(`{"bomFormat":"CycloneDX"}`), f.sbomErr
}

func digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func TestEnsureStoresOnceWithinBudget(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	f := &fakeFetcher{}
	b := &Budget{Remaining: 1}
	ctx := context.Background()

	stored, err := s.Ensure(ctx, f, b, "nginx", "r/nginx", digest("a"))
	if err != nil || !stored {
		t.Fatalf("stored=%v err=%v", stored, err)
	}
	if stored, err = s.Ensure(ctx, f, b, "nginx", "r/nginx", digest("b")); err != nil || stored {
		t.Errorf("over budget: stored=%v err=%v", stored, err)
	}
	if stored, err = s.Ensure(ctx, f, b, "nginx", "r/nginx", digest("a")); err != nil || !stored {
		t.Errorf("existing: stored=%v err=%v", stored, err)
	}
	if len(f.calls) != 2 {
		t.Errorf("calls = %v", f.calls)
	}
	var out bytes.Buffer
	if err := s.Extract("nginx", digest("a"), &out); err != nil || out.String() != `{"bomFormat":"CycloneDX"}` {
		t.Errorf("extract = %q, %v", out.String(), err)
	}
	if m, err := s.Meta("nginx", digest("a")); err != nil || string(m) != `{"ImageID":"x"}` {
		t.Errorf("meta = %s, %v", m, err)
	}
}

func TestEnsureStoresNothingWhenSBOMFails(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	b := &Budget{Remaining: 2}
	stored, err := s.Ensure(context.Background(), &fakeFetcher{sbomErr: errors.New("boom")}, b, "nginx", "r/nginx", digest("a"))
	if err == nil || stored || b.Remaining != 1 {
		t.Errorf("stored=%v err=%v remaining=%d", stored, err, b.Remaining)
	}
	if entries, _ := os.ReadDir(s.Dir); len(entries) != 0 {
		t.Errorf("files stored: %v", entries)
	}
}

func TestUnusableDigest(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	f := &fakeFetcher{}
	if _, err := s.Ensure(context.Background(), f, &Budget{Remaining: 1}, "nginx", "r/nginx", "sha256:../x"); err == nil || len(f.calls) != 0 {
		t.Errorf("err=%v calls=%v", err, f.calls)
	}
}
