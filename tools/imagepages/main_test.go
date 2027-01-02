package main

import (
	"context"
	"io"
	"testing"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/config"
)

func TestUsageExitCodes(t *testing.T) {
	for _, args := range [][]string{
		nil, {"render"}, {"scan"}, {"scan", "--state", "x", "extra"},
		{"scan", "--state", "x", "--new-digests", "-1"}, {"scan", "--nope"},
	} {
		if code := run(context.Background(), args, io.Discard, io.Discard); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code := run(context.Background(), []string{"scan", "--state", t.TempDir(), "--config", "missing.yml"}, io.Discard, io.Discard); code != 1 {
		t.Errorf("missing config: exit %d, want 1", code)
	}
}

func TestPickImages(t *testing.T) {
	images := []config.Image{{Name: "a", Stage: 10}, {Name: "b", Stage: 20}}
	got, err := pickImages(images, 10, nil)
	if err != nil || len(got) != 1 || got[0].Name != "a" {
		t.Errorf("stage: %v %v", got, err)
	}
	if got, err = pickImages(images, 20, []string{"b"}); err != nil || len(got) != 1 || got[0].Name != "b" {
		t.Errorf("only: %v %v", got, err)
	}
	if _, err := pickImages(images, 20, []string{"c"}); err == nil {
		t.Error("unknown name: want an error")
	}
	if _, err := pickImages(images, 10, []string{"b"}); err == nil {
		t.Error("nothing left: want an error")
	}
}
