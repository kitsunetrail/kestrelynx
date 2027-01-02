package main

import (
	"io"
	"testing"
)

func TestRunRenderUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		want int
	}{
		{nil, 2},
		{[]string{"--state", "x"}, 2},
		{[]string{"--site", "x"}, 2},
		{[]string{"--state", "x", "--site", "y", "extra"}, 2},
		{[]string{"--nope"}, 2},
		{[]string{"--state", t.TempDir(), "--site", t.TempDir(), "--config", "images.yml"}, 1},
	} {
		if got := runRender(c.args, io.Discard, io.Discard); got != c.want {
			t.Errorf("runRender(%v) = %d, want %d", c.args, got, c.want)
		}
	}
}
