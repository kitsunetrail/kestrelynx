package main

import (
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

func TestApkRowsRunWithoutNetworkAndWithAReadOnlyRoot(t *testing.T) {
	n := 0
	for _, r := range worker.Runtimes() {
		if r.Kind != worker.KindApk {
			continue
		}
		n++
		if !readOnlyRootFor(r) || r.VersionEnv() != "" {
			t.Errorf("%s: read-only root %v, version env %q", r.ID, readOnlyRootFor(r), r.VersionEnv())
		}
		wc, err := newDockerWorkClient(config.Config{}, r, "linux/amd64", "0123456789abcdef0123456789abcdef", nil, nil)
		if err != nil || wc == nil {
			t.Errorf("%s: %v", r.ID, err)
		}
	}
	if n != 2 {
		t.Errorf("%d apk rows", n)
	}
}
