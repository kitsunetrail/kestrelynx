package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/config"
)

// A configuration of a Pod leaves kubernetes.enabled out and maps a
// Kubernetes workload; it is read only when the process is known to run in a
// cluster.
func TestRunGitHubCommandReadsAPodConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	file := "remediation:\n  enabled: true\n  storage_dir: " + filepath.Join(dir, "state") + "\n" +
		"  mappings:\n    - workload: deployment/shop/web/app\n      repository: example/app\n      base_branch: main\n      dependencies:\n        directory: .\n"
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	old := githubConfigEnvironment
	t.Cleanup(func() { githubConfigEnvironment = old })

	githubConfigEnvironment = func() config.Environment { return config.Environment{Kubernetes: true} }
	var out, errb bytes.Buffer
	if got := runGitHubCommand([]string{"unregister", "-config", path, cmdOwner}, strings.NewReader(""), &out, &errb); got != 0 {
		t.Fatalf("exit %d: %s", got, errb.String())
	}
	if !strings.Contains(out.String(), "Nothing to do") {
		t.Errorf("stdout = %q", out.String())
	}

	githubConfigEnvironment = func() config.Environment { return config.Environment{} }
	out.Reset()
	errb.Reset()
	if got := runGitHubCommand([]string{"unregister", "-config", path, cmdOwner}, strings.NewReader(""), &out, &errb); got != 1 {
		t.Errorf("outside a cluster: exit %d", got)
	}
}

func TestConfigEnvironmentIsTheProcessOne(t *testing.T) {
	env := map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1", "KUBERNETES_SERVICE_PORT": "443"}
	missing := filepath.Join(t.TempDir(), "docker.sock")
	if !configEnvironment(func(k string) string { return env[k] }, missing).Kubernetes {
		t.Error("a Pod without a Docker socket is not detected")
	}
	if configEnvironment(func(string) string { return "" }, missing).Kubernetes {
		t.Error("a host is detected as a Pod")
	}
}
