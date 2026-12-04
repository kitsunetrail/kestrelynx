package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScansClusterByDefault(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "docker.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// What Docker leaves at the path when the socket it was told to mount
	// is not there: a directory.
	emptyDir := filepath.Join(dir, "created-by-docker")
	if err := os.Mkdir(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	noSocket := filepath.Join(dir, "none")

	pod := map[string]string{"KUBERNETES_SERVICE_HOST": "10.43.0.1", "KUBERNETES_SERVICE_PORT": "443"}
	cases := map[string]struct {
		env    map[string]string
		socket string
		want   bool
	}{
		"a Pod without a Docker socket": {pod, noSocket, true},
		"a Pod with a Docker socket":    {pod, socket, false},
		"a Pod with something there":    {pod, emptyDir, false},
		"no Pod, a Docker socket":       {nil, socket, false},
		"no Pod, no Docker socket":      {nil, noSocket, false},
		"only the host":                 {map[string]string{"KUBERNETES_SERVICE_HOST": "10.43.0.1"}, noSocket, false},
		"only the port":                 {map[string]string{"KUBERNETES_SERVICE_PORT": "443"}, noSocket, false},
	}
	for name, tc := range cases {
		got := scansClusterByDefault(func(k string) string { return tc.env[k] }, tc.socket)
		if got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
