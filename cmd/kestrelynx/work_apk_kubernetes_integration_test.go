package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// TestIntegrationKubernetesApkSimulate runs the apk simulation in work Pods of
// a real cluster and holds what apk prints against what the selection of the
// same case expects. The cluster needs deploy/kubernetes/work and
// deploy/kubernetes/work-offline applied, and the environment names how to
// reach it:
//
//	KESTRELYNX_K8S_IT=1
//	KESTRELYNX_K8S_API             the API server, https://host:port
//	KESTRELYNX_K8S_TOKEN_FILE      a token of the service account the roles are bound to
//	KESTRELYNX_K8S_CA_FILE         the CA of the API server
//	KESTRELYNX_K8S_TLS_SERVER_NAME the name in the API server's certificate, when it is not the host
//	KESTRELYNX_K8S_WORK_NAMESPACE  the work namespace (apk runs in <it>-offline)
//	KESTRELYNX_K8S_RECEIVER_IMAGE  the image of the receiving container, repository@sha256:...
func TestIntegrationKubernetesApkSimulate(t *testing.T) {
	if os.Getenv("KESTRELYNX_K8S_IT") != "1" {
		t.Skip("set KESTRELYNX_K8S_IT=1 to run against a real cluster")
	}
	need := func(key string) string {
		v := os.Getenv(key)
		if v == "" {
			t.Fatalf("%s is not set", key)
		}
		return v
	}
	goarch := runtime.GOARCH
	programDir := t.TempDir()
	build := exec.Command("go", "build", "-trimpath", "-tags", "kestrelynx_worker", "-o", filepath.Join(programDir, worker.ProgramFileName(goarch)), "./cmd/kestrelynx-worker")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the work program: %v\n%s", err, out)
	}

	var cfg config.Config
	cfg.Kubernetes = config.KubernetesConfig{
		Enabled: true, APIServer: need("KESTRELYNX_K8S_API"), TokenFile: need("KESTRELYNX_K8S_TOKEN_FILE"),
		CAFile: need("KESTRELYNX_K8S_CA_FILE"), TLSServerName: os.Getenv("KESTRELYNX_K8S_TLS_SERVER_NAME"),
	}
	cfg.Remediation.StorageDir = t.TempDir()
	cfg.Remediation.Worker.ProgramDir = programDir
	cfg.Remediation.Worker.Kubernetes = config.RemediationWorkerKubernetes{
		Namespace: need("KESTRELYNX_K8S_WORK_NAMESPACE"), ServiceAccount: "kestrelynx-work", PriorityClass: "kestrelynx-work",
		ReceiverImage: need("KESTRELYNX_K8S_RECEIVER_IMAGE"), MaxConcurrentPods: 1,
	}
	sim := newApkSimulator(kubernetesApkJobsOnce(cfg, quietLog()))

	for _, name := range []string{"node24", "alpine322", "wolfi"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join("..", "..", "internal", "apkremoval", "testdata", "cases", name)
			read := func(file string) []byte {
				b, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			var meta struct {
				APK string `json:"apk"`
			}
			var sel struct {
				Remove  []string         `json:"remove"`
				Keep    []string         `json:"keep"`
				Removed []apkremoval.Ref `json:"removed"`
			}
			if err := json.Unmarshal(read("case.json"), &meta); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(read("selection.json"), &sel); err != nil {
				t.Fatal(err)
			}
			series := map[string]int{"2": 2, "3": 3}[meta.APK]
			installed, world := read("installed"), read("world")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			res, err := sim.SimulateRemoval(ctx, remediation.ApkSimulationRequest{
				Series: series, Installed: installed, World: world, WorldDel: apkremoval.WorldWith(world, sel.Keep),
				Remove: sel.Remove, Keep: sel.Keep,
			})
			if err != nil {
				t.Fatalf("simulate: %v", err)
			}
			if res.Del.ExitCode != 0 || res.Del.Truncated || res.ApkVersion == "" {
				t.Fatalf("apk del: exit %d, truncated %v, version %q\n%s\n%s", res.Del.ExitCode, res.Del.Truncated, res.ApkVersion, res.Del.Stdout, res.Del.Stderr)
			}
			del := apkremoval.Run{Stdout: res.Del.Stdout, Stderr: res.Del.Stderr, ExitCode: res.Del.ExitCode, Truncated: res.Del.Truncated}
			var add *apkremoval.Run
			if res.Add != nil {
				add = &apkremoval.Run{Stdout: res.Add.Stdout, Stderr: res.Add.Stderr, ExitCode: res.Add.ExitCode, Truncated: res.Add.Truncated}
			}
			if err := apkremoval.VerifyRuns(add, del, apkremoval.Selection{Remove: sel.Remove, Keep: sel.Keep, Removed: sel.Removed}); err != nil {
				t.Fatalf("apk does not agree with the selection: %v\n%s", err, res.Del.Stdout)
			}
			t.Logf("apk %s in %s purged %d packages as selected", res.ApkVersion, res.Runtime, len(sel.Removed))
		})
	}
}
