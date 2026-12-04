package runner

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

func keyLines(buf *bytes.Buffer) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if i := strings.Index(line, `msg="running workload" `); i >= 0 {
			out = append(out, line[i+len(`msg="running workload" `):])
		}
	}
	buf.Reset()
	return out
}

func container(kind inventory.WorkloadKind, group, name, display, ref string) inventory.Container {
	return inventory.Container{
		Name:     display,
		Workload: inventory.Workload{Kind: kind, Group: group, Name: name},
		Image:    inventory.RunningImage{Ref: ref},
	}
}

// The log names each running workload by the key a mapping takes, once, in
// order, and leaves out a workload no mapping could name.
func TestLogWorkloadKeysDocker(t *testing.T) {
	var buf bytes.Buffer
	r := Runner{
		Log:          slog.New(slog.NewTextHandler(&buf, nil)),
		Environment:  inventory.Environment{Kind: inventory.KindDocker},
		WorkloadKeys: &WorkloadKeyLog{},
	}
	web := container(inventory.WorkloadCompose, "shop", "web", "shop-web-1", "nginx:1.27.0")
	web2 := container(inventory.WorkloadCompose, "shop", "web", "shop-web-2", "nginx:1.27.0")
	api := container(inventory.WorkloadUnknown, "", "", "example-api", "example/api:1.0")
	slash := container(inventory.WorkloadCompose, "a/b", "web", "ab-web-1", "nginx:1.27.0")
	unnamed := container(inventory.WorkloadUnknown, "", "", "", "busybox:1.36")
	odd := container(inventory.WorkloadUnknown, "", "", "-odd", "busybox:1.36")

	r.logWorkloadKeys([]inventory.Container{web, api, web2, slash, unnamed, odd})
	want := []string{
		"workload=compose/shop/web image=nginx:1.27.0",
		"workload=container/example-api image=example/api:1.0",
	}
	if got := keyLines(&buf); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("first cycle logged\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	r.logWorkloadKeys([]inventory.Container{web, api})
	if got := keyLines(&buf); len(got) != 0 {
		t.Fatalf("a cycle with the same workloads logged %v", got)
	}

	// A workload that was away for a cycle is named again when it is back.
	r.logWorkloadKeys([]inventory.Container{web})
	r.logWorkloadKeys([]inventory.Container{web, api})
	want = []string{"workload=container/example-api image=example/api:1.0"}
	if got := keyLines(&buf); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("after coming back logged %v, want %v", got, want)
	}
}

func TestLogWorkloadKeysKubernetes(t *testing.T) {
	var buf bytes.Buffer
	r := Runner{
		Log:          slog.New(slog.NewTextHandler(&buf, nil)),
		Environment:  inventory.Environment{Kind: inventory.KindKubernetes},
		WorkloadKeys: &WorkloadKeyLog{},
	}
	app := container(inventory.WorkloadDeployment, "shop", "web", "shop/web-5d4f-abcde/app", "nginx:1.27.0")
	sidecar := container(inventory.WorkloadDeployment, "shop", "web", "shop/web-5d4f-abcde/proxy", "envoy:1.30")
	// A Pod whose owner could not be worked out has no key a mapping takes.
	unknown := container(inventory.WorkloadUnknown, "", "", "shop/stray/app", "busybox:1.36")

	r.logWorkloadKeys([]inventory.Container{sidecar, app, unknown})
	want := []string{
		"workload=deployment/shop/web/app image=nginx:1.27.0",
		"workload=deployment/shop/web/proxy image=envoy:1.30",
	}
	if got := keyLines(&buf); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("logged\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestLogWorkloadKeysOff(t *testing.T) {
	var buf bytes.Buffer
	r := Runner{Log: slog.New(slog.NewTextHandler(&buf, nil))}
	r.logWorkloadKeys([]inventory.Container{container(inventory.WorkloadCompose, "shop", "web", "shop-web-1", "nginx:1.27.0")})
	if buf.Len() != 0 {
		t.Fatalf("logged without a WorkloadKeyLog: %s", buf.String())
	}
}
