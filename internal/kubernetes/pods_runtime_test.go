package kubernetes

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type m = map[string]any

func raw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// runPod serves one Pod with one running main container "app" and returns
// the containers the client lists. extra is merged into the Pod's metadata,
// spec is merged into the container's spec entry, status into its status.
func runPod(t *testing.T, meta, spec, status m) []inventory.Container {
	t.Helper()
	md := m{"name": "p", "namespace": "ns", "uid": "pod-uid"}
	for k, v := range meta {
		md[k] = v
	}
	sp := m{"name": "app", "image": "img:1"}
	for k, v := range spec {
		sp[k] = v
	}
	st := m{"name": "app", "image": "img:1", "imageID": "", "state": m{"running": m{"startedAt": "2026-01-02T03:04:05Z"}}}
	for k, v := range status {
		st[k] = v
	}
	pod := m{"metadata": md, "spec": m{"nodeName": "n1", "containers": []any{sp}}, "status": m{"containerStatuses": []any{st}}}
	f := newFakeServer(t)
	f.on("/api/v1/nodes", ok(envelope("", raw(t, m{"metadata": m{"name": "n1", "uid": "node-uid"}}))))
	f.on("/api/v1/pods", ok(envelope("", raw(t, pod))))
	c := newTestClient(t, f.start(), nil)
	cs, err := c.RunningContainers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("got %d containers", len(cs))
	}
	return cs
}

func TestContainerIDForms(t *testing.T) {
	tests := []struct {
		name, id, wantID, wantRuntime string
	}{
		{"containerd", "containerd://" + hex64, hex64, "containerd"},
		{"docker", "docker://" + hex64, "", "docker"},
		{"cri-o", "cri-o://" + hex64, "", "cri-o"},
		{"uppercase hex", "containerd://" + strings.ToUpper(hex64), "", "containerd"},
		{"63 hex", "containerd://" + hex64[:63], "", "containerd"},
		{"65 hex", "containerd://" + hex64 + "a", "", "containerd"},
		{"no scheme", hex64, "", ""},
		{"empty", "", "", ""},
		{"empty id", "containerd://", "", ""},
		{"odd scheme", "Con tainerd://" + hex64, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := runPod(t, nil, nil, m{"containerID": tt.id})[0]
			if c.ID != tt.wantID || c.Kube.Runtime != tt.wantRuntime {
				t.Errorf("ID=%q Runtime=%q, want %q %q", c.ID, c.Kube.Runtime, tt.wantID, tt.wantRuntime)
			}
		})
	}
}

func TestKubeIdentity(t *testing.T) {
	tests := []struct {
		name string
		meta m
		want string
	}{
		{"normal", nil, "pod-uid"},
		{"mirror with hash", m{"annotations": m{annotationConfigMirror: "x", annotationConfigHash: "hash1"}}, "hash1"},
		{"mirror without hash", m{"annotations": m{annotationConfigMirror: "x"}}, ""},
		{"hash only is not a mirror", m{"annotations": m{annotationConfigHash: "hash1"}}, "pod-uid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := runPod(t, tt.meta, nil, nil)[0].Kube
			if k.PodUID != tt.want || k.NodeName != "n1" || k.NodeUID != "node-uid" {
				t.Errorf("Kube = %+v", k)
			}
		})
	}
}

func TestKubeUnknownNode(t *testing.T) {
	f := newFakeServer(t)
	pod := m{"metadata": m{"name": "p", "namespace": "ns", "uid": "u"},
		"spec":   m{"nodeName": "other", "containers": []any{m{"name": "app"}}},
		"status": m{"containerStatuses": []any{m{"name": "app", "state": m{"running": m{}}}}}}
	f.on("/api/v1/nodes", ok(envelope("", raw(t, m{"metadata": m{"name": "n1", "uid": "node-uid"}}))))
	f.on("/api/v1/pods", ok(envelope("", raw(t, pod))))
	cs, err := newTestClient(t, f.start(), nil).RunningContainers(context.Background())
	if err != nil || len(cs) != 1 {
		t.Fatal(err, cs)
	}
	if cs[0].Kube.NodeUID != "" || cs[0].Kube.NodeName != "other" {
		t.Errorf("Kube = %+v", cs[0].Kube)
	}
}

func TestKubeStartedAt(t *testing.T) {
	for name, tc := range map[string]struct {
		running m
		want    time.Time
	}{
		"valid":   {m{"startedAt": "2026-01-02T03:04:05Z"}, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		"absent":  {m{}, time.Time{}},
		"garbage": {m{"startedAt": "yesterday"}, time.Time{}},
	} {
		t.Run(name, func(t *testing.T) {
			k := runPod(t, nil, nil, m{"state": m{"running": tc.running}})[0].Kube
			if !k.StartedAt.Equal(tc.want) {
				t.Errorf("StartedAt = %v, want %v", k.StartedAt, tc.want)
			}
		})
	}
}

func TestRuntimeExcludedLabel(t *testing.T) {
	for val, want := range map[string]bool{"true": true, "True": false, "false": false, "1": false, "": false} {
		got := runPod(t, m{"labels": m{labelRuntimeExclude: val}}, nil, nil)[0].RuntimeExcluded
		if got != want {
			t.Errorf("label %q: RuntimeExcluded = %v", val, got)
		}
	}
	if runPod(t, nil, nil, nil)[0].RuntimeExcluded {
		t.Error("no label: excluded")
	}
}

func TestKubeStart(t *testing.T) {
	words := func(n int, size int) []string {
		w := make([]string, n)
		for i := range w {
			w[i] = strings.Repeat("a", size)
		}
		return w
	}
	manyEnv := make([]any, maxStartEnv+1)
	for i := range manyEnv {
		manyEnv[i] = m{"name": "A", "value": "b"}
	}
	oversize := inventory.KubeStart{Oversize: true}
	tests := []struct {
		name string
		spec m
		want inventory.KubeStart
	}{
		{"nothing set", nil, inventory.KubeStart{}},
		{"command and args", m{"command": []string{"a", "b"}, "args": []string{"c"}, "workingDir": "/w"},
			inventory.KubeStart{Command: []string{"a", "b"}, Args: []string{"c"}, WorkingDir: "/w"}},
		{"empty lists", m{"command": []string{}, "args": []string{}}, inventory.KubeStart{}},
		{"env", m{"env": []any{m{"name": "A", "value": "1"}, m{"name": "B", "valueFrom": m{"secretKeyRef": m{"name": "s", "key": "k"}}}, m{"name": "C", "valueFrom": nil}}},
			inventory.KubeStart{Env: []inventory.KubeEnv{{Name: "A", Value: "1"}, {Name: "B", Indirect: true}, {Name: "C"}}}},
		{"envFrom", m{"envFrom": []any{m{"configMapRef": m{"name": "c"}}}}, inventory.KubeStart{EnvFrom: true}},
		{"execs in order", m{
			"lifecycle":    m{"preStop": m{"exec": m{"command": []string{"pre"}}}, "postStart": m{"exec": m{"command": []string{"post"}}}},
			"startupProbe": m{"exec": m{"command": []string{"st"}}}, "readinessProbe": m{"exec": m{"command": []string{"rd"}}},
			"livenessProbe": m{"exec": m{"command": []string{"lv"}}}},
			inventory.KubeStart{Execs: [][]string{{"lv"}, {"rd"}, {"st"}, {"post"}, {"pre"}}}},
		{"non-exec and empty exec skipped", m{"livenessProbe": m{"httpGet": m{"path": "/"}}, "readinessProbe": m{"exec": m{"command": []string{}}}}, inventory.KubeStart{}},
		{"words at bound", m{"command": words(maxStartWords, maxStartWordSize)}, inventory.KubeStart{Command: words(maxStartWords, maxStartWordSize)}},
		{"too many command words", m{"command": words(maxStartWords+1, 1), "workingDir": "/w"}, oversize},
		{"too many arg words", m{"args": words(maxStartWords+1, 1)}, oversize},
		{"word too big", m{"args": words(1, maxStartWordSize+1)}, oversize},
		{"too many env", m{"env": manyEnv, "workingDir": "/w"}, oversize},
		{"env too big", m{"env": []any{m{"name": "A", "value": strings.Repeat("v", maxStartEnvSize)}}}, oversize},
		{"exec too many words", m{"livenessProbe": m{"exec": m{"command": words(maxStartWords+1, 1)}}}, oversize},
		{"exec word too big", m{"lifecycle": m{"preStop": m{"exec": m{"command": words(1, maxStartWordSize+1)}}}}, oversize},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runPod(t, nil, tt.spec, nil)[0].Kube.Start
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Start = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestKubeStartSpecLookup(t *testing.T) {
	run := func(spec m) inventory.KubeStart {
		f := newFakeServer(t)
		pod := m{"metadata": m{"name": "p", "namespace": "ns", "uid": "u"}, "spec": spec,
			"status": m{
				"containerStatuses":     []any{m{"name": "app", "state": m{"running": m{}}}},
				"initContainerStatuses": []any{m{"name": "side", "state": m{"running": m{}}}},
			}}
		f.on("/api/v1/pods", ok(envelope("", raw(t, pod))))
		cs, err := newTestClient(t, f.start(), nil).RunningContainers(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs {
			if strings.HasSuffix(c.Name, "/side") {
				return c.Kube.Start
			}
		}
		t.Fatal("no sidecar listed")
		return inventory.KubeStart{}
	}
	sidecar := m{"name": "side", "restartPolicy": "Always", "command": []string{"s"}}
	got := run(m{"containers": []any{m{"name": "app", "command": []string{"main"}}}, "initContainers": []any{sidecar}})
	if !reflect.DeepEqual(got.Command, []string{"s"}) {
		t.Errorf("sidecar took %+v, want its initContainers entry", got)
	}
	got = run(m{"containers": []any{m{"name": "app"}}, "initContainers": []any{sidecar, sidecar}})
	if !got.Oversize {
		t.Errorf("repeated spec name: %+v, want Oversize", got)
	}
}
