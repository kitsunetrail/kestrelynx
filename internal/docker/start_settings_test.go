package docker

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// inspectStart inspects a container whose Config is cfg and returns its
// Start settings.
func inspectStart(t *testing.T, cfg map[string]any) StartSettings {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"Id":     validContainerID1,
		"Config": cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := serveInspect(t, validContainerID1, body)
	got, err := newTestClient(srv).Inspect(context.Background(), validContainerID1)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	return got.Start
}

func TestInspect_StartSettingsAreReadFromTheContainerConfig(t *testing.T) {
	got := inspectStart(t, map[string]any{
		"Entrypoint":  []string{"/entry.sh"},
		"Cmd":         []string{"serve", "--port=80"},
		"WorkingDir":  "/srv/app",
		"Env":         []string{"PATH=/usr/bin:/bin", "APP=/srv/app/bin/run"},
		"Healthcheck": map[string]any{"Test": []string{"CMD-SHELL", "curl -f localhost"}},
	})
	want := StartSettings{
		Entrypoint:  []string{"/entry.sh"},
		Cmd:         []string{"serve", "--port=80"},
		Healthcheck: []string{"CMD-SHELL", "curl -f localhost"},
		WorkingDir:  "/srv/app",
		Env:         []string{"PATH=/usr/bin:/bin", "APP=/srv/app/bin/run"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Start = %+v, want %+v", got, want)
	}
}

func TestInspect_StartSettingsWithoutConfigAreEmpty(t *testing.T) {
	got := inspectStart(t, map[string]any{})
	if got.Oversize || len(got.Entrypoint)+len(got.Cmd)+len(got.Healthcheck)+len(got.Env) != 0 || got.WorkingDir != "" {
		t.Errorf("Start = %+v, want empty", got)
	}
}

// Settings larger than the bounds are reported as oversize with nothing
// kept, never as a shortened list that could be mistaken for the whole.
func TestInspect_StartSettingsBeyondTheBoundsAreOversize(t *testing.T) {
	many := func(n int) []string {
		l := make([]string, n)
		for i := range l {
			l[i] = "a"
		}
		return l
	}
	long := func(n int) []string { return []string{strings.Repeat("a", n)} }
	tests := []struct {
		name     string
		cfg      map[string]any
		oversize bool
	}{
		{"cmd at the argument bound", map[string]any{"Cmd": many(maxStartArgs)}, false},
		{"cmd over the argument bound", map[string]any{"Cmd": many(maxStartArgs + 1)}, true},
		{"entrypoint over the argument bound", map[string]any{"Entrypoint": many(maxStartArgs + 1)}, true},
		{"healthcheck over the argument bound", map[string]any{"Healthcheck": map[string]any{"Test": many(maxStartArgs + 1)}}, true},
		{"cmd argument at the length bound", map[string]any{"Cmd": long(maxStartArgBytes)}, false},
		{"cmd argument over the length bound", map[string]any{"Cmd": long(maxStartArgBytes + 1)}, true},
		{"entrypoint argument over the length bound", map[string]any{"Entrypoint": long(maxStartArgBytes + 1)}, true},
		{"healthcheck argument over the length bound", map[string]any{"Healthcheck": map[string]any{"Test": long(maxStartArgBytes + 1)}}, true},
		{"env at the entry bound", map[string]any{"Env": many(maxStartEnv)}, false},
		{"env over the entry bound", map[string]any{"Env": many(maxStartEnv + 1)}, true},
		{"env entry at the length bound", map[string]any{"Env": long(maxStartEnvBytes)}, false},
		{"env entry over the length bound", map[string]any{"Env": long(maxStartEnvBytes + 1)}, true},
		{"working directory over the length bound", map[string]any{"WorkingDir": strings.Repeat("a", maxStartArgBytes+1)}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A short entry beside the oversize one must not be kept either.
			tc.cfg["WorkingDir"] = firstNonNil(tc.cfg["WorkingDir"], "/w")
			got := inspectStart(t, tc.cfg)
			if got.Oversize != tc.oversize {
				t.Fatalf("Oversize = %v, want %v", got.Oversize, tc.oversize)
			}
			if tc.oversize && (got.Entrypoint != nil || got.Cmd != nil || got.Healthcheck != nil || got.Env != nil || got.WorkingDir != "") {
				t.Errorf("Start = %+v, want nothing kept when oversize", got)
			}
			if !tc.oversize && got.WorkingDir == "" {
				t.Error("an in-bound setting was dropped")
			}
		})
	}
}

func firstNonNil(v any, def any) any {
	if v != nil {
		return v
	}
	return def
}
