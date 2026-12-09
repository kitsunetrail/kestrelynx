package scanner

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseReport_ConfigStartVerbatim(t *testing.T) {
	scan := parseConfig(t, map[string]any{
		"Entrypoint": []string{"/bin/app", "", "引数"},
		"Cmd":        []string{"serve", "--x"},
		"WorkingDir": "/srv/アプリ",
	})
	if scan.ConfigStartOversize {
		t.Fatal("ConfigStartOversize set")
	}
	if !reflect.DeepEqual(scan.ConfigEntrypoint, []string{"/bin/app", "", "引数"}) ||
		!reflect.DeepEqual(scan.ConfigCmd, []string{"serve", "--x"}) || scan.ConfigWorkingDir != "/srv/アプリ" {
		t.Errorf("got %#v %#v %q", scan.ConfigEntrypoint, scan.ConfigCmd, scan.ConfigWorkingDir)
	}
}

func TestParseReport_ConfigStartAbsentOrNull(t *testing.T) {
	for name, cfg := range map[string]map[string]any{
		"absent": {"User": "app"},
		"null":   {"Entrypoint": nil, "Cmd": nil, "WorkingDir": nil},
	} {
		scan := parseConfig(t, cfg)
		if scan.ConfigStartOversize || scan.ConfigEntrypoint != nil || scan.ConfigCmd != nil || scan.ConfigWorkingDir != "" {
			t.Errorf("%s: %#v", name, scan)
		}
	}
}

func TestParseReport_ConfigStartBoundsAndTypes(t *testing.T) {
	tests := []struct {
		name string
		cfg  map[string]any
		over bool
	}{
		{"entrypoint count at the bound", map[string]any{"Entrypoint": shellOf(maxConfigStartList, 1)}, false},
		{"entrypoint count over", map[string]any{"Entrypoint": shellOf(maxConfigStartList+1, 1)}, true},
		{"entrypoint entry at the bound", map[string]any{"Entrypoint": shellOf(1, maxConfigStartLen)}, false},
		{"entrypoint entry over", map[string]any{"Entrypoint": shellOf(1, maxConfigStartLen+1)}, true},
		{"cmd count over", map[string]any{"Cmd": shellOf(maxConfigStartList+1, 1)}, true},
		{"cmd entry over", map[string]any{"Cmd": shellOf(1, maxConfigStartLen+1)}, true},
		{"working dir at the bound", map[string]any{"WorkingDir": strings.Repeat("w", maxConfigWorkingDir)}, false},
		{"working dir over", map[string]any{"WorkingDir": strings.Repeat("w", maxConfigWorkingDir+1)}, true},
		{"entrypoint is a string", map[string]any{"Entrypoint": "/bin/app"}, true},
		{"cmd is an object", map[string]any{"Cmd": map[string]any{}}, true},
		{"cmd entry is a number", map[string]any{"Cmd": []any{"a", 1}}, true},
		{"working dir is a number", map[string]any{"WorkingDir": 5}, true},
	}
	for _, tt := range tests {
		cfg := map[string]any{"User": "app", "Shell": []string{"/bin/sh"}, "Volumes": map[string]any{"/data": map[string]any{}},
			"Entrypoint": []string{"e"}, "Cmd": []string{"c"}, "WorkingDir": "/w"}
		for k, v := range tt.cfg {
			cfg[k] = v
		}
		scan := parseConfig(t, cfg)
		if scan.ConfigStartOversize != tt.over {
			t.Errorf("%s: ConfigStartOversize %v, want %v", tt.name, scan.ConfigStartOversize, tt.over)
		}
		if tt.over && (scan.ConfigEntrypoint != nil || scan.ConfigCmd != nil || scan.ConfigWorkingDir != "") {
			t.Errorf("%s: fields kept", tt.name)
		}
		if !tt.over && (scan.ConfigCmd == nil || scan.ConfigWorkingDir == "" || scan.ConfigEntrypoint == nil) {
			t.Errorf("%s: fields lost", tt.name)
		}
		if scan.ConfigOversize || scan.ConfigUser != "app" || len(scan.ConfigShell) != 1 || len(scan.ConfigVolumes) != 1 {
			t.Errorf("%s: other fields changed: %v %q %v %v", tt.name, scan.ConfigOversize, scan.ConfigUser, scan.ConfigShell, scan.ConfigVolumes)
		}
	}
}

func TestParseReport_ConfigStartIndependentOfOtherOversize(t *testing.T) {
	scan := parseConfig(t, map[string]any{
		"User": strings.Repeat("u", maxConfigUserLen+1), "Entrypoint": []string{"e"}, "Cmd": []string{"c"}, "WorkingDir": "/w",
	})
	if !scan.ConfigOversize || scan.ConfigStartOversize || len(scan.ConfigEntrypoint) != 1 || len(scan.ConfigCmd) != 1 || scan.ConfigWorkingDir != "/w" {
		t.Errorf("%v %v %v %v %q", scan.ConfigOversize, scan.ConfigStartOversize, scan.ConfigEntrypoint, scan.ConfigCmd, scan.ConfigWorkingDir)
	}
}

func TestParseReport_TruncatedEnvLeavesStartAlone(t *testing.T) {
	env := make([]string, maxConfigEnv+1)
	for i := range env {
		env[i] = "A=1"
	}
	scan := parseConfig(t, map[string]any{"Env": env, "Entrypoint": []string{"e"}, "Cmd": []string{"c"}, "WorkingDir": "/w"})
	if !scan.ConfigEnvTruncated || scan.ConfigStartOversize || scan.ConfigOversize ||
		len(scan.ConfigEntrypoint) != 1 || len(scan.ConfigCmd) != 1 || scan.ConfigWorkingDir != "/w" {
		t.Errorf("trunc %v start %v oversize %v", scan.ConfigEnvTruncated, scan.ConfigStartOversize, scan.ConfigOversize)
	}
}
