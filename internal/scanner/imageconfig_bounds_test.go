package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func parseConfig(t *testing.T, cfg map[string]any) ImageScan {
	t.Helper()
	b, err := json.Marshal(map[string]any{"Metadata": map[string]any{"ImageConfig": map[string]any{"config": cfg}}, "Results": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	scan, err := ParseReport(b)
	if err != nil {
		t.Fatal(err)
	}
	return scan
}

func volumes(n int, keyLen int) map[string]any {
	m := map[string]any{}
	for i := 0; i < n; i++ {
		k := "/" + strings.Repeat("v", keyLen-1-len(itoa(i))) + itoa(i)
		m[k] = map[string]any{}
	}
	return m
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func shellOf(n, elemLen int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.Repeat("s", elemLen)
	}
	return out
}

func TestParseReport_ConfigBounds(t *testing.T) {
	tests := []struct {
		name string
		cfg  map[string]any
		over bool
	}{
		{"user at the bound", map[string]any{"User": strings.Repeat("u", maxConfigUserLen)}, false},
		{"user over the bound", map[string]any{"User": strings.Repeat("u", maxConfigUserLen+1)}, true},
		{"shell count at the bound", map[string]any{"Shell": shellOf(maxConfigShell, 1)}, false},
		{"shell count over the bound", map[string]any{"Shell": shellOf(maxConfigShell+1, 1)}, true},
		{"shell element at the bound", map[string]any{"Shell": shellOf(1, maxConfigShellLen)}, false},
		{"shell element over the bound", map[string]any{"Shell": shellOf(1, maxConfigShellLen+1)}, true},
		{"volume count at the bound", map[string]any{"Volumes": volumes(maxConfigVolumes, 10)}, false},
		{"volume count over the bound", map[string]any{"Volumes": volumes(maxConfigVolumes+1, 10)}, true},
		{"volume key at the bound", map[string]any{"Volumes": volumes(1, maxConfigVolumeLen)}, false},
		{"volume key over the bound", map[string]any{"Volumes": volumes(1, maxConfigVolumeLen+1)}, true},
	}
	for _, tt := range tests {
		// One field at its bound or over it, the others set normally.
		cfg := map[string]any{"User": "app", "Shell": []string{"/bin/sh"}, "Volumes": map[string]any{"/data": map[string]any{}}}
		for k, v := range tt.cfg {
			cfg[k] = v
		}
		scan := parseConfig(t, cfg)
		if scan.ConfigOversize != tt.over {
			t.Errorf("%s: ConfigOversize %v, want %v", tt.name, scan.ConfigOversize, tt.over)
		}
		if tt.over {
			if scan.ConfigUser != "" || scan.ConfigShell != nil || scan.ConfigVolumes != nil {
				t.Errorf("%s: fields kept: %q %v %d volumes", tt.name, scan.ConfigUser, scan.ConfigShell, len(scan.ConfigVolumes))
			}
			continue
		}
		if scan.ConfigUser == "" || scan.ConfigShell == nil || scan.ConfigVolumes == nil {
			t.Errorf("%s: fields lost: %q %v %d volumes", tt.name, scan.ConfigUser, scan.ConfigShell, len(scan.ConfigVolumes))
		}
	}
}

func TestParseReport_ConfigOversizeLeavesTheEnvironmentAlone(t *testing.T) {
	scan := parseConfig(t, map[string]any{"Env": []string{"A=1"}, "User": strings.Repeat("u", maxConfigUserLen+1)})
	if !scan.ConfigOversize || len(scan.ConfigEnv) != 1 || scan.ConfigEnvTruncated {
		t.Errorf("oversize %v env %v truncated %v", scan.ConfigOversize, scan.ConfigEnv, scan.ConfigEnvTruncated)
	}
	if scan := parseConfig(t, map[string]any{"Env": []string{"A=1"}}); scan.ConfigOversize {
		t.Error("ConfigOversize set for a config without the fields")
	}
}
