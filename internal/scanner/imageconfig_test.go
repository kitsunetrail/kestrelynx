package scanner

import (
	"reflect"
	"testing"
)

func TestParseReport_ConfigUserShellVolumes(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		user    string
		shell   []string
		volumes []string
	}{
		{
			"all set",
			`{"User":"1000:1000","Shell":["/bin/bash","-c"],"Volumes":{"/data":{}}}`,
			"1000:1000", []string{"/bin/bash", "-c"}, []string{"/data"},
		},
		{
			"several volumes come out sorted",
			`{"Volumes":{"/var/lib/z":{},"/a":{},"/var/lib/b":{}}}`,
			"", nil, []string{"/a", "/var/lib/b", "/var/lib/z"},
		},
		{"none", `{"Env":["A=1"]}`, "", nil, nil},
		{"null and empty", `{"User":"","Shell":null,"Volumes":null}`, "", nil, nil},
		{"empty containers", `{"Shell":[],"Volumes":{}}`, "", nil, nil},
		{"no config", `{}`, "", nil, nil},
	}
	for _, tt := range tests {
		raw := `{"Metadata":{"ImageConfig":{"config":` + tt.config + `}},"Results":[]}`
		scan, err := ParseReport([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if scan.ConfigUser != tt.user {
			t.Errorf("%s: ConfigUser %q, want %q", tt.name, scan.ConfigUser, tt.user)
		}
		if !reflect.DeepEqual(scan.ConfigShell, tt.shell) {
			t.Errorf("%s: ConfigShell %#v, want %#v", tt.name, scan.ConfigShell, tt.shell)
		}
		if !reflect.DeepEqual(scan.ConfigVolumes, tt.volumes) {
			t.Errorf("%s: ConfigVolumes %#v, want %#v", tt.name, scan.ConfigVolumes, tt.volumes)
		}
	}

	// The environment is read as before next to the new fields.
	scan, err := ParseReport([]byte(`{"Metadata":{"ImageConfig":{"config":{"Env":["A=1"],"User":"app"}}},"Results":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(scan.ConfigEnv, []string{"A=1"}) || scan.ConfigUser != "app" {
		t.Errorf("env %v user %q", scan.ConfigEnv, scan.ConfigUser)
	}
}
