package trivy

import (
	"reflect"
	"testing"
	"time"
)

func TestParseVersion(t *testing.T) {
	v, at, err := parseVersion([]byte(`{"Version":"0.71.2","VulnerabilityDB":{"UpdatedAt":"2027-01-02T01:02:03Z"}}`))
	if err != nil || v != "0.71.2" || !at.Equal(time.Date(2027, 1, 2, 1, 2, 3, 0, time.UTC)) {
		t.Errorf("got %q %v %v", v, at, err)
	}
	if _, _, err := parseVersion([]byte(`{"Version":"0.71.2"}`)); err == nil {
		t.Error("want an error without a database")
	}
}

func TestExtractMetadata(t *testing.T) {
	got, err := extractMetadata([]byte(`{"Metadata":{"ImageID":"x",  "a":1},"Results":[]}`))
	if err != nil || string(got) != `{"ImageID":"x",  "a":1}` {
		t.Errorf("got %s %v", got, err)
	}
	if _, err := extractMetadata([]byte(`{}`)); err == nil {
		t.Error("want an error without Metadata")
	}
}

func TestCheckSBOM(t *testing.T) {
	if err := checkSBOM([]byte(`{"bomFormat":"CycloneDX","components":[{"name":"a"}]}`)); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{`{}`, `null`, `{"bomFormat":"CycloneDX","components":[]}`, `{"components":[{}]}`, `not json`} {
		if checkSBOM([]byte(bad)) == nil {
			t.Errorf("%s: want an error", bad)
		}
	}
}

func TestEnvironment(t *testing.T) {
	got := environment([]string{"PATH=/bin", "TRIVY_SEVERITY=LOW", "HOME=/h"})
	if want := []string{"PATH=/bin", "HOME=/h"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}
