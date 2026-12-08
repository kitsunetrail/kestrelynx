package scanner

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func reportWithConfig(config string) []byte {
	return []byte(`{"Metadata":{"ImageConfig":{"config":` + config + `}},"Results":[]}`)
}

func allocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestParseReport_HugeConfigValuesAreNotBuilt(t *testing.T) {
	const n = 1_000_000
	var shell, vols strings.Builder
	shell.WriteString("[")
	for i := 0; i < n; i++ {
		if i > 0 {
			shell.WriteString(",")
		}
		shell.WriteString(`""`)
	}
	shell.WriteString("]")
	vols.WriteString("{")
	for i := 0; i < n; i++ {
		if i > 0 {
			vols.WriteString(",")
		}
		fmt.Fprintf(&vols, `"/v%d":{}`, i)
	}
	vols.WriteString("}")

	for name, config := range map[string]string{
		"shell":   `{"Shell":` + shell.String() + `}`,
		"volumes": `{"Volumes":` + vols.String() + `}`,
	} {
		data := reportWithConfig(config)
		var scan ImageScan
		var err error
		got := allocatedBy(func() { scan, err = ParseReport(data) })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !scan.ConfigOversize || scan.ConfigShell != nil || scan.ConfigVolumes != nil {
			t.Errorf("%s: oversize %v shell %v volumes %d", name, scan.ConfigOversize, scan.ConfigShell, len(scan.ConfigVolumes))
		}
		// Building the value would take tens of megabytes.
		if got > 1<<20 {
			t.Errorf("%s: %d bytes allocated for a report of %d bytes", name, got, len(data))
		}
	}

	// A value within the length of its text but over its count is stopped at the
	// first element past the bound.
	data := reportWithConfig(`{"Shell":[` + strings.Repeat(`"",`, 5000) + `""]}`)
	scan, err := ParseReport(data)
	if err != nil || !scan.ConfigOversize {
		t.Errorf("many elements: %v, oversize %v", err, scan.ConfigOversize)
	}
}

func TestParseReport_ConfigValuesOfTheWrongShape(t *testing.T) {
	for name, config := range map[string]string{
		"user a number":       `{"User":1}`,
		"shell an object":     `{"Shell":{}}`,
		"shell holds numbers": `{"Shell":[1]}`,
		"shell holds arrays":  `{"Shell":[[]]}`,
		"volumes an array":    `{"Volumes":[]}`,
		"volume value number": `{"Volumes":{"/a":1}}`,
	} {
		if _, err := ParseReport(reportWithConfig(config)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// Null stands for none, as for any other field.
	scan, err := ParseReport(reportWithConfig(`{"User":null,"Shell":[null,"x"],"Volumes":{"/a":null}}`))
	if err != nil || scan.ConfigOversize || len(scan.ConfigShell) != 2 || scan.ConfigShell[0] != "" || len(scan.ConfigVolumes) != 1 {
		t.Errorf("nulls: %+v, %v", scan, err)
	}
	// Repeated keys count once, as in a map.
	scan, err = ParseReport(reportWithConfig(`{"Volumes":{"/a":{},"/a":{}}}`))
	if err != nil || len(scan.ConfigVolumes) != 1 {
		t.Errorf("repeated key: %v %v", scan.ConfigVolumes, err)
	}
}
