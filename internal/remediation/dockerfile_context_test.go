package remediation

import (
	"strings"
	"testing"
)

// A pom.xml that declares its encoding again and again is refused before what
// is left of it is converted a second time.
func TestMavenModulesConvertsOnce(t *testing.T) {
	declare := `<?xml version="1.0" encoding="iso-8859-1"?>`
	body := "<project><modules><module>caf\xe9</module></modules></project>"
	if got, err := MavenModules([]byte(declare + body)); err != nil || len(got) != 1 || got[0] != "café" {
		t.Errorf("declared once: %q, %v", got, err)
	}
	if got, err := MavenModules([]byte(strings.Repeat(declare, 12) + body)); err == nil {
		t.Errorf("declared again: %q", got)
	}
}
