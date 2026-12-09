package apkremoval

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Run is what one run of apk printed and how it ended.
type Run struct {
	Stdout    string
	Stderr    string
	ExitCode  int
	Truncated bool
}

var (
	// purgeRE is the line apk prints for one removal of a simulated
	// transaction: its position, the count, the name and the version. apk
	// pads the position with spaces to the width of the count.
	purgeRE = regexp.MustCompile(`^\( *([0-9]+)/([0-9]+)\) Purging (\S+) \((\S+)\)$`)
	// doneRE is the line that closes a transaction: the size of what stays
	// installed and the number of packages.
	doneRE = regexp.MustCompile(`^OK: [0-9]+(?:\.[0-9]+)? (?:B|KiB|MiB|GiB) in [0-9]+ packages$`)
)

// runLines splits the output of one run into its lines and checks what holds
// for every run: it ended well, printed nothing on its error stream, was not
// cut, and closes with the one line that closes a transaction.
func runLines(what string, run Run) ([]string, error) {
	switch {
	case run.Truncated:
		return nil, fmt.Errorf("the output of %s was cut", what)
	case run.ExitCode != 0:
		return nil, fmt.Errorf("%s ended with code %d", what, run.ExitCode)
	case run.Stderr != "":
		return nil, fmt.Errorf("%s printed errors", what)
	case !strings.HasSuffix(run.Stdout, "\n"):
		return nil, fmt.Errorf("the output of %s does not end in a line break", what)
	}
	lines := strings.Split(strings.TrimSuffix(run.Stdout, "\n"), "\n")
	last := len(lines) - 1
	if !doneRE.MatchString(lines[last]) {
		return nil, fmt.Errorf("the output of %s does not close with its summary", what)
	}
	return lines[:last], nil
}

// VerifyRuns checks what apk printed for a simulated removal against the
// selection: adding the kept packages changes nothing that is installed, and
// the deletion purges exactly the predicted packages, each once, and does
// nothing else. add is nil when no package is kept. The output is untrusted:
// only lines of the forms apk prints for a plain removal are accepted, and
// nothing of it is carried anywhere.
func VerifyRuns(add *Run, del Run, sel Selection) error {
	if (add != nil) != (len(sel.Keep) > 0) {
		return errors.New("the kept packages were not run through apk as they should")
	}
	if add != nil {
		ops, err := runLines("apk add", *add)
		if err != nil {
			return err
		}
		if len(ops) != 0 {
			return errors.New("adding the kept packages changes what is installed")
		}
	}
	ops, err := runLines("apk del", del)
	if err != nil {
		return err
	}
	if len(ops) != len(sel.Removed) {
		return fmt.Errorf("apk purges %d packages, %d were predicted", len(ops), len(sel.Removed))
	}
	want := map[Ref]bool{}
	for _, r := range sel.Removed {
		want[r] = true
	}
	for i, l := range ops {
		m := purgeRE.FindStringSubmatch(l)
		if m == nil {
			return errors.New("apk does something other than purge a package")
		}
		pos, _ := strconv.Atoi(m[1])
		count, _ := strconv.Atoi(m[2])
		if pos != i+1 || count != len(ops) {
			return errors.New("the removals apk lists are not numbered in order")
		}
		ref := Ref{Name: m[3], Version: m[4]}
		if !want[ref] {
			return errors.New("apk purges a package that was not predicted, or one twice")
		}
		delete(want, ref)
	}
	return nil
}
