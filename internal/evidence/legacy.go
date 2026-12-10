package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
)

// A file of the Docker format is read exactly as it was read before the
// Kubernetes format existed. The keys that format added are, in a Docker
// file, keys the format does not have: what they hold is not read, as with
// any unknown key, and only the bounds on how much a file may hold apply to
// it. The three keys below that
// name a Kubernetes object were reserved in the Docker format from its start
// and keep their type there.
//
// The types here take the place of the shared ones while a Docker file is
// read: a field of an outer struct is filled instead of the field of the same
// key in the struct it embeds.

type dockerSnapshot struct {
	Schema      int                `json:"schema"`
	Sensor      dockerSensorInfo   `json:"sensor"`
	Generations []dockerGeneration `json:"generations"`
}

type dockerSensorInfo struct {
	SensorInfo
	Node json.RawMessage `json:"node"`
	Seq  json.RawMessage `json:"seq"`
}

type dockerGeneration struct {
	Generation
	Container dockerContainerRef `json:"container"`
}

type dockerContainerRef struct {
	ContainerRef
	PodUID    json.RawMessage `json:"pod_uid"`
	Namespace string          `json:"namespace"`
	Pod       string          `json:"pod"`
	Container string          `json:"container"`
}

func (d dockerSnapshot) snapshot() Snapshot {
	snap := Snapshot{Schema: d.Schema, Sensor: d.Sensor.SensorInfo}
	if d.Generations != nil {
		snap.Generations = make([]Generation, len(d.Generations))
	}
	for i, g := range d.Generations {
		snap.Generations[i] = g.Generation
		snap.Generations[i].Container = g.Container.ContainerRef
	}
	return snap
}

// maxCountedValues is how many counted values a file may hold in all: the elements of its arrays and the entries of its "kinds" objects,
// which are what a file can make many of at little cost in bytes. A file is
// bounded in bytes, but an element can be two bytes long and take hundreds
// once it is read into a record: this bound, with the bounds on single
// arrays and objects, is what bounds the memory reading a file takes. It is
// far above what the evidence of a host or a node holds.
const (
	maxCountedValues = 2_000_000
	// maxKindsEntries bounds one "kinds" object. A Sensor writes at most the
	// four kinds there are.
	maxKindsEntries = 16
)

// checkShape walks the JSON of a file without building anything, and refuses
// a file whose list of generations, any other single array, any "kinds"
// object, or all of them together hold more than a file may. The limits on
// arrays are checked again on what was read; here they are checked before
// anything is read into memory. Keys are compared the way the full read
// matches them to fields, without regard to case, and a file the walk cannot
// follow to its end is refused: nothing is read into memory that was not
// counted first.
func checkShape(body []byte) error {
	type frame struct {
		array     bool
		kinds     bool
		limit     int
		n         int
		expectKey bool
		// seen are the keys the object had so far that are names of fields
		// of the format, in lower case.
		seen map[string]bool
	}
	tooMany := fmt.Errorf("%w: %s holds more values than an evidence file may", ErrInvalid, FileName)
	dec := json.NewDecoder(bytes.NewReader(body))
	// Numbers are kept as written: one too large for a float is still a
	// number the full read may skip, and must not end the walk.
	dec.UseNumber()
	var stack []frame
	key, total := "", 0
	count := func(f *frame) bool {
		f.n++
		total++
		return f.n <= f.limit && total <= maxCountedValues
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if len(stack) != 0 {
				return fmt.Errorf("%w: %s ends inside a value", ErrInvalid, FileName)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: parse %s: %v", ErrInvalid, FileName, err)
		}
		top := len(stack) - 1
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			stack = stack[:top]
			if top > 0 && !stack[top-1].array {
				stack[top-1].expectKey = true
			}
			continue
		}
		if top >= 0 && !stack[top].array && stack[top].expectKey {
			key, _ = tok.(string)
			stack[top].expectKey = false
			if lower, isField := formatField(key); isField {
				// Read into records, a field that is given twice is not two
				// values but one built from both: the elements of a second
				// list are laid over those of the first, and the entries of
				// their kinds objects add up. What was counted would not be
				// what is read, so a file gives a field of the format once.
				if stack[top].seen[lower] {
					return fmt.Errorf("%w: %s gives a field of one record twice", ErrInvalid, FileName)
				}
				if stack[top].seen == nil {
					stack[top].seen = map[string]bool{}
				}
				stack[top].seen[lower] = true
			}
			if stack[top].kinds && !count(&stack[top]) {
				return tooMany
			}
			continue
		}
		// tok starts a value: an element of the array on top, or the value
		// of the key just read.
		parentKey := ""
		if top >= 0 {
			if stack[top].array {
				if !count(&stack[top]) {
					return tooMany
				}
			} else {
				stack[top].expectKey = true
				parentKey = key
			}
		}
		if d, ok := tok.(json.Delim); ok {
			f := frame{array: d == '[', limit: maxEntitiesPerGeneration, expectKey: d == '{'}
			switch {
			case f.array && len(stack) == 1 && strings.EqualFold(parentKey, "generations"):
				f.limit = maxGenerations
			case !f.array && strings.EqualFold(parentKey, "kinds"):
				// The long s folds to "s" and the Kelvin sign to "k":
				// EqualFold reads the key as the full read does.
				f.kinds, f.limit = true, maxKindsEntries
			}
			stack = append(stack, f)
		}
	}
}

// formatFieldNames are the names of every field of the format, at any depth,
// in lower case: the keys the full read matches to a field, which it does
// without regard to case.
var formatFieldNames = fieldNamesOf(reflect.TypeOf(Snapshot{}), map[string]bool{}, map[reflect.Type]bool{})

func fieldNamesOf(t reflect.Type, names map[string]bool, done map[reflect.Type]bool) map[string]bool {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || done[t] || t == reflect.TypeOf(time.Time{}) {
		return names
	}
	done[t] = true
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		names[strings.ToLower(name)] = true
		fieldNamesOf(f.Type, names, done)
	}
	return names
}

// formatField says whether the full read would match key to a field of the
// format, and gives the field's name in lower case. The full read matches
// without regard to case in the sense of Unicode's simple folding, under
// which a few letters outside ASCII are the same as ASCII ones (the long s
// and "s", the Kelvin sign and "k"): a key with such a letter is compared
// with every name the way the read compares it.
func formatField(key string) (string, bool) {
	ascii := true
	for i := 0; i < len(key); i++ {
		if key[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		lower := strings.ToLower(key)
		return lower, formatFieldNames[lower]
	}
	for name := range formatFieldNames {
		if strings.EqualFold(key, name) {
			return name, true
		}
	}
	return "", false
}

// MaxArrayElements is the most elements any one array of a Kubernetes file
// may hold, the list of generations apart; a reader refuses a file with a
// longer one.
const MaxArrayElements = maxEntitiesPerGeneration

// MaxCountedValues is the most counted values a Kubernetes file may hold (see
// CountedValues); a reader refuses a file that holds more before it reads it.
const MaxCountedValues = maxCountedValues

// CountedValues counts, for each generation and in all, the values of a
// snapshot that a reader of the Kubernetes format counts before it reads a
// file: the elements of every array and the entries of every kinds object,
// the generations themselves included. Whoever writes a file keeps the total
// under MaxCountedValues, so that what it writes is read.
func CountedValues(gens []Generation) (per []int, total int) {
	per = make([]int, len(gens))
	entity := func(kinds map[EvidenceKind]KindObservation, obs []ProcessObservation) int {
		n := 1 + len(kinds) + len(obs)
		for _, o := range obs {
			n += len(o.Listeners)
		}
		return n
	}
	for i, g := range gens {
		n := 1 + len(g.PackageDB.NoFileList) + len(g.ParseFailed) + len(g.Unavailable)
		for _, p := range g.OSPackages {
			n += entity(p.Kinds, p.Observations)
		}
		for _, e := range g.Executables {
			n += entity(e.Kinds, e.Observations)
		}
		per[i] = n
		total += n
	}
	return per, total
}
