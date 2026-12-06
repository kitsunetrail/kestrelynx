package remediation

import (
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"
)

// cjKind is the type of a JSON value read by parseStrictJSON.
type cjKind int

const (
	cjNull cjKind = iota
	cjBool
	cjNumber
	cjString
	cjArray
	cjObject
)

// cjMember is one member of a JSON object.
type cjMember struct {
	Key   string
	Value *cjValue
	// Start and End are the byte range of the whole member in the input: from
	// the opening quote of the key to just after the end of the value.
	Start, End int
}

// cjValue is a JSON value that keeps the order of an object's members and the
// byte range of every value, so a later step can cut the original bytes at
// the boundaries of values instead of guessing from indentation.
type cjValue struct {
	Kind cjKind
	Bool bool
	Num  string // the number as written
	Str  string // the decoded string
	Arr  []*cjValue
	Obj  []cjMember // in the order written
	// Start and End are the byte range [Start, End) of the value in the input.
	Start, End int
}

// cjLimits are the bounds parseStrictJSON enforces. A value of 0 or less
// leaves that bound unchecked.
type cjLimits struct {
	MaxBytes, MaxDepth, MaxValues, MaxStringBytes int
}

// cjLimitError reports that the input is valid so far but larger than a
// bound allows. Any other error from parseStrictJSON means the input is not
// the JSON the plan reads.
type cjLimitError struct{ msg string }

func (e *cjLimitError) Error() string { return e.msg }

// cjIsLimit reports whether err comes from a bound of cjLimits.
func cjIsLimit(err error) bool {
	var l *cjLimitError
	return errors.As(err, &l)
}

// get returns the member of an object with the given key, or nil when v is
// not an object or has no such member.
func (v *cjValue) get(key string) *cjValue {
	if v == nil || v.Kind != cjObject {
		return nil
	}
	for i := range v.Obj {
		if v.Obj[i].Key == key {
			return v.Obj[i].Value
		}
	}
	return nil
}

// cjParser reads one JSON text. It follows RFC 8259 and refuses what PHP's
// json_decode or Composer would read differently: a byte order mark, bytes
// that are not UTF-8, an unpaired surrogate escape, a repeated key in one
// object and data after the value.
type cjParser struct {
	data   []byte
	pos    int
	lim    cjLimits
	values int
}

// parseStrictJSON reads data as one JSON value and refuses anything outside
// strict JSON, anything over a bound of lim and a repeated key in an object.
func parseStrictJSON(data []byte, lim cjLimits) (*cjValue, error) {
	if lim.MaxBytes > 0 && len(data) > lim.MaxBytes {
		return nil, &cjLimitError{fmt.Sprintf("the file is %d bytes, over the limit of %d", len(data), lim.MaxBytes)}
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return nil, errors.New("the file starts with a byte order mark")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("the file is not valid UTF-8")
	}
	p := &cjParser{data: data, lim: lim}
	p.skipSpace()
	v, err := p.value(1)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.data) {
		return nil, p.errorf("data after the value")
	}
	return v, nil
}

func (p *cjParser) errorf(format string, args ...any) error {
	return fmt.Errorf("invalid JSON at byte %d: %s", p.pos, fmt.Sprintf(format, args...))
}

func (p *cjParser) skipSpace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *cjParser) count() error {
	p.values++
	if p.lim.MaxValues > 0 && p.values > p.lim.MaxValues {
		return &cjLimitError{fmt.Sprintf("the file has more than %d values", p.lim.MaxValues)}
	}
	return nil
}

func (p *cjParser) value(depth int) (*cjValue, error) {
	if p.pos >= len(p.data) {
		return nil, p.errorf("unexpected end of input")
	}
	if err := p.count(); err != nil {
		return nil, err
	}
	v := &cjValue{Start: p.pos}
	switch c := p.data[p.pos]; {
	case c == '{':
		if p.lim.MaxDepth > 0 && depth > p.lim.MaxDepth {
			return nil, &cjLimitError{fmt.Sprintf("nesting is deeper than %d", p.lim.MaxDepth)}
		}
		v.Kind = cjObject
		if err := p.object(v, depth); err != nil {
			return nil, err
		}
	case c == '[':
		if p.lim.MaxDepth > 0 && depth > p.lim.MaxDepth {
			return nil, &cjLimitError{fmt.Sprintf("nesting is deeper than %d", p.lim.MaxDepth)}
		}
		v.Kind = cjArray
		if err := p.array(v, depth); err != nil {
			return nil, err
		}
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		v.Kind, v.Str = cjString, s
	case c == '-' || (c >= '0' && c <= '9'):
		s, err := p.number()
		if err != nil {
			return nil, err
		}
		v.Kind, v.Num = cjNumber, s
	case p.literal("true"):
		v.Kind, v.Bool = cjBool, true
	case p.literal("false"):
		v.Kind = cjBool
	case p.literal("null"):
		v.Kind = cjNull
	default:
		return nil, p.errorf("unexpected byte %q", c)
	}
	v.End = p.pos
	return v, nil
}

// literal consumes word when the input continues with it.
func (p *cjParser) literal(word string) bool {
	if len(p.data)-p.pos >= len(word) && string(p.data[p.pos:p.pos+len(word)]) == word {
		p.pos += len(word)
		return true
	}
	return false
}

func (p *cjParser) object(v *cjValue, depth int) error {
	p.pos++ // {
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return nil
	}
	var seen map[string]struct{}
	for {
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return p.errorf("an object member must start with a string key")
		}
		start := p.pos
		key, err := p.str()
		if err != nil {
			return err
		}
		if len(v.Obj) >= 8 && seen == nil {
			seen = make(map[string]struct{}, 16)
			for i := range v.Obj {
				seen[v.Obj[i].Key] = struct{}{}
			}
		}
		if seen != nil {
			if _, dup := seen[key]; dup {
				return p.errorf("the key %q is repeated in one object", cjShort(key))
			}
			seen[key] = struct{}{}
		} else {
			for i := range v.Obj {
				if v.Obj[i].Key == key {
					return p.errorf("the key %q is repeated in one object", cjShort(key))
				}
			}
		}
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return p.errorf("a colon must follow the key")
		}
		p.pos++
		p.skipSpace()
		val, err := p.value(depth + 1)
		if err != nil {
			return err
		}
		v.Obj = append(v.Obj, cjMember{Key: key, Value: val, Start: start, End: val.End})
		p.skipSpace()
		if p.pos >= len(p.data) {
			return p.errorf("unexpected end of input in an object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return nil
		default:
			return p.errorf("a comma or } must follow an object member")
		}
	}
}

func (p *cjParser) array(v *cjValue, depth int) error {
	p.pos++ // [
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return nil
	}
	for {
		p.skipSpace()
		el, err := p.value(depth + 1)
		if err != nil {
			return err
		}
		v.Arr = append(v.Arr, el)
		p.skipSpace()
		if p.pos >= len(p.data) {
			return p.errorf("unexpected end of input in an array")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return nil
		default:
			return p.errorf("a comma or ] must follow an array element")
		}
	}
}

// number consumes a JSON number and returns it as written.
func (p *cjParser) number() (string, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return "", p.errorf("a number has no digits")
	}
	switch c := p.data[p.pos]; {
	case c == '0':
		p.pos++
	case c >= '1' && c <= '9':
		p.digits()
	default:
		return "", p.errorf("a number has no digits")
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if !p.digits() {
			return "", p.errorf("a number has no digits after the point")
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if !p.digits() {
			return "", p.errorf("a number has no digits in the exponent")
		}
	}
	return string(p.data[start:p.pos]), nil
}

// digits consumes a run of digits and reports whether there was one.
func (p *cjParser) digits() bool {
	n := p.pos
	for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
		p.pos++
	}
	return p.pos > n
}

// str consumes a JSON string, which starts at the opening quote, and returns
// the decoded text.
func (p *cjParser) str() (string, error) {
	p.pos++ // opening quote
	var buf []byte
	runStart := p.pos
	limit := p.lim.MaxStringBytes
	for {
		if p.pos >= len(p.data) {
			return "", p.errorf("a string is not closed")
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			var s string
			if buf == nil {
				s = string(p.data[runStart:p.pos])
			} else {
				buf = append(buf, p.data[runStart:p.pos]...)
				s = string(buf)
			}
			p.pos++
			if limit > 0 && len(s) > limit {
				return "", &cjLimitError{fmt.Sprintf("a string is longer than %d bytes", limit)}
			}
			return s, nil
		case c < 0x20:
			return "", p.errorf("a control character is in a string")
		case c == '\\':
			buf = append(buf, p.data[runStart:p.pos]...)
			p.pos++
			if p.pos >= len(p.data) {
				return "", p.errorf("a string is not closed")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				buf = append(buf, esc)
			case 'b':
				buf = append(buf, '\b')
			case 'f':
				buf = append(buf, '\f')
			case 'n':
				buf = append(buf, '\n')
			case 'r':
				buf = append(buf, '\r')
			case 't':
				buf = append(buf, '\t')
			case 'u':
				r, err := p.unicodeEscape()
				if err != nil {
					return "", err
				}
				buf = utf8.AppendRune(buf, r)
			default:
				return "", p.errorf("the escape \\%c is not JSON", esc)
			}
			runStart = p.pos
		default:
			p.pos++
		}
		if limit > 0 && len(buf)+(p.pos-runStart) > limit {
			return "", &cjLimitError{fmt.Sprintf("a string is longer than %d bytes", limit)}
		}
	}
}

// unicodeEscape reads the four hex digits after \u, and the low surrogate
// escape that must follow a high one.
func (p *cjParser) unicodeEscape() (rune, error) {
	u, err := p.hex4()
	if err != nil {
		return 0, err
	}
	switch {
	case u >= 0xD800 && u <= 0xDBFF:
		if p.pos+1 < len(p.data) && p.data[p.pos] == '\\' && p.data[p.pos+1] == 'u' {
			p.pos += 2
			lo, err := p.hex4()
			if err != nil {
				return 0, err
			}
			if lo >= 0xDC00 && lo <= 0xDFFF {
				return 0x10000 + (u-0xD800)<<10 + (lo - 0xDC00), nil
			}
		}
		return 0, p.errorf("a high surrogate escape is not followed by a low one")
	case u >= 0xDC00 && u <= 0xDFFF:
		return 0, p.errorf("a low surrogate escape comes without a high one")
	}
	return u, nil
}

func (p *cjParser) hex4() (rune, error) {
	if len(p.data)-p.pos < 4 {
		return 0, p.errorf("a \\u escape needs four hex digits")
	}
	n, err := strconv.ParseUint(string(p.data[p.pos:p.pos+4]), 16, 32)
	if err != nil || p.data[p.pos] == '+' || p.data[p.pos] == '-' {
		return 0, p.errorf("a \\u escape needs four hex digits")
	}
	p.pos += 4
	return rune(n), nil
}

// cjShort cuts a key to a length fit for an error message.
func cjShort(s string) string {
	if len(s) <= 40 {
		return s
	}
	return s[:40] + "..."
}
