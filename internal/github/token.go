package github

import (
	"fmt"
	"io"
	"log/slog"
)

const redacted = "[redacted]"

// Token is a GitHub credential that prints as a placeholder under every fmt
// verb, in slog and when marshalled, so a struct holding one cannot leak it by
// being printed. Use Value to read it.
type Token string

// Value returns the credential itself.
func (t Token) Value() string { return string(t) }

func (t Token) text() string {
	if t == "" {
		return ""
	}
	return redacted
}

func (t Token) String() string   { return t.text() }
func (t Token) GoString() string { return `"` + t.text() + `"` }

// Format implements fmt.Formatter, covering every verb.
func (t Token) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, t.text()) }

func (t Token) LogValue() slog.Value         { return slog.StringValue(t.text()) }
func (t Token) MarshalText() ([]byte, error) { return []byte(t.text()), nil }
func (t Token) MarshalJSON() ([]byte, error) { return []byte(`"` + t.text() + `"`), nil }

// OwnerToken is the token for the repositories of one owner (a user or an
// organization). A fine-grained token reaches the repositories of a single
// owner, so repositories of several owners need one token each.
type OwnerToken struct {
	Owner string
	Token Token
}
