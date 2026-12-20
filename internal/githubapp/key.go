package githubapp

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

const redacted = "[redacted]"

// Key is an app's private key. It holds the key only in a closure: fmt prints
// unexported fields without calling their methods, but prints a func only as
// an address. It prints as a placeholder under every fmt verb, in slog and
// when marshalled, so a struct holding one cannot leak it by being printed.
// Use RSA to read it.
type Key struct {
	get func() *rsa.PrivateKey
}

func newKey(k *rsa.PrivateKey) Key { return Key{get: func() *rsa.PrivateKey { return k }} }

// RSA returns the private key, or nil for the zero Key.
func (k Key) RSA() *rsa.PrivateKey {
	if k.get == nil {
		return nil
	}
	return k.get()
}

func (k Key) text() string {
	if k.get == nil {
		return ""
	}
	return redacted
}

func (k Key) String() string   { return k.text() }
func (k Key) GoString() string { return `"` + k.text() + `"` }

// Format implements fmt.Formatter, covering every verb.
func (k Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.text()) }

func (k Key) LogValue() slog.Value         { return slog.StringValue(k.text()) }
func (k Key) MarshalText() ([]byte, error) { return []byte(k.text()), nil }
func (k Key) MarshalJSON() ([]byte, error) { return []byte(`"` + k.text() + `"`), nil }

// parseKey reads an RSA private key from PEM (PKCS#1 "RSA PRIVATE KEY" or
// PKCS#8 "PRIVATE KEY"). Errors are fixed texts: the parsers' own errors are
// not passed on because they could carry a fragment of the key.
func parseKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private key is not PEM")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("private key is not a valid PKCS#1 RSA key")
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("private key is not a valid PKCS#8 key")
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key is not an RSA key")
		}
		key = rk
	default:
		return nil, errors.New("private key is not an RSA private key")
	}
	if key.Validate() != nil {
		return nil, errors.New("private key is not a valid RSA key")
	}
	return key, nil
}
