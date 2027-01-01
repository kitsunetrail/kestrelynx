package githubapp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestKeyJWT(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	jwt, exp, err := newKey(k).JWT(4242, now)
	if err != nil {
		t.Fatal(err)
	}
	if !exp.Equal(now.Add(9 * time.Minute)) {
		t.Errorf("exp = %v", exp)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature: %v", err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var v struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(payload, &v) != nil || v.Iss != "4242" {
		t.Errorf("payload = %s", payload)
	}
	if _, _, err := (Key{}).JWT(4242, now); err == nil {
		t.Error("the zero Key signed")
	}
	if _, _, err := newKey(k).JWT(0, now); err == nil {
		t.Error("a zero app ID was accepted")
	}
}
