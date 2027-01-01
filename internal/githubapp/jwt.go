package githubapp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

const (
	// jwtBackdate is how far before now iat is set, to absorb clock skew
	// between this host and GitHub.
	jwtBackdate = time.Minute
	// jwtLifetime is how long after now exp is set; GitHub accepts at most ten
	// minutes.
	jwtLifetime = 9 * time.Minute
)

// signJWT returns an RS256 JWT that identifies the app appID to GitHub, and
// the time it expires.
func signJWT(appID int64, key *rsa.PrivateKey, now time.Time) (string, time.Time, error) {
	if appID <= 0 {
		return "", time.Time{}, errors.New("app id must be positive")
	}
	if key == nil {
		return "", time.Time{}, errors.New("no private key")
	}
	exp := now.Add(jwtLifetime)
	payload, err := json.Marshal(struct {
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Iss string `json:"iss"`
	}{now.Add(-jwtBackdate).Unix(), exp.Unix(), strconv.FormatInt(appID, 10)})
	if err != nil {
		return "", time.Time{}, err
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", time.Time{}, err
	}
	return signing + "." + enc.EncodeToString(sig), exp, nil
}

// JWT returns an RS256 JWT that identifies the app appID to GitHub, signed
// with the key, and the time it expires.
func (k Key) JWT(appID int64, now time.Time) (string, time.Time, error) {
	return signJWT(appID, k.RSA(), now)
}
