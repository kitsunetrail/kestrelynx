package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// OwnerType reads, with no credentials, whether the account owner is a "User"
// or an "Organization". ErrAccountNotFound means GitHub has no such account.
func (a *AppAPI) OwnerType(ctx context.Context, owner string) (string, error) {
	if !validOwner(owner) {
		return "", fmt.Errorf("%w: owner", ErrInvalidInput)
	}
	r, err := a.doAnon(ctx, http.MethodGet, "/users/"+url.PathEscape(owner), maxOwnerTypeBytes)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", ErrAccountNotFound
		}
		return "", err
	}
	var v struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(r.body, &v) != nil || (v.Type != "User" && v.Type != "Organization") {
		return "", fmt.Errorf("%w: account: no usable type", ErrBadResponse)
	}
	return v.Type, nil
}

// ManifestApp is the app GitHub made from a manifest, as the conversion of
// its code reports it. PEM is the private key; it prints as a placeholder
// under every fmt verb, in slog and when marshalled.
type ManifestApp struct {
	ID          int64
	Slug        string
	OwnerLogin  string
	OwnerType   string
	Permissions map[string]string
	Events      []string
	PEM         Token
}

// ConvertManifest exchanges the code handed back after an app was created
// from a manifest for the app's ID, slug and private key. The request carries
// no credentials, and the code is good for one use. ErrManifestCodeUnusable
// means the code expired, was used already, or is wrong. No error text holds
// the code or the body of a response; the secrets of the response that this
// does not need are not read.
func (a *AppAPI) ConvertManifest(ctx context.Context, code string) (ManifestApp, error) {
	if !manifestCodePattern.MatchString(code) {
		return ManifestApp{}, fmt.Errorf("%w: manifest code", ErrInvalidInput)
	}
	escaped := url.PathEscape(code)
	r, err := a.doAnon(ctx, http.MethodPost, "/app-manifests/"+escaped+"/conversions", maxManifestConvertBytes, code, escaped)
	if err != nil {
		var se *StatusError
		if errors.Is(err, ErrNotFound) || (errors.As(err, &se) && se.Status == http.StatusUnprocessableEntity) {
			return ManifestApp{}, ErrManifestCodeUnusable
		}
		return ManifestApp{}, err
	}
	var v struct {
		ID    int64  `json:"id"`
		Slug  string `json:"slug"`
		Owner struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"owner"`
		Permissions map[string]string `json:"permissions"`
		Events      []string          `json:"events"`
		PEM         string            `json:"pem"`
	}
	if r.status != http.StatusCreated || json.Unmarshal(r.body, &v) != nil {
		return ManifestApp{}, fmt.Errorf("%w: manifest conversion: unexpected response", ErrBadResponse)
	}
	if v.ID <= 0 || v.Slug == "" || v.PEM == "" {
		return ManifestApp{}, fmt.Errorf("%w: manifest conversion: no ID, slug or key", ErrBadResponse)
	}
	return ManifestApp{
		ID: v.ID, Slug: v.Slug, OwnerLogin: v.Owner.Login, OwnerType: v.Owner.Type,
		Permissions: v.Permissions, Events: v.Events, PEM: Token(v.PEM),
	}, nil
}
