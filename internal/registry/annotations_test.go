package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// annotatedIndexJSON is modelled on the index a registry served for a
// multi-platform image built with annotations at the index level: two
// platform entries, two attestation entries and the top-level annotations.
const annotatedIndexJSON = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` +
	`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":1609,"platform":{"architecture":"amd64","os":"linux"}},` +
	`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","size":1609,"platform":{"architecture":"arm64","os":"linux"}},` +
	`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","size":566,"annotations":{"vnd.docker.reference.digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","vnd.docker.reference.type":"attestation-manifest"},"platform":{"architecture":"unknown","os":"unknown"}}],` +
	`"annotations":{"org.opencontainers.image.created":"2026-11-27T13:35:02.000Z","org.opencontainers.image.revision":"9423492aa0c1d6c1b1f0f0c6a6f3a8f6f3b1c2d4","org.opencontainers.image.version":"0.3.0"}}`

func TestAnnotations_IndexTopLevelOnly(t *testing.T) {
	f := newFakeRegistry(t)
	f.serveManifest("team/app", mediaOCIIndex, annotatedIndexJSON, "latest")
	c := f.client(Options{})

	a, err := c.Annotations(context.Background(), f.repo("team/app"), "latest")
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != sha(annotatedIndexJSON) {
		t.Fatalf("digest = %q", a.Digest)
	}
	if got := a.Annotations["org.opencontainers.image.version"]; got != "0.3.0" {
		t.Fatalf("version = %q", got)
	}
	if got := a.Annotations["org.opencontainers.image.revision"]; got != "9423492aa0c1d6c1b1f0f0c6a6f3a8f6f3b1c2d4" {
		t.Fatalf("revision = %q", got)
	}
	if _, ok := a.Annotations["vnd.docker.reference.type"]; ok {
		t.Fatal("the annotations of an index entry were returned as top-level ones")
	}
}

// What is sent is the request for the tag and nothing else: no entry of the
// index, no config, no blob, no tag listing. A registry that answers without
// a token gets exactly one request; one that wants a token is asked for the
// token and then for the tag again, and the refused first request delivered
// nothing.
func TestAnnotations_RequestsOnlyTheTag(t *testing.T) {
	const tagPath = "/v2/team/app/manifests/latest"
	for name, tc := range map[string]struct {
		noAuth bool
		want   []string // "token" stands for the token request, whose query varies
	}{
		"registry without tokens": {true, []string{tagPath}},
		"registry with tokens":    {false, []string{tagPath, "token", tagPath}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeRegistry(t)
			f.noAuth = tc.noAuth
			var served int
			f.route(tagPath, func(w http.ResponseWriter, r *http.Request) {
				served++
				w.Header().Set("Content-Type", mediaOCIIndex)
				w.Header().Set("Docker-Content-Digest", sha(annotatedIndexJSON))
				fmt.Fprint(w, annotatedIndexJSON)
			})
			if _, err := f.client(Options{}).Annotations(context.Background(), f.repo("team/app"), "latest"); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, h := range f.hits() {
				if strings.HasPrefix(h, "/token?") {
					h = "token"
				}
				got = append(got, h)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("requests = %v, want %v", got, tc.want)
			}
			if served != 1 {
				t.Fatalf("the index was delivered %d times, want once", served)
			}
		})
	}
}

func TestAnnotations_NoneIsNil(t *testing.T) {
	body := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	f := newFakeRegistry(t)
	f.serveManifest("team/app", mediaOCIIndex, body, "latest")

	a, err := f.client(Options{}).Annotations(context.Background(), f.repo("team/app"), "latest")
	if err != nil {
		t.Fatal(err)
	}
	if a.Annotations != nil {
		t.Fatalf("annotations = %v, want nil", a.Annotations)
	}
}

func TestAnnotations_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		tag  string
		want error
	}{
		"annotations not strings": {`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],"annotations":{"org.opencontainers.image.version":3}}`, "latest", ErrBadResponse},
		"annotations not a map":   {`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],"annotations":["0.3.0"]}`, "latest", ErrBadResponse},
		"not a tag":               {`{}`, "sha256:" + strings.Repeat("a", 64), ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeRegistry(t)
			f.serveManifest("team/app", mediaOCIIndex, tc.body, "latest")
			_, err := f.client(Options{}).Annotations(context.Background(), f.repo("team/app"), tc.tag)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAnnotations_NotFound(t *testing.T) {
	f := newFakeRegistry(t)
	_, err := f.client(Options{}).Annotations(context.Background(), f.repo("team/app"), "latest")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}
