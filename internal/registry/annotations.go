package registry

import (
	"context"
	"encoding/json"
	"fmt"
)

// Annotated is a manifest or index with the annotations at its top level.
type Annotated struct {
	// Digest is the sha256:... of the body the tag points at.
	Digest string
	// Annotations are the top-level annotations, nil when the body carries
	// none. Those of the entries of an index are not included.
	Annotations map[string]string
}

// Annotations fetches the manifest or index tagged tag in repo and returns
// the annotations at its top level. Only what the tag names is fetched, once:
// for the index of a multi-platform image nothing below the index is asked
// for. A registry that wants a token first is asked for the tag again with
// the token, as with every other request of the client.
//
// The body is verified against the digest the registry reports for it. A body
// that is not JSON, or whose annotations are not a map of strings, is
// ErrBadResponse.
func (c *Client) Annotations(ctx context.Context, repo, tag string) (Annotated, error) {
	if !tagRE.MatchString(tag) {
		return Annotated{}, fmt.Errorf("%w: tag %q", ErrInvalidInput, tag)
	}
	t, err := newTarget(repo)
	if err != nil {
		return Annotated{}, err
	}
	m, err := c.manifest(ctx, t, tag)
	if err != nil {
		return Annotated{}, fmt.Errorf("fetch manifest %s:%s: %w", t.key(), tag, err)
	}
	var doc struct {
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(m.body, &doc); err != nil {
		return Annotated{}, fmt.Errorf("%w: manifest %s:%s from %s cannot be read", ErrBadResponse, t.key(), tag, t.host)
	}
	return Annotated{Digest: m.digest, Annotations: doc.Annotations}, nil
}
