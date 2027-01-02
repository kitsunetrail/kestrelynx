package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	libraryBaseURL  = "https://raw.githubusercontent.com/docker-library/official-images/master/library/"
	libraryTimeout  = 30 * time.Second
	maxLibraryBytes = 2 << 20
)

// FetchLibrary downloads an official-images library file. A nil client means
// the default one.
func FetchLibrary(client *http.Client) func(ctx context.Context, name string) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	return func(ctx context.Context, name string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, libraryTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, libraryBaseURL+name, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch library file %s: unexpected status %s", name, resp.Status)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxLibraryBytes+1))
		if err != nil {
			return nil, fmt.Errorf("fetch library file %s: %w", name, err)
		}
		if len(b) > maxLibraryBytes {
			return nil, fmt.Errorf("library file %s is larger than %d bytes", name, maxLibraryBytes)
		}
		return b, nil
	}
}
