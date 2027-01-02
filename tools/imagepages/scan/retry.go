package scan

import (
	"context"
	"errors"
	"time"

	imagekind "github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
)

const (
	rateLimitTries = 6
	firstBackoff   = 2 * time.Second
	maxBackoff     = time.Minute
)

// retryRegistry asks a rate limited request again after a wait; the registry
// client itself never retries.
type retryRegistry struct {
	next  Registry
	sleep func(ctx context.Context, d time.Duration) error
}

// RetryRateLimited wraps next so that rate limited requests are asked again.
func RetryRateLimited(next Registry) Registry { return retryRegistry{next: next, sleep: sleep} }

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r retryRegistry) do(ctx context.Context, call func() error) error {
	backoff := firstBackoff
	for try := 1; ; try++ {
		err := call()
		var limited *registry.RateLimitedError
		if err == nil || !errors.As(err, &limited) || try >= rateLimitTries {
			return err
		}
		wait := min(max(backoff, limited.RetryAfter), maxBackoff)
		if serr := r.sleep(ctx, wait); serr != nil {
			return errors.Join(err, serr)
		}
		backoff *= 2
	}
}

func (r retryRegistry) ListTags(ctx context.Context, repo string) (list registry.TagList, err error) {
	err = r.do(ctx, func() error {
		list, err = r.next.ListTags(ctx, repo)
		return err
	})
	return list, err
}

func (r retryRegistry) Resolve(ctx context.Context, repo, tagOrDigest string, platform imagekind.Platform) (res registry.Resolution, err error) {
	err = r.do(ctx, func() error {
		res, err = r.next.Resolve(ctx, repo, tagOrDigest, platform)
		return err
	})
	return res, err
}
