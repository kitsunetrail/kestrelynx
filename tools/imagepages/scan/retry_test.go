package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	imagekind "github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
)

type limitedRegistry struct {
	Registry
	failures, calls int
	err             error
}

func (l *limitedRegistry) Resolve(context.Context, string, string, imagekind.Platform) (registry.Resolution, error) {
	l.calls++
	if l.calls <= l.failures {
		return registry.Resolution{}, l.err
	}
	return registry.Resolution{ManifestDigest: "d"}, nil
}

func TestRetryRateLimited(t *testing.T) {
	var waits []time.Duration
	wrap := func(l *limitedRegistry) Registry {
		waits = nil
		return retryRegistry{next: l, sleep: func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			return nil
		}}
	}
	limited := &registry.RateLimitedError{Host: "h"}

	l := &limitedRegistry{failures: 2, err: limited}
	res, err := wrap(l).Resolve(context.Background(), "r", "t", platform)
	if err != nil || res.ManifestDigest != "d" || l.calls != 3 || len(waits) != 2 || waits[1] != 2*waits[0] {
		t.Errorf("res=%v err=%v calls=%d waits=%v", res, err, l.calls, waits)
	}
	l = &limitedRegistry{failures: 100, err: limited}
	if _, err := wrap(l).Resolve(context.Background(), "r", "t", platform); !errors.As(err, &limited) || l.calls != rateLimitTries {
		t.Errorf("err=%v calls=%d", err, l.calls)
	}
	l = &limitedRegistry{failures: 1, err: errors.New("other")}
	if _, err := wrap(l).Resolve(context.Background(), "r", "t", platform); err == nil || l.calls != 1 {
		t.Errorf("other errors are not retried: calls=%d", l.calls)
	}
}
