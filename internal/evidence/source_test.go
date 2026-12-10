package evidence

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestReaderSourceTornWriteRetries(t *testing.T) {
	good, err := Encode(baseSnapshot(testNow))
	if err != nil {
		t.Fatal(err)
	}
	torn := append([]byte(nil), good...)
	torn[2] ^= 0xff
	calls := 0
	r := Reader{Source: func() ([]byte, error) {
		calls++
		if calls == 1 {
			return torn, nil
		}
		return good, nil
	}}
	snap, err := r.Read(testNow, nil)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if calls != 2 || !snap.Sensor.HeartbeatAt.Equal(testNow) {
		t.Fatalf("calls=%d heartbeat=%v", calls, snap.Sensor.HeartbeatAt)
	}
}

func TestSourceProviderKeepsLastValueAcrossTornWrites(t *testing.T) {
	good, err := Encode(baseSnapshot(testNow))
	if err != nil {
		t.Fatal(err)
	}
	torn := append([]byte(nil), good...)
	torn[2] ^= 0xff
	data := good
	p := NewSourceProvider(func(context.Context) ([]byte, error) { return data, nil })
	p.RetryDelay = 0
	p.Now = func() time.Time { return testNow }
	first, err := p.Load(context.Background())
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	data = torn
	second, err := p.Load(context.Background())
	if err != nil {
		t.Fatalf("Load over a torn write: %v", err)
	}
	if !second.Sensor.HeartbeatAt.Equal(first.Sensor.HeartbeatAt) {
		t.Fatalf("previous value not used: %v", second.Sensor.HeartbeatAt)
	}
}

func TestSourceProviderPassesErrorsAndContext(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "x")
	var seen any
	p := NewSourceProvider(func(ctx context.Context) ([]byte, error) {
		seen = ctx.Value(key{})
		return nil, ErrNotReporting
	})
	if _, err := p.Load(ctx); !errors.Is(err, ErrNotReporting) {
		t.Fatalf("got %v, want ErrNotReporting", err)
	}
	if seen != "x" {
		t.Fatalf("source did not get the context")
	}
}

func TestSourceProviderTornWithoutPreviousValueIsInvalid(t *testing.T) {
	good, _ := Encode(baseSnapshot(testNow))
	good[2] ^= 0xff
	p := NewSourceProvider(func(context.Context) ([]byte, error) { return good, nil })
	p.RetryDelay = 0
	p.Now = func() time.Time { return testNow }
	if _, err := p.Load(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
}

func TestSourceProviderDropsThePreviousValueWhenTheIdentityChanges(t *testing.T) {
	good, _ := Encode(baseSnapshot(testNow))
	torn := append([]byte(nil), good...)
	torn[2] ^= 0xff
	data, id := good, "a"
	p := NewSourceProvider(func(context.Context) ([]byte, error) { return data, nil })
	p.RetryDelay = 0
	p.Now = func() time.Time { return testNow }
	p.Identity = func(context.Context) string { return id }
	if _, err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	data = torn
	if _, err := p.Load(context.Background()); err != nil {
		t.Fatalf("same identity: %v", err)
	}
	id = "b"
	if _, err := p.Load(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("another identity used the previous value: %v", err)
	}
}

func TestSourceProviderDoesNotFallBackOnAnythingButATornWrite(t *testing.T) {
	good, _ := Encode(baseSnapshot(testNow))
	var next error
	data := good
	p := NewSourceProvider(func(context.Context) ([]byte, error) {
		if next != nil {
			return nil, next
		}
		return data, nil
	})
	p.RetryDelay = 0
	p.Now = func() time.Time { return testNow }
	if _, err := p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, e := range []error{
		ErrNotReporting,
		fmt.Errorf("%w: the archive entry is not the regular file", ErrInvalid),
		fmt.Errorf("%w: the archive holds more than the one file", ErrInvalid),
		errors.New("daemon unreachable"),
	} {
		next = e
		if _, err := p.Load(context.Background()); !errors.Is(err, e) {
			t.Fatalf("got %v, want %v: the previous value stood in", err, e)
		}
	}
}

// A file of the Docker format is counted before it is read into records, the
// same as one of the Kubernetes format: a Sensor that is not trusted can give
// a file a correct trailer and fill it with values that are a few bytes each.
func TestDecode_DockerFormatIsCountedBeforeItIsRead(t *testing.T) {
	withTrailer := func(body string) []byte {
		sum := sha256.Sum256([]byte(body))
		return []byte(fmt.Sprintf("%s\n%slength=%d sha256=%x\n", body, trailerPrefix, len(body), sum))
	}
	good, err := Encode(baseSnapshot(testNow))
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := Decode(good, testNow, Schema); err != nil {
		t.Fatalf("a file a Sensor writes is refused: %v", err)
	}

	many := strings.Repeat("{},", maxGenerations) + "{}"
	_, err = Decode(withTrailer(`{"schema":1,"generations":[`+many+`]}`), testNow, Schema)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "holds more values") {
		t.Errorf("a file with more generations than a file may hold: %v, want refused by the count", err)
	}

	nested := `{"schema":1,"generations":[{"os_packages":[` + strings.Repeat("{},", maxEntitiesPerGeneration) + `{}]}]}`
	_, err = Decode(withTrailer(nested), testNow, Schema)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "holds more values") {
		t.Errorf("a file with a longer list than a file may hold: %v, want refused by the count", err)
	}
}
