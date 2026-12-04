package main

import (
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
)

func TestUseTimezone(t *testing.T) {
	saved := time.Local
	t.Cleanup(func() { time.Local = saved })

	// Without the setting the zone of the process stays.
	time.Local = time.UTC
	useTimezone(config.ScheduleConfig{})
	if time.Local != time.UTC {
		t.Errorf("left out: local zone became %v", time.Local)
	}

	useTimezone(config.ScheduleConfig{Timezone: "Asia/Tokyo"})
	now := time.Now()
	if _, offset := now.Zone(); offset != 9*60*60 {
		t.Errorf("Asia/Tokyo: time.Now is %d seconds from UTC, want %d", offset, 9*60*60)
	}
	// What the daily scan is timed by: the zone of the current time.
	at := time.Date(now.Year(), now.Month(), now.Day(), 9, 0, 0, 0, now.Location())
	if got := at.UTC().Hour(); got != 0 {
		t.Errorf("09:00 in Asia/Tokyo is %d:00 UTC, want 0:00", got)
	}
}
