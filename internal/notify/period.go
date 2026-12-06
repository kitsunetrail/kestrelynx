package notify

import "fmt"

// periodText writes a period of seconds in the largest unit it is a whole
// number of, in the language of the dictionary.
func periodText(msg messages, seconds int64) string {
	for _, u := range []struct {
		n         int64
		one, many string
	}{{86400, msg.PeriodDay, msg.PeriodDays}, {3600, msg.PeriodHour, msg.PeriodHours}, {60, msg.PeriodMinute, msg.PeriodMinutes}, {1, msg.PeriodSecond, msg.PeriodSeconds}} {
		if seconds%u.n != 0 {
			continue
		}
		if k := seconds / u.n; k == 1 {
			return u.one
		} else {
			return fmt.Sprintf(u.many, k)
		}
	}
	return fmt.Sprintf(msg.PeriodSeconds, seconds)
}
