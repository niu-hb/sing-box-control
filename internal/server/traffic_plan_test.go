package server

import (
	"testing"
	"time"
)

func date(year int, month time.Month, day, hour int) time.Time {
	return time.Date(year, month, day, hour, 0, 0, 0, time.UTC)
}

func TestTrafficPlanWindow(t *testing.T) {
	jan31, feb29 := date(2027, 1, 31, 12), date(2028, 2, 29, 0)
	fixedEnd := date(2027, 3, 5, 6)
	for name, c := range map[string]struct {
		plan            trafficPlan
		now, start, end time.Time
	}{
		"permanent":                    {trafficPlan{Mode: quotaPermanent}, jan31, jan31, time.Time{}},
		"calendar year end":            {trafficPlan{Mode: quotaCalendar}, date(2026, 12, 31, 23), date(2026, 12, 1, 0), date(2027, 1, 1, 0)},
		"calendar uses UTC":            {trafficPlan{Mode: quotaCalendar}, time.Date(2027, 3, 1, 2, 0, 0, 0, time.FixedZone("", 8*3600)), date(2027, 2, 1, 0), date(2027, 3, 1, 0)},
		"monthly before start":         {trafficPlan{Mode: quotaMonthly, Start: &jan31}, date(2027, 1, 1, 0), jan31, date(2027, 2, 28, 12)},
		"monthly in short month":       {trafficPlan{Mode: quotaMonthly, Start: &jan31}, date(2027, 2, 28, 13), date(2027, 2, 28, 12), date(2027, 3, 31, 12)},
		"monthly before short renewal": {trafficPlan{Mode: quotaMonthly, Start: &jan31}, date(2027, 2, 28, 11), jan31, date(2027, 2, 28, 12)},
		"monthly returns to the 31st":  {trafficPlan{Mode: quotaMonthly, Start: &jan31}, date(2027, 4, 2, 0), date(2027, 3, 31, 12), date(2027, 4, 30, 12)},
		"monthly from a leap day":      {trafficPlan{Mode: quotaMonthly, Start: &feb29}, date(2029, 2, 28, 1), date(2029, 2, 28, 0), date(2029, 3, 29, 0)},
		"fixed":                        {trafficPlan{Mode: quotaFixed, Start: &jan31, End: &fixedEnd}, date(2030, 1, 1, 0), jan31, fixedEnd},
	} {
		start, end := c.plan.window(c.now)
		if !start.Equal(c.start) || !end.Equal(c.end) {
			t.Errorf("%s: got %v to %v, want %v to %v", name, start, end, c.start, c.end)
		}
	}
}

func TestQuotaLimit(t *testing.T) {
	const top = ^uint64(0)
	for _, c := range []struct {
		quota  string
		rx, tx uint64
		want   bool
	}{
		{"0", top, top, false},
		{"100", 60, 39, false},
		{"100", 60, 40, true},
		{"100", top, top, true},
	} {
		if got := (quotaPeriod{Quota: c.quota, RX: c.rx, TX: c.tx}).overLimit(); got != c.want {
			t.Errorf("quota %s with %d+%d: got %v", c.quota, c.rx, c.tx, got)
		}
	}
}
