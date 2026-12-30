package domain_test

import (
	"testing"
	"time"

	"whatserver2/internal/domain"
)

func TestADateIsHeldToTheTimeOfReceipt(t *testing.T) {
	received := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, tc := range map[string]struct {
		at   time.Time
		kept bool
	}{
		"now":                      {received, true},
		"a clock behind":           {received.Add(-3 * time.Minute), true},
		"a clock ahead":            {received.Add(domain.ClockMargin), true},
		"delivered a month late":   {received.AddDate(0, -1, 0), true},
		"the first year":           {time.Date(2009, 1, 1, 0, 0, 0, 0, time.UTC), true},
		"before the first year":    {time.Date(2008, 12, 31, 23, 59, 59, 0, time.UTC), false},
		"past the margin":          {received.Add(domain.ClockMargin + time.Second), false},
		"the year 2090":            {time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC), false},
		"the year 10000":           {time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), false},
		"the year 287168":          {time.UnixMilli(9_000_000_000_000_000), false},
		"the year -1199":           {time.UnixMilli(-99_999_999_999_999), false},
		"the epoch":                {time.Unix(0, 0), false},
		"none":                     {time.Time{}, false},
		"the largest Unix seconds": {time.Unix(1<<63-1, 0), false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := domain.Plausible(tc.at, received); got != tc.kept {
				t.Errorf("plausible = %v, want %v", got, tc.kept)
			}
			want := received
			if tc.kept {
				want = tc.at
			}
			if got := domain.When(tc.at, received); !got.Equal(want) {
				t.Errorf("when = %v, want %v", got, want)
			}
		})
	}
}
