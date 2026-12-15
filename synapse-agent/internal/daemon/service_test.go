package daemon

import (
	"testing"
	"time"
)

func TestNextCycleDelayAddsRandomMillisecondsWithinBounds(t *testing.T) {
	base := 60 * time.Second
	max := 10 * time.Second
	cases := []struct {
		name string
		draw int64
		want time.Duration
	}{
		{name: "minimum", draw: 0, want: base},
		{name: "maximum", draw: 10_000, want: base + max},
		{name: "middle", draw: 1234, want: base + 1234*time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextCycleDelay(base, max, func(n int64) int64 {
				if n != 10_001 {
					t.Fatalf("expected random bound 10001, got %d", n)
				}
				return tc.draw
			})
			if got != tc.want {
				t.Fatalf("nextCycleDelay() = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestNextCycleDelayZeroOrInvalidJitterSource(t *testing.T) {
	base := 30 * time.Second
	if got := nextCycleDelay(base, 0, func(int64) int64 { return 10 }); got != base {
		t.Fatalf("zero max jitter changed interval: %s", got)
	}
	if got := nextCycleDelay(base, time.Second, nil); got != base {
		t.Fatalf("nil random source changed interval: %s", got)
	}
	if got := nextCycleDelay(base, time.Second, func(int64) int64 { return 9999 }); got != base {
		t.Fatalf("out-of-range random value was not rejected: %s", got)
	}
}
