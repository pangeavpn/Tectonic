package lane

import "testing"

// A window goes up at once and comes down by a third at a time, and small changes are left out.
func TestReceiveWindowComesDownInSteps(t *testing.T) {
	const mb = 1 << 20
	for _, c := range []struct {
		name      string
		cur, want int
		soon      bool
		next      int
		done      bool
	}{
		{"the first is set as it is", 0, mb, true, mb, true},
		{"up at once", mb, 2 * mb, true, 2 * mb, true},
		{"down only after a while", 2 * mb, mb, true, 2 * mb, false},
		{"down by a third", 2 * mb, mb, false, 2 * mb / 3 * 2, false},
		{"down to the end", mb, mb * 3 / 4, false, mb * 3 / 4, true},
		{"a small change is none", mb, mb + mb/10, false, mb, true},
		{"nor a small one down", mb, mb - mb/10, true, mb, true},
		{"never below the least", mb / 3, 1, false, MinReceiveWindow, true},
		{"never above the most", mb, 64 * mb, false, maxReceiveWindow, true},
	} {
		since := windowStep
		if c.soon {
			since = 0
		}
		if next, done := nextWindow(c.cur, c.want, since); next != c.next || done != c.done {
			t.Errorf("%s: %d, %v; want %d, %v", c.name, next, done, c.next, c.done)
		}
	}
}

// It always gets there.
func TestReceiveWindowReachesWhatIsAsked(t *testing.T) {
	cur := maxReceiveWindow
	for range 10 {
		next, done := nextWindow(cur, MinReceiveWindow, windowStep)
		if cur = next; done {
			if cur != MinReceiveWindow {
				t.Fatalf("ended at %d", cur)
			}
			return
		}
	}
	t.Fatalf("still at %d after 10 steps", cur)
}
