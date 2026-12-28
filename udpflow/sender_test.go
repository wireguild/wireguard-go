// SPDX-License-Identifier: MIT

package udpflow

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func advance(t *testing.T, s *Sender, first, last uint64) {
	t.Helper()
	for i := first; i <= last; i++ {
		if id, err := s.Next(t.Context()); err != nil || id != i {
			t.Fatalf("want %d, got %d (%v)", i, id, err)
		}
	}
}

func TestSlowReceiver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSender()
		advance(t, s, 1, 128)
		done := make(chan uint64, 17)
		forward := func() {
			for range 17 {
				id, err := s.Next(t.Context())
				if err != nil {
					t.Error(err)
					return
				}
				done <- id
			}
		}
		go forward()
		synctest.Wait()
		s.Feedback(129, 129)
		s.Feedback(16, 17)
		s.Feedback(16, 0)
		synctest.Wait()
		if len(done) != 0 || s.Stats().Reports != 0 {
			t.Fatal("invalid reports released sender")
		}
		s.Feedback(16, 16)
		s.Feedback(16, 16)
		s.Feedback(8, 8)
		s.Feedback(32, 15)
		synctest.Wait()
		if len(done) != 16 || s.Stats().Reports != 1 {
			t.Fatal("expected exactly 16 new permits")
		}
		s.Feedback(32, 32)
		synctest.Wait()
		if len(done) != 17 || s.Stats().Probes != 0 || s.Stats().Waits != 2 {
			t.Fatal("sender did not resume on feedback")
		}
	})
}

func TestLossAndRecovery(t *testing.T) {
	s := NewSender()
	advance(t, s, 1, 128)
	s.Feedback(32, 31)
	s.Feedback(64, 62)
	s.Feedback(128, 126)
	if st := s.Stats(); st.Window != 64 || st.Reductions != 1 {
		t.Fatal(st)
	}
	advance(t, s, 129, 192)
	s.Feedback(192, 190)
	if st := s.Stats(); st.Window != 64 {
		t.Fatal(st)
	}
	// Previously missing packets arrived late.
	advance(t, s, 193, 208)
	s.Feedback(208, 208)
	if st := s.Stats(); st.Window != 64 || st.Reports != 5 {
		t.Fatal(st)
	}
	for n := uint64(208); n < 10000; n += 16 {
		advance(t, s, n+1, n+16)
		s.Feedback(n+16, n+16)
	}
	if st := s.Stats(); st.Window != 64 || st.Probes != 0 {
		t.Fatal(st)
	}
}

func TestSilenceAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSender()
		advance(t, s, 1, 128)
		for i, ms := range []time.Duration{100, 200, 400, 800, 1000, 1000} {
			start := time.Now()
			id := 129 + uint64(i)
			advance(t, s, id, id)
			if elapsed := time.Since(start); elapsed != ms*time.Millisecond {
				t.Fatal(elapsed)
			}
		}
		if st := s.Stats(); st.Window != minWindow || st.Probes != 6 {
			t.Fatal(st)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := s.Next(ctx); done <- err }()
		synctest.Wait()
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatal(err)
		}
		s.Feedback(134, 134)
		start := time.Now()
		advance(t, s, 135, 134+minWindow)
		if time.Since(start) != 0 {
			t.Fatal("blocked after progress")
		}
		advance(t, s, 135+minWindow, 135+minWindow)
		if time.Since(start) != probeDelay {
			t.Fatal("backoff did not reset")
		}
	})
}

func TestReceiverReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r Receiver
		for i := uint64(1); i <= 128; i++ {
			id := i
			if i == 15 {
				id = 16
			}
			if i == 16 {
				id = 15
			}
			through, delivered, due := r.Processed(id)
			wantHigh := i
			if i == 15 {
				wantHigh = 16
			}
			wantReport := i == 1 || i == 15 || i%64 == 0
			if due != wantReport || delivered != i || through != wantHigh {
				t.Fatalf("packet %d: through=%d delivered=%d due=%t", id, through, delivered, due)
			}
		}
		time.Sleep(probeDelay)
		if high, n, due := r.Processed(129); !due || high != 129 || n != 129 {
			t.Fatalf("probe report: %d %d %t", high, n, due)
		}
	})
}

// A receiver that returns credit quickly should let a busy producer grow.
// A slow one should cut the window even if every packet was delivered.
func TestWindowTracksBlockedTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSender()
		var sent uint64
		round := func(delay time.Duration) Stats {
			t.Helper()
			high := s.through + s.Stats().Window
			advance(t, s, sent+1, high)
			done := make(chan uint64, 1)
			go func() {
				id, err := s.Next(t.Context())
				if err != nil {
					t.Error(err)
				}
				done <- id
			}()
			synctest.Wait()
			time.Sleep(delay)
			s.Feedback(high, high)
			sent = <-done
			if sent != high+1 {
				t.Fatalf("expected %d, got %d", high+1, sent)
			}
			return s.Stats()
		}
		for range 12 {
			round(time.Millisecond)
		}
		if st := s.Stats(); st.Window != maxWindow || st.Stalls != 0 {
			t.Fatal(st)
		}
		if st := round(50 * time.Millisecond); st.Window != 3*maxWindow/4 || st.Stalls != 1 || st.Reductions != 1 {
			t.Fatal(st)
		}
		if st := round(time.Millisecond); st.Window <= 3*maxWindow/4 || st.Probes != 0 {
			t.Fatal(st)
		}
	})
}

func TestReceiverAtMinimumWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSender()
		var r Receiver
		advance(t, s, 1, 128)
		// Treat the first 127 datagrams as missing.
		if high, n, due := r.Processed(128); due {
			s.Feedback(high, n)
		} else {
			t.Fatal("missing gap report")
		}
		for i := uint64(129); i <= 512; i++ {
			advance(t, s, i, i)
			if high, n, due := r.Processed(i); due {
				s.Feedback(high, n)
			}
		}
		if st := s.Stats(); st.Probes != 0 || st.Reports != 1+384/minWindow {
			t.Fatal(st)
		}
	})
}

func TestDroppedReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSender()
		var r Receiver
		for i := uint64(1); i <= 256; i++ {
			advance(t, s, i, i)
			high, count, due := r.Processed(i)
			// Drop all reports from the initial window. Packet 129 is
			// the timeout probe and must get an immediate response.
			if i == 129 && !due {
				t.Fatal("receiver failed to answer probe")
			}
			if due && i > 128 {
				s.Feedback(high, count)
			}
		}
		if st := s.Stats(); st.Probes != 1 || st.Reports != 3 || st.Reductions != 0 {
			t.Fatal(st)
		}
	})
}

func TestSenderRevokesUnusedCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSender()
		advance(t, s, 1, 80)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.Next(ctx); err != context.Canceled {
			t.Fatal(err)
		}
		s.Feedback(16, 15)
		start := time.Now()
		advance(t, s, 81, 81)
		if time.Since(start) != probeDelay || s.Stats().Probes != 1 {
			t.Fatal("sent with revoked credit")
		}
	})
}
