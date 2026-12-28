// SPDX-License-Identifier: MIT

package udpflow

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestPiggybackDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		p := NewPiggyback()
		done := make(chan error, 1)
		sent := make(chan [2]uint64, 4)
		go func() {
			done <- p.Run(ctx, func(h, n uint64) error {
				sent <- [2]uint64{h, n}
				return nil
			})
		}()
		p.Queue(64, 63)
		if h, n, ok := p.Take(); !ok || h != 64 || n != 63 {
			t.Fatal(h, n, ok)
		}
		if _, _, ok := p.Take(); ok {
			t.Fatal("duplicate claim")
		}
		time.Sleep(2 * reportDelay)
		synctest.Wait()
		if len(sent) != 0 {
			t.Fatal("claimed report also sent standalone")
		}
		p.Queue(128, 127)
		time.Sleep(reportDelay / 2)
		p.Queue(192, 190)
		synctest.Wait()
		if len(sent) != 0 {
			t.Fatal("early fallback")
		}
		time.Sleep(reportDelay / 2)
		synctest.Wait()
		if len(sent) != 1 || <-sent != [2]uint64{192, 190} {
			t.Fatal("expected only the newest report at original deadline")
		}
		if _, _, ok := p.Take(); ok {
			t.Fatal("duplicate fallback")
		}
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatal(err)
		}
	})
}

func TestPiggybackWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPiggyback()
		p.Queue(1, 1)
		want := errors.New("write")
		if err := p.Run(t.Context(), func(uint64, uint64) error { return want }); err != want {
			t.Fatal(err)
		}
	})
}

func TestDeliveryEstimate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSender()
		advance(t, s, 1, 128)
		time.Sleep(10 * time.Millisecond)
		s.Feedback(128, 128)
		st := s.Stats()
		if st.PacketsPerSecond != 12800 || st.FeedbackDelay != 10*time.Millisecond || st.Window != 128 {
			t.Fatal(st)
		}
		// At a 256-packet window the same delivery rate needs different
		// amounts of credit depending on feedback delay.
		s.stats.Window = 256
		for _, tc := range []struct {
			delay time.Duration
			want  uint64
		}{{time.Millisecond, 192}, {6250 * time.Microsecond, 224}, {20 * time.Millisecond, 320}} {
			s.stats.FeedbackDelay = tc.delay
			if got := s.nextWindow(); got != tc.want {
				t.Fatalf("delay %v: got %d want %d", tc.delay, got, tc.want)
			}
		}
	})
}

func TestPiggybackWhileFallbackBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := NewPiggyback()
		entered := make(chan uint64, 1)
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- p.Run(ctx, func(h, n uint64) error {
				entered <- h
				<-release
				return nil
			})
		}()
		p.Queue(64, 64)
		if h := <-entered; h != 64 {
			t.Fatal(h)
		}
		p.Queue(128, 128)
		if h, n, ok := p.Take(); !ok || h != 128 || n != 128 {
			t.Fatal(h, n, ok)
		}
		close(release)
		time.Sleep(2 * reportDelay)
		synctest.Wait()
		cancel()
		if err := <-done; err != context.Canceled || len(entered) != 0 {
			t.Fatal(err, len(entered))
		}
	})
}

func TestPiggybackReuseWakeup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPiggyback()
		p.Queue(1, 1)
		p.Take()
		time.Sleep(reportDelay / 2)
		p.Queue(64, 64)
		start := time.Now()
		stop := errors.New("stop")
		err := p.Run(t.Context(), func(h, n uint64) error {
			if h != 64 || n != 64 || time.Since(start) != reportDelay {
				t.Fatal(h, n, time.Since(start))
			}
			return stop
		})
		if err != stop {
			t.Fatal(err)
		}
	})
}
