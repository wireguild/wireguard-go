// SPDX-License-Identifier: MIT

// Package udpflow helps UDP applications share local CPU with Burst or limit
// outstanding datagrams with receiver feedback. It does not retransmit losses.
package udpflow

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const (
	minWindow  = 64
	maxWindow  = 512
	stallDelay = 25 * time.Millisecond
	probeDelay = 100 * time.Millisecond
)

// Sender controls one direction of one session of similar-sized datagrams.
// Use one sending goroutine. Feedback and Stats may run concurrently.
type Sender struct {
	blockedAt time.Time
	sample    pathSample
	progress  chan struct{}
	timer     *time.Timer
	stats     Stats
	// Only Next advances sent. Feedback publishes a nonzero fastLimit
	// only while a delay sample is already in flight.
	sent, fastLimit           atomic.Uint64
	through, delivered        uint64
	growAfter, reducedThrough uint64
	delay                     time.Duration
	mu                        sync.Mutex
	waiting                   bool
	constrained               bool
}

// Stats describes the current packet window and cumulative event counts.
type Stats struct {
	FeedbackDelay                                      time.Duration
	PacketsPerSecond                                   float64
	Window, Reports, Reductions, Probes, Waits, Stalls uint64
}

func NewSender() *Sender {
	return &Sender{progress: make(chan struct{}, 1), delay: probeDelay,
		stats: Stats{Window: 128}, growAfter: 128}
}

func (s *Sender) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Next reserves a sequence number starting at one. Send it immediately.
// If feedback stops, allow one probe at a time with exponential backoff.
// Discard the sender at session end or on a fatal write error.
func (s *Sender) Next(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	sent := s.sent.Load()
	if sent < s.fastLimit.Load() {
		s.sent.Store(sent + 1)
		return sent + 1, nil
	}
	return s.nextSlow(ctx, sent)
}

func (s *Sender) nextSlow(ctx context.Context, sent uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if sent-s.through < s.stats.Window {
			s.sent.Store(sent + 1)
			s.sampleSend(sent + 1)
			s.fastLimit.Store(s.through + s.stats.Window)
			return sent + 1, nil
		}
		s.stats.Waits++
		s.waiting = true
		s.constrained = true
		s.blockedAt = time.Now()
		if s.timer == nil {
			s.timer = time.NewTimer(s.delay)
		} else {
			s.timer.Reset(s.delay)
		}
		s.mu.Unlock()
		expired := false
		select {
		case <-ctx.Done():
		case <-s.progress:
		case <-s.timer.C:
			expired = true
		}
		s.timer.Stop()
		s.mu.Lock()
		if expired && s.waiting && ctx.Err() == nil {
			s.waiting = false
			s.stats.Window = minWindow
			s.stats.Probes++
			s.sample = pathSample{}
			s.stats.FeedbackDelay, s.stats.PacketsPerSecond = 0, 0
			s.constrained = false
			s.delay = min(2*s.delay, time.Second)
			s.sent.Store(sent + 1)
			s.sampleSend(sent + 1)
			s.growAfter = sent + 1 + s.stats.Window
			return sent + 1, nil
		}
		s.waiting = false
	}
}

// Feedback reports the highest sequence processed and the total number of
// unique datagrams processed in this session. Send reports at least every
// 64 packets and immediately after an idle period (e.g. 25 ms) so a probe
// gets a reply. Authenticate and demultiplex reports before calling Feedback.
// Stale or inconsistent reports are ignored.
func (s *Sender) Feedback(through, delivered uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if through <= s.through || through > s.sent.Load() || delivered <= s.delivered || delivered > through {
		return
	}
	// Only a full window tells us that the producer needs more credit.
	// Measure the wait for credit, excluding time spent idle by the producer.
	now := time.Now()
	stalled := s.waiting && now.Sub(s.blockedAt) >= stallDelay
	if stalled {
		s.stats.Stalls++
	}
	gap := through-s.through > delivered-s.delivered
	if !stalled && !gap {
		s.sampleDelivery(through, delivered, now)
	}
	if stalled || gap {
		// Revoke unused credit before recording the end of the burst.
		s.fastLimit.Store(0)
		sent := s.sent.Load()
		s.sample = pathSample{}
		if through > s.reducedThrough && s.stats.Window > minWindow {
			// A delayed report can also reflect scheduling or reverse-path
			// contention. Cut less aggressively than for a missing packet.
			cut := s.stats.Window / 4
			if gap {
				cut = s.stats.Window / 2
			}
			s.stats.Window = max(minWindow, s.stats.Window-cut)
			s.stats.Reductions++
			s.reducedThrough = sent
		}
		s.growAfter = sent + s.stats.Window
		s.constrained = false
	} else if through >= s.growAfter {
		if s.constrained {
			s.stats.Window = s.nextWindow()
			s.constrained = false
		}
		s.growAfter = through + s.stats.Window
	}
	s.through, s.delivered = through, delivered
	if s.sample.id == 0 {
		// Take the lock on the next send to start the next sample.
		s.fastLimit.Store(0)
	} else {
		s.fastLimit.Store(through + s.stats.Window)
	}
	s.stats.Reports++
	s.delay = probeDelay
	if s.waiting {
		s.waiting = false
		select {
		case s.progress <- struct{}{}:
		default:
		}
	}
}
