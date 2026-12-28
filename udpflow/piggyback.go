// SPDX-License-Identifier: MIT

package udpflow

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Piggyback shares cumulative reports between an application reader and its
// local reverse writer. Use one per receiving direction, created by NewPiggyback.
type Piggyback struct {
	mu                 sync.Mutex
	pending            atomic.Bool
	timer              *time.Timer
	deadline           time.Time
	through, delivered uint64
}

const reportDelay = 2 * time.Millisecond

func NewPiggyback() *Piggyback {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	return &Piggyback{timer: timer}
}

// Queue schedules a due Receiver report. A newer report supersedes the
// pending one without extending the deadline.
func (p *Piggyback) Queue(through, delivered uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.through, p.delivered = through, delivered
	if !p.pending.Load() {
		p.deadline = time.Now().Add(reportDelay)
		p.timer.Reset(reportDelay)
		p.pending.Store(true)
	}
}

// Take claims a report for the next outgoing payload. Call only after
// acquiring send credit and checking that the payload has enough room.
func (p *Piggyback) Take() (through, delivered uint64, ok bool) {
	if !p.pending.Load() {
		return 0, 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.pending.Swap(false) {
		return 0, 0, false
	}
	p.timer.Stop()
	return p.through, p.delivered, true
}

// Run sends unclaimed reports independently of data credit after 2 ms.
// Run it once in a separate goroutine. Cancel ctx on session shutdown.
// The callback must support concurrent writes with the application.
func (p *Piggyback) Run(ctx context.Context, send func(uint64, uint64) error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.timer.C:
			p.mu.Lock()
			// A writer may have taken the expired report and a reader
			// armed the timer again before this goroutine acquired mu.
			if !p.pending.Load() || time.Now().Before(p.deadline) {
				p.mu.Unlock()
				continue
			}
			high, n := p.through, p.delivered
			p.pending.Store(false)
			p.mu.Unlock()
			if err := send(high, n); err != nil {
				return err
			}
		}
	}
}
