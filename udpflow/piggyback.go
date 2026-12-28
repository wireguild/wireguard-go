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
	armed              bool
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
		if !p.armed {
			p.timer.Reset(reportDelay)
			p.armed = true
		}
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
	if !p.pending.Load() {
		return 0, 0, false
	}
	// Reuse the wakeup across reports during continuous duplex traffic.
	p.pending.Store(false)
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
			if !p.pending.Load() {
				p.armed = false
				p.mu.Unlock()
				continue
			}
			// A newer report may have replaced one claimed by Take.
			if left := time.Until(p.deadline); left > 0 {
				p.timer.Reset(left)
				p.mu.Unlock()
				continue
			}
			p.armed = false
			high, n := p.through, p.delivered
			p.pending.Store(false)
			p.mu.Unlock()
			if err := send(high, n); err != nil {
				return err
			}
		}
	}
}
