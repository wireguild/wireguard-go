// SPDX-License-Identifier: MIT

package conn

import (
	"sync/atomic"

	"golang.org/x/sys/windows"

	"github.com/wireguild/wireguard-go/conn/winrio"
)

// WinRingStats describes one Open of a WinRingBind.
type WinRingStats struct {
	IPv4, IPv6 WinRingFamilyStats
}

// WinRingFamilyStats includes the socket buffer sizes reported by Winsock
// at Open, or -1 if an option could not be queried.
type WinRingFamilyStats struct {
	ReceiveBufferBytes, SendBufferBytes int
	RX, TX                              WinRingQueueStats
}

// WinRingQueueStats counts requests until their completions are dequeued.
// Outstanding includes preposted receives and completed but unreaped sends.
// Neither a full ring nor a full dequeue batch implies packet loss.
type WinRingQueueStats struct {
	Capacity, Outstanding, HighWater int
	Completions                      uint64 // includes failed requests, excludes shutdown drain
	CompletionErrors                 uint64 // nonzero RIO status, including oversized receives
	SubmitErrors                     uint64 // failed RIO submission or commit calls
	DequeueErrors                    uint64 // notification or dequeue failures
	Waits                            uint64 // calls to wait on the completion port
	FullBatches                      uint64 // dequeues returning the caller's full limit
	Oversized                        uint64 // oversized RX completions or rejected TX packets
}

// Stats reads independent counters without waiting for blocked readers or
// senders. A queue may advance between counter loads. TX completions are
// collected lazily when the ring runs out of slots.
func (bind *WinRingBind) Stats() WinRingStats {
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	return WinRingStats{IPv4: bind.v4.stats(), IPv6: bind.v6.stats()}
}

func (af *afWinRingBind) stats() WinRingFamilyStats {
	return WinRingFamilyStats{
		ReceiveBufferBytes: af.receiveBufferBytes,
		SendBufferBytes:    af.sendBufferBytes,
		RX:                 af.rx.stats(),
		TX:                 af.tx.stats(),
	}
}

func socketBufferBytes(sock windows.Handle, option int) int {
	n, err := windows.GetsockoptInt(sock, windows.SOL_SOCKET, option)
	if err != nil {
		return -1
	}
	return n
}

type rioCounters struct {
	outstanding, highWater                                     atomic.Uint32
	completions, completionErrors, submitErrors, dequeueErrors atomic.Uint64
	waits, fullBatches, oversized                              atomic.Uint64
}

func (ring *ringBuffer) stats() WinRingQueueStats {
	c := &ring.counters
	return WinRingQueueStats{
		Capacity:         len(ring.slots.free),
		Outstanding:      int(c.outstanding.Load()),
		HighWater:        int(c.highWater.Load()),
		Completions:      c.completions.Load(),
		CompletionErrors: c.completionErrors.Load(),
		SubmitErrors:     c.submitErrors.Load(),
		DequeueErrors:    c.dequeueErrors.Load(),
		Waits:            c.waits.Load(),
		FullBatches:      c.fullBatches.Load(),
		Oversized:        c.oversized.Load(),
	}
}

// Only the queue owner writes these gauges. Publish once per batch.
func (ring *ringBuffer) updateOccupancy() {
	n := uint32(len(ring.slots.free) - ring.slots.available)
	if n > ring.counters.highWater.Load() {
		ring.counters.highWater.Store(n)
	}
	ring.counters.outstanding.Store(n)
}

func (ring *ringBuffer) completed(results []winrio.Result, limit int) []winrio.Result {
	ring.counters.completions.Add(uint64(len(results)))
	if len(results) == limit {
		ring.counters.fullBatches.Add(1)
	}
	return results
}
