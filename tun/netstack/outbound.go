// SPDX-License-Identifier: MIT

package netstack

import (
	"context"
	"os"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// OutboundQueueStats describes the link queue in packets.
type OutboundQueueStats struct {
	Capacity int
	Queued   int
	// Dropped counts packets rejected because the queue was full since
	// creation. It excludes packets discarded by Close or a short TUN buffer.
	Dropped uint64
}

// OutboundQueueStats samples queue depth and cumulative overflow independently.
func (n *Net) OutboundQueueStats() OutboundQueueStats {
	return OutboundQueueStats{
		Capacity: n.ep.capacity,
		Queued:   n.ep.NumQueued(),
		Dropped:  n.ep.dropped.Load(),
	}
}

type outboundEndpoint struct {
	*channel.Endpoint
	capacity int
	dropped  atomic.Uint64
	batches  sync.RWMutex
	closed   atomic.Bool
	waiters  atomic.Pointer[chan struct{}]
}

// WaitForOutboundSpace lets application senders slow down before UDP writes
// overflow the link. At 75% occupancy it waits for the queue to drain to
// half capacity. It does not reserve space against other senders.
func (n *Net) WaitForOutboundSpace(ctx context.Context) error {
	e := n.ep
	if e.closed.Load() {
		return os.ErrClosed
	}
	if e.NumQueued()*4 < e.capacity*3 {
		return ctx.Err()
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		wait := e.waiters.Load()
		if wait == nil {
			ch := make(chan struct{})
			if !e.waiters.CompareAndSwap(nil, &ch) {
				continue
			}
			wait = &ch
		}
		// Subscribe before checking depth and Close to avoid a lost wakeup.
		if e.closed.Load() {
			return os.ErrClosed
		}
		if e.NumQueued() <= e.capacity/2 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-*wait:
			if e.closed.Load() {
				return os.ErrClosed
			}
			if e.NumQueued() <= e.capacity/2 {
				return ctx.Err()
			}
		}
	}
}

func (e *outboundEndpoint) notifySenders() {
	wait := e.waiters.Load()
	if wait == nil || (!e.closed.Load() && e.NumQueued() > e.capacity/2) {
		return
	}
	if e.waiters.CompareAndSwap(wait, nil) {
		close(*wait)
	}
}

func (e *outboundEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	// channel reports overflow as a short write with nil error. Close can
	// give the same result only after part of a list was written, so keep
	// it out of multi-packet writes. Single-packet writes need no extra lock.
	total := pkts.Len()
	if total > 1 {
		e.batches.RLock()
		defer e.batches.RUnlock()
	}
	n, err := e.Endpoint.WritePackets(pkts)
	if err == nil && n < total {
		e.dropped.Add(uint64(total - n))
	}
	return n, err
}

func (e *outboundEndpoint) Close() {
	e.closed.Store(true)
	e.notifySenders()
	e.batches.Lock()
	defer e.batches.Unlock()
	e.Endpoint.Close()
}
