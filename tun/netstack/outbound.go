// SPDX-License-Identifier: MIT

package netstack

import (
	"context"
	"os"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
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
		Capacity: cap(n.ep.queue),
		Queued:   len(n.ep.queue),
		Dropped:  n.ep.dropped.Load(),
	}
}

type outboundEndpoint struct {
	*channel.Endpoint
	// Keep only the wire bytes. ToBuffer shares the underlying chunks
	// without cloning the stack's per-packet routing and protocol state.
	queue     chan buffer.Buffer
	observers int
	admitted  atomic.Uint64
	dropped   atomic.Uint64
	batches   sync.RWMutex // serializes Close and observer changes against WritePackets
	closed    atomic.Bool
	waiters   atomic.Pointer[chan struct{}]
}

// WaitForOutboundSpace lets application senders slow down before UDP writes
// overflow the link. At 75% occupancy it waits for the queue to drain to
// half capacity. It does not reserve space against other senders.
func (n *Net) WaitForOutboundSpace(ctx context.Context) error {
	e := n.ep
	if e.closed.Load() {
		return os.ErrClosed
	}
	if len(e.queue)*4 < cap(e.queue)*3 {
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
		if len(e.queue) <= cap(e.queue)/2 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-*wait:
			if e.closed.Load() {
				return os.ErrClosed
			}
			if len(e.queue) <= cap(e.queue)/2 {
				return ctx.Err()
			}
		}
	}
}

func (e *outboundEndpoint) notifySenders() {
	wait := e.waiters.Load()
	if wait == nil || (!e.closed.Load() && len(e.queue) > cap(e.queue)/2) {
		return
	}
	if e.waiters.CompareAndSwap(wait, nil) {
		close(*wait)
	}
}

// WritePacket implements stack.QueueingDiscipline directly. The default
// discipline allocates a one-element PacketBufferList for every datagram.
func (e *outboundEndpoint) WritePacket(pkt *stack.PacketBuffer) tcpip.Error {
	_, err := e.enqueue([]*stack.PacketBuffer{pkt})
	return err
}

func (e *outboundEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	return e.enqueue(pkts.AsSlice())
}

func (e *outboundEndpoint) enqueue(pkts []*stack.PacketBuffer) (int, tcpip.Error) {
	e.batches.RLock()
	defer e.batches.RUnlock()
	if e.closed.Load() {
		return 0, &tcpip.ErrClosedForSend{}
	}
	n := 0
enqueue:
	for _, pkt := range pkts {
		b := pkt.ToBuffer()
		select {
		case e.queue <- b:
			n++
		default:
			b.Release()
			e.dropped.Add(uint64(len(pkts) - n))
			break enqueue
		}
	}
	if e.observers != 0 {
		e.admitted.Add(uint64(n))
	}
	return n, nil
}

func (e *outboundEndpoint) Close() {
	e.batches.Lock()
	defer e.batches.Unlock()
	if e.closed.Swap(true) {
		return
	}
	e.notifySenders()
	close(e.queue)
	for b := range e.queue {
		b.Release()
	}
	e.Endpoint.Close()
}
