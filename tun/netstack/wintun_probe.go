//go:build wintun_integration

// SPDX-License-Identifier: MIT

package netstack

import "sync/atomic"

// UDPReceiveErrors counts datagrams rejected by full, frozen or closed
// UDP receivers across this isolated stack.
func (n *Net) UDPReceiveErrors() uint64 {
	return n.stack.Stats().UDP.ReceiveBufferErrors.Value()
}

type queueAdmissions struct{ n atomic.Uint64 }

func (a *queueAdmissions) WriteNotify() { a.n.Add(1) }

// ObserveOutbound counts successful admissions to the link queue.
// The notification carries no payload, so use only on an isolated test peer.
// Call the returned function once, after stopping all writers.
func (t *netTun) ObserveOutbound() func() (uint64, int) {
	// CI also builds this file against the baseline channel endpoint.
	if e, ok := any(t.ep).(interface{ observeOutbound() func() (uint64, int) }); ok {
		return e.observeOutbound()
	}
	a := new(queueAdmissions)
	handle := t.ep.AddNotify(a)
	return func() (uint64, int) {
		t.ep.RemoveNotify(handle)
		return a.n.Load(), t.ep.NumQueued()
	}
}
