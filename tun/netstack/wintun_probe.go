//go:build wintun_integration

// SPDX-License-Identifier: MIT

package netstack

import "sync/atomic"

type queueAdmissions struct{ n atomic.Uint64 }

func (a *queueAdmissions) WriteNotify() { a.n.Add(1) }

// ObserveOutbound counts successful admissions to the gVisor link queue.
// The notification carries no payload, so use only on an isolated test peer.
// Call the returned function once, after stopping all writers.
func (t *netTun) ObserveOutbound() func() (uint64, int) {
	a := new(queueAdmissions)
	handle := t.ep.AddNotify(a)
	return func() (uint64, int) {
		t.ep.RemoveNotify(handle)
		return a.n.Load(), t.ep.NumQueued()
	}
}
