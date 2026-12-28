// SPDX-License-Identifier: MIT

package udpflow

import "time"

// Receiver schedules cumulative reports for one direction of one session.
// Start with a zero value. Use it from one goroutine.
type Receiver struct {
	highest, count uint64
	last           time.Time
}

// Processed records a unique, validated datagram after application processing.
// The caller must filter duplicates. When due, send through and delivered back
// to the corresponding Sender, independently of any outbound data window.
func (r *Receiver) Processed(id uint64) (through, delivered uint64, due bool) {
	gap := id > r.highest+1
	r.highest = max(r.highest, id)
	r.count++
	// Reply promptly to the first datagram and to isolated timeout probes.
	if !gap && r.count%minWindow != 0 && time.Since(r.last) < stallDelay {
		return r.highest, r.count, false
	}
	r.last = time.Now()
	return r.highest, r.count, true
}
