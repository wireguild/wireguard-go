// SPDX-License-Identifier: MIT

package conn

import "testing"

func TestWinRingSlots(t *testing.T) {
	var slots rioSlots
	slots.reset()
	var used [packetsPerRing]bool
	for range packetsPerRing {
		id := slots.take()
		if used[id] {
			t.Fatalf("slot %d reused while pending", id)
		}
		used[id] = true
	}
	for i := range 3 * packetsPerRing {
		id := uint16((i * 37) % packetsPerRing)
		slots.release(id)
		if got := slots.take(); got != id {
			t.Fatalf("reused %d, only %d completed", got, id)
		}
	}
}
