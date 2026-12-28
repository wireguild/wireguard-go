// SPDX-License-Identifier: MIT

package conn

import "testing"

func TestWinRingSlots(t *testing.T) {
	var slots rioSlots
	for _, depth := range []int{64, 65, packetsPerRing, 8192} {
		slots.reset(depth)
		used := make([]bool, depth)
		for range depth {
			id := slots.take()
			if used[id] {
				t.Fatalf("slot %d reused while pending", id)
			}
			used[id] = true
		}
		for i := range 3 * depth {
			id := uint16((i * 37) % depth)
			slots.release(id)
			if got := slots.take(); got != id {
				t.Fatalf("reused %d, only %d completed", got, id)
			}
		}
	}
}
