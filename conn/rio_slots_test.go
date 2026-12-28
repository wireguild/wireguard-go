// SPDX-License-Identifier: MIT

package conn

import "testing"

func TestWinRingPrepareBatch(t *testing.T) {
	var slots rioSlots
	slots.reset(65)
	for range 65 {
		slots.take()
	}
	for _, id := range []uint16{17, 0, 64, 42} {
		slots.release(id)
	}
	want := []uint16{42, 64, 0, 17}
	for i, id := range want {
		if got := slots.peek(i); got != id {
			t.Fatalf("prepared slot %d = %d, want %d", i, got, id)
		}
	}
	// A failed second submission returns its slot. Only the first is busy.
	if got := slots.take(); got != want[0] {
		t.Fatalf("first submission = %d, want %d", got, want[0])
	}
	slots.release(slots.take())
	if slots.available != len(want)-1 {
		t.Fatalf("available after failure = %d", slots.available)
	}
	for i, id := range want[1:] {
		if got := slots.take(); got != id {
			t.Fatalf("retry slot %d = %d, want %d", i, got, id)
		}
	}
}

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
