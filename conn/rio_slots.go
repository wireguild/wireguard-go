// SPDX-License-Identifier: MIT

package conn

const packetsPerRing = 1024

// rioSlots tracks the free slots of one registered buffer. RIO can complete
// requests out of order. The request context always identifies the slot.
type rioSlots struct {
	free      []uint16
	available int
}

func (s *rioSlots) reset(size int) {
	s.free = make([]uint16, size)
	for i := range s.free {
		s.free[i] = uint16(i)
	}
	s.available = len(s.free)
}

func (s *rioSlots) take() uint16 {
	s.available--
	return s.free[s.available]
}

func (s *rioSlots) release(slot uint16) {
	s.free[s.available] = slot
	s.available++
}
