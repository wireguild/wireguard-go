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

// peek returns the slot that the (i+1)th consecutive take will consume.
func (s *rioSlots) peek(i int) uint16 {
	return s.free[s.available-1-i]
}

func (s *rioSlots) take() uint16 {
	id := s.peek(0)
	s.available--
	return id
}

func (s *rioSlots) release(slot uint16) {
	s.free[s.available] = slot
	s.available++
}
