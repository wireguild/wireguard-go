// SPDX-License-Identifier: MIT

package device

import (
	"testing"
	"time"
)

// udpPacer divides one aggregate payload budget evenly among all senders,
// including both directions. Each sender keeps its own copy. A millisecond
// can contain many packets, so avoid a timer or a clock read per datagram.
type udpPacer struct {
	mbps, flowBits int64
	slot           int64
	phase          time.Duration
}

func newUDPPacer(mbps, size, flows, index int) udpPacer {
	return udpPacer{
		mbps:     int64(mbps),
		flowBits: int64(size * 8 * flows),
		// Stagger wakeups within the millisecond instead of having all
		// senders inject their grants at the same instant.
		phase: time.Millisecond * time.Duration(index) / time.Duration(flows),
	}
}

func (p *udpPacer) grant(elapsed time.Duration) (int64, time.Duration) {
	elapsed += p.phase
	slot := elapsed.Milliseconds()
	if slot == p.slot {
		return 0, time.Duration(slot+1)*time.Millisecond - elapsed
	}
	// Count cumulative whole packets to carry fractional credit. After a
	// stall, discard all but two milliseconds of debt to bound catch-up.
	packets := func(ms int64) int64 { return ms * p.mbps * 1000 / p.flowBits }
	n := packets(slot) - packets(max(p.slot, slot-2))
	p.slot = slot
	return n, 0
}

func TestWintunUDPPacing(t *testing.T) {
	for _, mbps := range []int{10, 50, 100, 250, 500, 1000} {
		for _, flows := range []int{2, 8} {
			for _, size := range []int{64, 1300} {
				p := newUDPPacer(mbps, size, flows, 0)
				var sent int64
				for ms := int64(1); ms <= 1000; ms++ {
					now := time.Duration(ms) * time.Millisecond
					n, _ := p.grant(now)
					sent += n * int64(flows*size*8)
					if diff := int64(mbps)*1000*ms - sent; diff < 0 || diff >= int64(flows*size*8) {
						t.Fatalf("%d Mbit/s, %d flows, %d bytes: sent %d bits at %v", mbps, flows, size, sent, now)
					}
					if n, wait := p.grant(now + 250*time.Microsecond); n != 0 || wait != 750*time.Microsecond {
						t.Fatalf("repeated grant in same slot: %d packets, wait %v", n, wait)
					}
				}
			}
		}
	}
}

func TestWintunUDPPacingStall(t *testing.T) {
	p := udpPacer{mbps: 100, flowBits: 10000}
	if n, _ := p.grant(time.Second); n != 20 {
		t.Fatalf("grant after stall = %d, want 20", n)
	}
	if n, _ := p.grant(time.Second + time.Millisecond); n != 10 {
		t.Fatalf("grant after recovery = %d, want 10", n)
	}
}

func TestWintunUDPPacingPhase(t *testing.T) {
	for i := range 8 {
		p := newUDPPacer(100, 64, 8, i)
		want := time.Duration(8-i) * 125 * time.Microsecond
		if n, wait := p.grant(0); n != 0 || wait != want {
			t.Fatalf("flow %d: initial credit %d, wait %v, want 0 and %v", i, n, wait, want)
		}
		if n, _ := p.grant(want); n != 24 {
			t.Fatalf("flow %d: first grant %d, want 24", i, n)
		}
	}
}
