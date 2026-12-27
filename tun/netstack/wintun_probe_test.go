//go:build wintun_integration

// SPDX-License-Identifier: MIT

package netstack

import (
	"net/netip"
	"testing"
)

func TestWintunQueueAdmissions(t *testing.T) {
	dev, n := testStack(t, []netip.Addr{local4}, nil)
	c, err := n.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.2:30000"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	nic := dev.(*netTun)
	finish := nic.ObserveOutbound()
	// No TUN reader. Saturate the link and verify a successful socket write
	// does not imply a packet reached the link queue.
	packet := make([]byte, 64)
	for range 1025 {
		if size, err := c.Write(packet); err != nil || size != len(packet) {
			t.Fatalf("write %d: %v", size, err)
		}
	}
	admitted, queued := finish()
	if admitted != 1024 || queued != 1024 {
		t.Fatalf("1025 writes: admitted %d, queued %d", admitted, queued)
	}
	finish = nic.ObserveOutbound()
	if _, err := nic.Read([][]byte{make([]byte, 1420)}, []int{0}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(packet); err != nil {
		t.Fatal(err)
	}
	if admitted, queued := finish(); admitted != 1 || queued != 1024 {
		t.Fatalf("after draining one: admitted %d, queued %d", admitted, queued)
	}
}
