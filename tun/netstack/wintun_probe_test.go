//go:build wintun_integration

// SPDX-License-Identifier: MIT

package netstack

import (
	"net/netip"
	"os"
	"testing"
	"time"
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

func TestWintunUDPReceiveErrors(t *testing.T) {
	src, sender := testStack(t, []netip.Addr{local4}, nil)
	addr := netip.MustParseAddrPort("192.0.2.2:30000")
	dst, receiver, err := CreateNetTUNWithOptions([]netip.Addr{addr.Addr()}, nil, 1420, Options{ReceiveBufferSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	server, err := receiver.ListenUDPAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// Raising the default affects only sockets opened after this one.
	if size, err := receiver.ConfigureReceiveBuffer(2 << 20); err != nil || size != 2<<20 {
		t.Fatalf("buffer=%d, error=%v", size, err)
	}
	client, err := sender.DialUDPAddrPort(netip.AddrPort{}, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	const sent = 64
	// Feed every packet to the listening socket before the application
	// starts reading. The link queue never holds more than one packet.
	packet := make([]byte, 1300)
	buf, sizes := make([]byte, 1500), []int{0}
	for range sent {
		if _, err := client.Write(packet); err != nil {
			t.Fatal(err)
		}
		if n, err := src.Read([][]byte{buf}, sizes, 0); err != nil || n != 1 {
			t.Fatalf("read %d: %v", n, err)
		}
		if n, err := dst.Write([][]byte{buf[:sizes[0]]}, 0); err != nil || n != 1 {
			t.Fatalf("inject %d: %v", n, err)
		}
	}
	rejected := receiver.UDPReceiveErrors()
	if rejected == 0 || rejected >= sent || sender.OutboundQueueStats().Dropped != 0 {
		t.Fatalf("unexpected receive errors %d, outbound %+v", rejected, sender.OutboundQueueStats())
	}
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for range sent - rejected {
		if n, err := server.Read(buf); err != nil || n != len(packet) {
			t.Fatalf("receive %d: %v", n, err)
		}
	}
	if err := server.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Read(buf); !os.IsTimeout(err) {
		t.Fatalf("unexpected additional datagram or error: %v", err)
	}
}
