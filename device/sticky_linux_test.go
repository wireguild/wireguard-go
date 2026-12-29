//go:build !android

// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/rwcancel"
	"golang.org/x/sys/unix"
)

func TestRouteRefresh(t *testing.T) {
	// Obtain a real endpoint with loopback packet info.
	b := conn.NewStdNetBind()
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	eps := make([]conn.Endpoint, 1)
	if n, err := fns[0]([][]byte{make([]byte, 64)}, make([]int, 1), eps); err != nil || n != 1 {
		t.Fatalf("receive: %d, %v", n, err)
	}
	ep := eps[0].(*conn.StdNetEndpoint)
	if ep.SrcIfidx() == 0 {
		t.Fatal("missing packet info")
	}
	var d Device
	p := new(Peer)
	p.SetEndpointFromPacket(ep)
	d.peers.keyMap = map[NoisePublicKey]*Peer{{1}: p}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	cancel, err := rwcancel.NewRWCancel(pair[0])
	if err != nil {
		unix.Close(pair[0])
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); d.routineRouteListener(b, pair[0], cancel) }()
	defer func() {
		cancel.Cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("route listener did not stop")
		}
	}()
	// Simulate two independent route notifications and compare request IDs.
	notification := make([]byte, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(notification, uint32(len(notification)))
	binary.NativeEndian.PutUint16(notification[4:], unix.RTM_NEWROUTE)
	request := func() uint32 {
		t.Helper()
		if _, err := unix.Write(pair[1], notification); err != nil {
			t.Fatal(err)
		}
		if n, err := unix.Poll([]unix.PollFd{{Fd: int32(pair[1]), Events: unix.POLLIN}}, 2000); err != nil || n != 1 {
			t.Fatalf("waiting for route request: %d, %v", n, err)
		}
		var buf [128]byte
		if n, err := unix.Read(pair[1], buf[:]); err != nil || n < unix.SizeofNlMsghdr {
			t.Fatalf("route request: %d, %v", n, err)
		}
		return binary.NativeEndian.Uint32(buf[8:])
	}
	first, second := request(), request()
	if first == second || first == 0 || second == 0 {
		t.Fatalf("ambiguous request IDs %d and %d", first, second)
	}
}
