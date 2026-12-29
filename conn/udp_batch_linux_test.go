//go:build linux && !android

// SPDX-License-Identifier: MIT

package conn

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func loopbackReceiver(t testing.TB, network string) (*net.UDPConn, ReceiveFunc) {
	t.Helper()
	ip := net.IPv4(127, 0, 0, 1)
	if network == "udp6" {
		ip = net.IPv6loopback
	}
	c, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
	if network == "udp6" && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	s := NewStdNetBind().(*StdNetBind)
	if network == "udp6" {
		return c, s.makeReceiveIPv6(ipv6.NewPacketConn(c), c, true)
	}
	return c, s.makeReceiveIPv4(ipv4.NewPacketConn(c), c, true)
}

func TestBatchAddresses(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			c, recv := loopbackReceiver(t, network)
			senders := make([]*net.UDPConn, 2)
			for i := range senders {
				s, err := net.DialUDP(network, nil, c.LocalAddr().(*net.UDPAddr))
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				senders[i] = s
			}
			bufs := [][]byte{make([]byte, 64), make([]byte, 64)}
			sizes := make([]int, 2)
			var saved [2]Endpoint
			for round := range 2 {
				for i := range senders {
					if _, err := senders[i^round].Write([]byte{byte(i)}); err != nil {
						t.Fatal(err)
					}
				}
				eps := make([]Endpoint, 2)
				n, err := recv(bufs, sizes, eps)
				if n != 2 || err != nil {
					t.Fatalf("received %d: %v", n, err)
				}
				if round == 0 {
					copy(saved[:], eps)
				}
				for i := range eps {
					if sizes[i] != 1 || bufs[i][0] != byte(i) || eps[i].DstToString() != senders[i^round].LocalAddr().String() || saved[i].DstToString() != senders[i].LocalAddr().String() {
						t.Fatalf("unexpected packet %d in round %d", i, round)
					}
				}
			}
			c.Close()
			if _, err := recv(bufs, sizes, saved[:]); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("close: %v", err)
			}
		})
	}
}

func BenchmarkUDPBatch(b *testing.B) {
	for _, network := range []string{"udp4", "udp6"} {
		b.Run(network, func(b *testing.B) {
			c, recv := loopbackReceiver(b, network)
			addr := c.LocalAddr().(*net.UDPAddr).AddrPort()
			bufs := [][]byte{make([]byte, 64), make([]byte, 64)}
			sizes := make([]int, 2)
			eps := make([]Endpoint, 2)
			packet := make([]byte, 64)
			for b.Loop() {
				for range 2 {
					if _, err := c.WriteToUDPAddrPort(packet, addr); err != nil {
						b.Fatal(err)
					}
				}
				if n, err := recv(bufs, sizes, eps); err != nil || n != 2 {
					b.Fatalf("received %d: %v", n, err)
				}
			}
		})
	}
}
