//go:build linux && !android

// SPDX-License-Identifier: MIT

package conn

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/ipv6"
)

type packetReader struct {
	addr    *net.UDPAddr
	control []byte
	count   int
}

func (r *packetReader) ReadBatch(msgs []ipv6.Message, _ int) (int, error) {
	for i := range msgs[:r.count] {
		m := &msgs[i]
		m.Addr = r.addr
		m.N = copy(m.Buffers[0], []byte{1, 2, 3, 4})
		m.NN = copy(m.OOB, r.control)
	}
	return r.count, nil
}

// Isolate receive-side bookkeeping from system calls and address parsing.
func BenchmarkReceiveIP(b *testing.B) {
	for _, tc := range []struct {
		count int
		gro   bool
	}{{1, false}, {16, false}, {IdealBatchSize, false}, {1, true}} {
		b.Run(fmt.Sprintf("n%d/gro%t", tc.count, tc.gro), func(b *testing.B) {
			bind := NewStdNetBind().(*StdNetBind)
			src := netip.MustParseAddr("127.0.0.1")
			ep := new(StdNetEndpoint)
			setSrc(ep, src, 5)
			r := &packetReader{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 42}, control: make([]byte, stickyControlSize), count: tc.count}
			setSrcControl(&r.control, ep)
			bufs := make([][]byte, IdealBatchSize)
			sizes := make([]int, len(bufs))
			eps := make([]Endpoint, len(bufs))
			for i := range bufs {
				bufs[i] = make([]byte, 64)
			}
			b.ReportAllocs()
			for b.Loop() {
				n, err := bind.receiveIP(r, nil, tc.gro, bufs, sizes, eps)
				if err != nil || n != tc.count {
					b.Fatalf("received %d packets, error %v", n, err)
				}
			}
			for i, e := range eps[:tc.count] {
				if sizes[i] != 4 || e.SrcIP() != src || e.(*StdNetEndpoint).SrcIfidx() != 5 || e.DstIP() != src {
					b.Fatalf("invalid packet %d", i)
				}
			}
		})
	}
}
