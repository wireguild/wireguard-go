//go:build linux && !android

// SPDX-License-Identifier: MIT

package conn

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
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
				n, err := bind.receiveIP(r, nil, tc.gro, false, bufs, sizes, eps)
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

type groReader struct{ segments int }

func (r groReader) ReadBatch(msgs []ipv6.Message, _ int) (int, error) {
	for i := range msgs {
		m := &msgs[i]
		m.Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: i + 1}
		m.N = r.segments
		for j := range m.N {
			m.Buffers[0][j] = byte(i*r.segments + j)
		}
		control := m.OOB[:0]
		setGSOSize(&control, 1)
		(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).Type = unix.UDP_GRO
		m.NN = len(control)
	}
	return len(msgs), nil
}

func TestReceiveGROBatch(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	bufs := make([][]byte, IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 128)
	}
	sizes := make([]int, len(bufs))
	eps := make([]Endpoint, len(bufs))
	for _, segments := range []int{1, 64, 65, 2} {
		n, err := bind.receiveIP(groReader{segments}, nil, true, false, bufs, sizes, eps)
		if segments*2 > len(bufs) {
			if err == nil {
				t.Fatal("expected split overflow")
			}
			continue
		}
		if err != nil || n != segments*2 {
			t.Fatalf("received %d packets, error %v", n, err)
		}
		for i := range n {
			if sizes[i] != 1 || bufs[i][0] != byte(i) || eps[i].(*StdNetEndpoint).Port() != uint16(i/segments+1) {
				t.Fatalf("wrong segment %d in batch of %d", i, n)
			}
		}
	}
}

func TestReceiveEndpointLifetime(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	var source StdNetEndpoint
	ip := netip.MustParseAddr("127.0.0.1")
	setSrc(&source, ip, 5)
	r := &packetReader{addr: &net.UDPAddr{IP: ip.AsSlice(), Port: 42}, count: 17, control: make([]byte, stickyControlSize)}
	setSrcControl(&r.control, &source)
	bufs := make([][]byte, r.count)
	for i := range bufs {
		bufs[i] = make([]byte, 64)
	}
	sizes, eps := make([]int, r.count), make([]Endpoint, r.count)
	receive := func() {
		t.Helper()
		if n, err := bind.receiveIP(r, nil, false, false, bufs, sizes, eps); n != r.count || err != nil {
			t.Fatalf("received %d packets, error %v", n, err)
		}
	}
	receive()
	saved := append([]Endpoint(nil), eps...)
	saved[0].ClearSrc()
	r.addr.Port++
	receive()
	for i, ep := range saved {
		if ep.(*StdNetEndpoint).Port() != 42 || eps[i].(*StdNetEndpoint).Port() != 43 || eps[i].SrcIP() != ip {
			t.Fatalf("endpoint %d reused across batches", i)
		}
		if i != 0 && ep.SrcIP() != ip {
			t.Fatalf("clearing endpoint 0 changed endpoint %d", i)
		}
	}
}

func BenchmarkReceiveIPGRO(b *testing.B) {
	for _, segments := range []int{1, 16, 64} {
		b.Run(fmt.Sprint(segments), func(b *testing.B) {
			bind := NewStdNetBind().(*StdNetBind)
			bufs := make([][]byte, IdealBatchSize)
			for i := range bufs {
				bufs[i] = make([]byte, 128)
			}
			sizes := make([]int, len(bufs))
			eps := make([]Endpoint, len(bufs))
			b.ReportAllocs()
			for b.Loop() {
				n, err := bind.receiveIP(groReader{segments}, nil, true, false, bufs, sizes, eps)
				if err != nil || n != 2*segments {
					b.Fatalf("received %d packets, error %v", n, err)
				}
			}
			for i := range 2 * segments {
				if bufs[i][0] != byte(i) || sizes[i] != 1 || eps[i].(*StdNetEndpoint).Port() != uint16(i/segments+1) {
					b.Fatalf("unexpected segment %d", i)
				}
			}
		})
	}
}

func TestGROEndpointOwnership(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	ip := netip.MustParseAddr("127.0.0.1")
	var source StdNetEndpoint
	setSrc(&source, ip, 7)
	control := make([]byte, stickyControlSize)
	setSrcControl(&control, &source)
	msg := ipv6.Message{Addr: &net.UDPAddr{IP: ip.AsSlice()}, Buffers: [][]byte{{1, 2, 3}}, N: 3, OOB: control, NN: len(control)}
	eps := make([]Endpoint, 2)
	bufs := [][]byte{make([]byte, 2), msg.Buffers[0]}
	sizes := make([]int, 2)
	n, err := bind.splitCoalescedMessages([]ipv6.Message{msg}, bufs, sizes, eps, 1, false, func([]byte) (int, error) { return 2, nil })
	if err != nil || n != 2 || sizes[1] != 1 || bufs[1][0] != 3 {
		t.Fatalf("invalid split: %v %d %v", err, n, sizes)
	}
	clear(control)
	eps[0].ClearSrc()
	if eps[1].SrcIP() != ip || eps[1].(*StdNetEndpoint).SrcIfidx() != 7 {
		t.Fatal("shared mutable source between segments")
	}
}

type payloadReader struct {
	data []byte
	oob  []byte
	addr *net.UDPAddr
}

func (r *payloadReader) ReadBatch(msgs []ipv6.Message, _ int) (int, error) {
	m := &msgs[0]
	m.Addr = r.addr
	m.N = copy(m.Buffers[0], r.data)
	m.NN = copy(m.OOB, r.oob)
	return 1, nil
}

func BenchmarkGROPayload(b *testing.B) {
	for _, segments := range []int{1, 8, 40} {
		b.Run(fmt.Sprint(segments), func(b *testing.B) {
			const size = 1420
			r := &payloadReader{data: make([]byte, size*segments), addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 42}}
			for i := range segments {
				r.data[i*size] = byte(i + 1)
			}
			if segments > 1 {
				r.oob = make([]byte, 0, gsoControlSize)
				setGSOSize(&r.oob, size)
				(*unix.Cmsghdr)(unsafe.Pointer(&r.oob[0])).Type = unix.UDP_GRO
			}
			bind := NewStdNetBind().(*StdNetBind)
			bufs := make([][]byte, IdealBatchSize)
			for i := range bufs {
				bufs[i] = make([]byte, 65535)
			}
			sizes := make([]int, len(bufs))
			eps := make([]Endpoint, len(bufs))
			b.ReportAllocs()
			for b.Loop() {
				n, err := bind.receiveIP(r, nil, true, false, bufs, sizes, eps)
				if err != nil || n != segments {
					b.Fatal(n, err)
				}
			}
			for i := range segments {
				if sizes[i] != size || bufs[i][0] != byte(i+1) {
					b.Fatal(i)
				}
			}
		})
	}
}

func TestGROShortFirstBuffer(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	bufs := [][]byte{make([]byte, 1), make([]byte, 8), make([]byte, 8), make([]byte, 8)}
	sizes := make([]int, len(bufs))
	eps := make([]Endpoint, len(bufs))
	r := &payloadReader{data: []byte{1, 2, 3}, addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4()}, oob: make([]byte, 0, gsoControlSize)}
	setGSOSize(&r.oob, 1)
	(*unix.Cmsghdr)(unsafe.Pointer(&r.oob[0])).Type = unix.UDP_GRO
	n, err := bind.receiveIP(r, nil, true, false, bufs, sizes, eps)
	if err != nil || n != 3 || bufs[2][0] != 3 {
		t.Fatalf("truncated GRO datagram: n=%d err=%v", n, err)
	}
}

func TestSharedGROEndpoints(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	bufs := make([][]byte, IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 128)
	}
	eps := make([]Endpoint, len(bufs))
	sizes := make([]int, len(bufs))
	for _, segments := range []int{32, 1} {
		n, err := bind.receiveIP(groReader{segments}, nil, true, true, bufs, sizes, eps)
		if err != nil || n != 2*segments {
			t.Fatalf("received %d packets, error %v", n, err)
		}
		if eps[0] == eps[segments] {
			t.Fatal("different datagrams shared an endpoint")
		}
		for i := range n {
			if eps[i] != eps[i/segments*segments] || eps[i].(*StdNetEndpoint).Port() != uint16(i/segments+1) {
				t.Fatalf("wrong endpoint for segment %d", i)
			}
		}
	}
}
