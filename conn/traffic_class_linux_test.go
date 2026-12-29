// SPDX-License-Identifier: MIT

package conn

import (
	"net"
	"testing"

	"golang.org/x/net/ipv6"
)

func TestTrafficClassOffload(t *testing.T) {
	for _, ip := range []net.IP{net.IPv4(127, 0, 0, 1).To4(), net.IPv6loopback} {
		addr := &net.UDPAddr{IP: ip, Port: 1234}
		ep := &StdNetEndpoint{AddrPort: addr.AddrPort()}
		for _, tc := range []struct {
			config TrafficClassConfig
			want   []byte
		}{
			{TrafficClassConfig{}, []byte{0}},
			{TrafficClassConfig{CopyDSCP: true}, []byte{0xb8, 0}},
			{TrafficClassConfig{ECN: true}, []byte{2, 3, 0}},
			{TrafficClassConfig{CopyDSCP: true, ECN: true}, []byte{0xba, 0xbb, 0x03, 0}},
		} {
			classes := []byte{0xba, 0xba, 0xbb, 3, 0}
			bufs := make([][]byte, len(classes))
			msgs := make([]ipv6.Message, len(classes))
			for i := range msgs {
				bufs[i] = make([]byte, 32, 256)
				msgs[i].Buffers = make([][]byte, 1)
				msgs[i].OOB = make([]byte, 0, trafficClassControlSize+gsoControlSize)
			}
			n := coalesceMessages(addr, ep, bufs, msgs, setGSOSize, classes, tc.config.mask())
			if n != len(tc.want) {
				t.Fatalf("%+v got %d coalesced packets, want %d", tc.config, n, len(tc.want))
			}
			for i, want := range tc.want {
				if got := getTrafficClass(msgs[i].OOB); got != want {
					t.Errorf("%+v message %d class %x, want %x", tc.config, i, got, want)
				}
			}
		}
	}
}

func TestTrafficClassGRO(t *testing.T) {
	msgs := make([]ipv6.Message, 3)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, 128)}
		msgs[i].OOB = make([]byte, trafficClassControlSize)
	}
	control := msgs[2].OOB[:0]
	setTrafficClass(&control, true, 0xbb)
	msgs[2].N, msgs[2].NN = 96, len(control)
	msgs[2].Addr = &net.UDPAddr{IP: net.IPv6loopback}
	eps := make([]Endpoint, len(msgs))
	bind := NewStdNetBind().(*StdNetBind)
	n, err := bind.splitCoalescedMessages(msgs[2:], messageBuffers(msgs), make([]int, len(msgs)), eps, 2, false, func([]byte) (int, error) { return 32, nil })
	if err != nil || n != 3 {
		t.Fatalf("GRO got %d messages, err %v", n, err)
	}
	for i, ep := range eps {
		if got := ep.(*StdNetEndpoint).ReceivedECN(); got != 3 {
			t.Errorf("segment %d class %x", i, got)
		}
	}
}
