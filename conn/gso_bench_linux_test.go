// SPDX-License-Identifier: MIT

package conn

import (
	"fmt"
	"net"
	"testing"
)

func BenchmarkGSOPrepare(b *testing.B) {
	for _, n := range []int{1, 32, 128} {
		for _, size := range []int{64, 1420} {
			b.Run(fmt.Sprintf("%dx%d", n, size), func(b *testing.B) {
				bind := NewStdNetBind().(*StdNetBind)
				addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 42}
				ep := &StdNetEndpoint{AddrPort: addr.AddrPort()}
				bufs := make([][]byte, n)
				for i := range bufs {
					bufs[i] = make([]byte, size, 65535)
				}
				limit := min(udpSegmentMaxDatagrams, maxIPv4PayloadLen/size)
				want := (n + limit - 1) / limit
				b.ReportAllocs()
				for b.Loop() {
					msgs := bind.getMessages()
					used := coalesceMessages(addr, ep, bufs, *msgs, setGSOSize, nil, 0)
					if used != want {
						b.Fatalf("got %d messages, want %d", used, want)
					}
					if used < len(bufs) {
						resetGSOVectors((*msgs)[:used])
					}
					bind.putMessages(msgs, used)
				}
			})
		}
	}
}
