//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"os"
	"testing"

	"github.com/wireguild/wireguard-go/tun"
)

// Retain the original tight-loop workload as a diagnostic control. No
// configuration changes the zero-delivery assertion or the 500 ms drain.
func BenchmarkWintunScheduling(b *testing.B) {
	for _, size := range []int{64, 1300} {
		for _, tc := range []struct {
			name     string
			schedule loadSchedule
		}{
			{"tight", loadSchedule{}},
			{"windows", loadSchedule{txBurst: 8}},
			{"both", defaultLoadSchedule("udp", 0)},
		} {
			b.Run(fmt.Sprintf("bytes=%d/%s", size, tc.name), func(b *testing.B) {
				benchmarkWintunStages(b, size, 0, tc.schedule)
			})
		}
	}
}

func TestWintunLoadSchedule(t *testing.T) {
	for _, tc := range []struct {
		network string
		mbps    int
		want    uint64
	}{
		{"udp", 0, 8}, {"udp", 100, 8}, {"udp", 1000, 8}, {"tcp", 0, 0},
	} {
		s := defaultLoadSchedule(tc.network, tc.mbps)
		if s.txBurst != tc.want || s.rxBurst != tc.want || s.wait != nil {
			t.Fatalf("%s at %d: unexpected schedule %+v", tc.network, tc.mbps, s)
		}
	}
}

// Keep the Windows application in a separate process. Count the entire
// TX path at the same requested packet rate while varying one knob at a time.
func BenchmarkWintunIngress(b *testing.B) {
	const size, port = 1300, 32101
	for _, pps := range []int{150000, 200000} {
		for i, tc := range []struct{ ring, batch, receive int }{
			{8, 1, 0}, {8, 1, 1 << 20}, {8, 1, 2 << 20}, {8, 1, 4 << 20},
			{64, 1, 0}, {8, 16, 0}, {64, 1, 4 << 20},
		} {
			b.Run(fmt.Sprintf("pps=%d/ringMiB=%d/batch=%d/receive=%d", pps, tc.ring, tc.batch, tc.receive), func(b *testing.B) {
				nic, err := tun.CreateTUNWithOptions(fmt.Sprintf("WGIngress%d-%d-%d", os.Getpid(), pps, i), tun.WintunOptions{
					MTU: 1420, RingCapacity: uint32(tc.ring) << 20, BatchSize: tc.batch,
				})
				checkWindows(b, err)
				p, tx, _ := newStagePair(b, nic)
				actual, err := p.stack.ConfigureReceiveBuffer(tc.receive)
				checkWindows(b, err)
				b.ReportMetric(float64(actual), "gvisor-rcvbuf")
				path := newStagePath(size, port, 1, true)
				path.processSender = true
				tx.Store(path)
				defer func() { tx.Swap(nil).report(b, "tx") }()
				measureWintunPPS(b, p, nic, port, size, pps)
			})
		}
	}
}

// BenchmarkWintunQueuesUDP keeps the same adapter and tunnel across socket
// sizes. Each trial uses a new UDP port and an independent sender process.
func BenchmarkWintunQueuesUDP(b *testing.B) {
	const size = 1300
	for _, batch := range []int{1, 8, 16} {
		b.Run(fmt.Sprintf("batch=%d", batch), func(b *testing.B) {
			nic, err := tun.CreateTUNWithOptions(fmt.Sprintf("WGQueue%d", os.Getpid()), tun.WintunOptions{MTU: 1420, BatchSize: batch})
			checkWindows(b, err)
			p, tx, _ := newStagePair(b, nic)
			port := uint16(32150)
			for _, pps := range []int{100000, 150000} {
				for _, receive := range []int{212 << 10, 512 << 10, 1 << 20, 2 << 20, 4 << 20} {
					port++
					b.Run(fmt.Sprintf("pps=%d/KiB=%d", pps, receive>>10), func(b *testing.B) {
						actual, err := p.stack.ConfigureReceiveBuffer(receive)
						checkWindows(b, err)
						b.ReportMetric(float64(actual), "gvisor-rcvbuf")
						path := newStagePath(size, port, 1, true)
						path.processSender = true
						tx.Store(path)
						defer func() { tx.Swap(nil).report(b, "tx") }()
						start := processTime(b)
						measureWintunPPS(b, p, nic, port, size, pps)
						b.ReportMetric((processTime(b) - start).Seconds(), "cpu-s")
					})
				}
			}
		})
	}
}
