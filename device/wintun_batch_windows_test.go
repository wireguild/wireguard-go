//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
)

func init() {
	readRingDrops = func(nic tun.Device) uint64 { return nic.(*tun.NativeTun).Stats().SendRingDrops }
}

func configuredPair(tb testing.TB, opts tun.WintunOptions) (wintunPair, *tun.NativeTun) {
	tb.Helper()
	bind, err := conn.NewWinRingBindWithBatchSize(opts.BatchSize)
	checkWindows(tb, err)
	if _, ok := bind.(*conn.WinRingBind); !ok {
		tb.Fatal("RIO unavailable: cannot verify batching on the fallback bind")
	}
	nic, err := tun.CreateTUNWithOptions(fmt.Sprintf("WGBatch%d", os.Getpid()), opts)
	checkWindows(tb, err)
	return newWintunPair(tb, nic, bind), nic
}

func TestWintunBatchedTunnel(t *testing.T) {
	p, nic := configuredPair(t, tun.WintunOptions{BatchSize: 16, RingCapacity: 1 << 20, MTU: 1420})
	verifyEcho(t, p.echo(t, false))
	verifyEcho(t, p.echo(t, true))
	if drops := nic.Stats().SendRingDrops; drops != 0 {
		t.Fatalf("unexpected ring drops: %d", drops)
	}
}

func BenchmarkWintunBatch(b *testing.B) {
	for _, tc := range []struct {
		batch, ringMiB int
		spin           time.Duration
	}{
		{1, 8, 0}, {8, 8, 0}, {16, 8, 0}, {32, 8, 0}, {64, 8, 0},
		{16, 1, 0}, {16, 16, 0}, {16, 8, -1}, {16, 8, 5 * time.Microsecond},
	} {
		name := fmt.Sprintf("batch=%d/ringMiB=%d/spin=%s", tc.batch, tc.ringMiB, tc.spin)
		b.Run(name, func(b *testing.B) {
			p, nic := configuredPair(b, tun.WintunOptions{BatchSize: tc.batch, RingCapacity: uint32(tc.ringMiB) << 20, MTU: 1420, SpinDuration: tc.spin})
			for _, size := range []int{64, 1300} {
				b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) {
					before := nic.Stats()
					benchmarkTunnel(b, p, size)
					b.ReportMetric(float64(nic.Stats().SendRingDrops-before.SendRingDrops), "ring-drops")
				})
			}
		})
	}
}

// Compare identical offered loads across batch limits, then saturate each pair.
func BenchmarkWintunBatchLoad(b *testing.B) {
	for _, batch := range []int{1, 8, 16, 32, 64} {
		b.Run(fmt.Sprintf("batch=%d", batch), func(b *testing.B) {
			port := uint16(31000)
			for _, mbps := range []int{50, 0} {
				for _, size := range []int{64, 1300} {
					b.Run(fmt.Sprintf("bytes=%d/mbps=%d", size, mbps), func(b *testing.B) {
						p, nic := configuredPair(b, tun.WintunOptions{BatchSize: batch, RingCapacity: 8 << 20, MTU: 1420, RestartOnInvalidData: mbps == 0})
						probe := p.echo(b, false)
						verifyEcho(b, probe)
						if mbps == 0 {
							p.stressProbe = probe
						}
						before := nic.Stats().SendRingDrops
						runWintunDuplex(b, p, &port, 4, size, mbps)
						b.ReportMetric(float64(nic.Stats().SendRingDrops-before), "ring-drops")
					})
				}
			}
		})
	}
}
