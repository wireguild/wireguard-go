//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
	"github.com/wireguild/wireguard-go/tun/netstack"
)

func init() { observeLoad = observeWindowsLoad }

// Sample outside the measurement interval. Keep the error counters visible
// even on failure, when the Go benchmark printer suppresses all metrics.
func observeWindowsLoad(b *testing.B, p wintunPair) func() {
	dev, bind := p.local.tun.device, p.local.Bind()
	if w, ok := dev.(stageTun); ok {
		dev = w.Device
	}
	if w, ok := bind.(stageBind); ok {
		bind = w.Bind
	}
	nic := dev.(*tun.NativeTun)
	before := nic.Stats()
	queue := p.stack.OutboundQueueStats()
	rio, _ := bind.(*conn.WinRingBind)
	var start conn.WinRingFamilyStats
	if rio != nil {
		start = rio.Stats().IPv4
	}
	return func() {
		report := func(n float64, key string) {
			b.ReportMetric(n, key)
			if b.Failed() {
				b.Logf("%s=%g", key, n)
			}
		}
		after := nic.Stats()
		report(float64(after.EmptyReads-before.EmptyReads), "wintun-empty")
		report(float64(after.InvalidReads-before.InvalidReads), "wintun-invalid")
		report(float64(after.SendRingDrops-before.SendRingDrops), "wintun-drops")
		q := p.stack.OutboundQueueStats()
		report(float64(q.Dropped-queue.Dropped), "gvisor-drops")
		report(float64(q.Queued), "gvisor-queued")
		if after.InvalidReads > before.InvalidReads {
			b.Error("native Wintun receive failure")
		}
		if rio == nil {
			return
		}
		end := rio.Stats().IPv4
		report(float64(end.ReceiveBufferBytes), "rio-rcvbuf")
		report(float64(end.SendBufferBytes), "rio-sndbuf")
		record := func(prefix string, a, z conn.WinRingQueueStats) {
			report(float64(z.Capacity), prefix+"-capacity")
			report(float64(z.Outstanding), prefix+"-outstanding")
			report(float64(z.HighWater), prefix+"-peak")
			report(float64(z.Completions-a.Completions), prefix+"-completions")
			report(float64(z.CompletionErrors-a.CompletionErrors), prefix+"-failed")
			report(float64(z.SubmitErrors-a.SubmitErrors), prefix+"-submit-errors")
			report(float64(z.DequeueErrors-a.DequeueErrors), prefix+"-dequeue-errors")
			report(float64(z.Waits-a.Waits), prefix+"-waits")
		}
		record("rio-rx", start.RX, end.RX)
		record("rio-tx", start.TX, end.TX)
	}
}

// Change one variable at a time. The gate runs in the application sending
// into the gVisor link. The Windows application remains independently paced.
func BenchmarkWintunQueues(b *testing.B) {
	for _, tc := range []struct {
		queue, batch, depth int
		gate                bool
	}{
		{1024, 1, 1024, false}, {4096, 1, 1024, false}, {8192, 1, 1024, false}, {16384, 1, 1024, false},
		{1024, 16, 1024, false}, {1024, 1, 256, false}, {1024, 1, 4096, false}, {1024, 1, 1024, true},
	} {
		name := fmt.Sprintf("queue=%d/batch=%d/rio=%d/gate=%t", tc.queue, tc.batch, tc.depth, tc.gate)
		b.Run(name, func(b *testing.B) {
			bind, err := conn.NewWinRingBindWithQueueSize(1, tc.depth)
			checkWindows(b, err)
			if _, ok := bind.(*conn.WinRingBind); !ok {
				b.Fatal("RIO unavailable")
			}
			p := newWintunStackPair(b, defaultWintun(b), bind, nil, func(ips, dns []netip.Addr, mtu int) (tun.Device, *netstack.Net, error) {
				return netstack.CreateNetTUNWithOptions(ips, dns, mtu, netstack.Options{OutboundQueueSize: tc.queue, BatchSize: tc.batch})
			})
			verifyEcho(b, p.echo(b, false))
			var gate func() bool
			if tc.gate {
				gate = func() bool { return p.stack.OutboundQueueStats().Queued >= tc.queue*3/4 }
			}
			port := uint16(31000)
			for _, mbps := range []int{100, 250} {
				b.Run(fmt.Sprintf("mbps=%d", mbps), func(b *testing.B) {
					runWintunCaseWithGate(b, p, &port, "udp", "duplex", 4, 64, mbps, gate)
				})
			}
		})
	}
}
