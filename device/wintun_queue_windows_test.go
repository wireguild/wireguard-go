//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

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
	report := func(n float64, key string) {
		b.ReportMetric(n, key)
		if b.Failed() {
			b.Logf("%s=%g", key, n)
		}
	}
	local := observeSocket(bind, "local", report)
	remote := observeSocket(p.remote.Bind(), "remote", report)
	return func() {
		after := nic.Stats()
		invalid := after.InvalidReads - before.InvalidReads
		restarts := after.SessionRestarts - before.SessionRestarts
		if invalid != 0 || restarts != 0 {
			b.Logf("Wintun invalid reads=%d, session replacements=%d", invalid, restarts)
			if p.stressProbe == nil || invalid != 1 || restarts != 1 || b.Failed() {
				b.Error("native Wintun receive failure")
			} else {
				// Reuse the pre-load socket. A replacement alone does not prove
				// that traffic still crosses the tunnel in both directions.
				verifyEcho(b, p.stressProbe)
				end := nic.Stats()
				if end.InvalidReads != after.InvalidReads || end.SessionRestarts != after.SessionRestarts {
					b.Error("Wintun failed again during the recovery probe")
				} else {
					report(1, "wintun-recovered")
				}
			}
		}
		report(float64(after.EmptyReads-before.EmptyReads), "wintun-empty")
		report(float64(invalid), "wintun-invalid")
		report(float64(restarts), "wintun-restarts")
		report(float64(after.SendRingDrops-before.SendRingDrops), "wintun-drops")
		q := p.stack.OutboundQueueStats()
		report(float64(q.Dropped-queue.Dropped), "gvisor-drops")
		report(float64(q.Queued), "gvisor-queued")
		local()
		remote()
	}
}

func observeSocket(bind conn.Bind, name string, report func(float64, string)) func() {
	if wrapped, ok := bind.(stageBind); ok {
		bind = wrapped.Bind
	}
	transport, measured := bind.(*transportBind)
	if measured {
		bind = transport.Bind
	} else if name == "local" {
		name = "rio" // Preserve the existing queue benchmark's metric names.
	}
	rio, _ := bind.(*conn.WinRingBind)
	var start conn.WinRingFamilyStats
	if rio != nil {
		start = rio.Stats().IPv4
	}
	return func() {
		if measured {
			report(float64(transport.receive.Load()), name+"-rcvbuf")
			report(float64(transport.send.Load()), name+"-sndbuf")
		}
		if rio == nil {
			return
		}
		end := rio.Stats().IPv4
		if !measured {
			report(float64(end.ReceiveBufferBytes), name+"-rcvbuf")
			report(float64(end.SendBufferBytes), name+"-sndbuf")
		}
		record := func(prefix string, a, z conn.WinRingQueueStats) {
			report(float64(z.Capacity), prefix+"-capacity")
			report(float64(z.Outstanding), prefix+"-outstanding")
			report(float64(z.HighWater), prefix+"-peak")
			report(float64(z.Completions-a.Completions), prefix+"-completions")
			report(float64(z.CompletionErrors-a.CompletionErrors), prefix+"-failed")
			report(float64(z.SubmitErrors-a.SubmitErrors), prefix+"-submit-errors")
			report(float64(z.DequeueErrors-a.DequeueErrors), prefix+"-dequeue-errors")
			report(float64(z.Waits-a.Waits), prefix+"-waits")
			report(float64(z.FullBatches-a.FullBatches), prefix+"-full-batches")
			report(float64(z.Oversized-a.Oversized), prefix+"-oversized")
		}
		record(name+"-rx", start.RX, end.RX)
		record(name+"-tx", start.TX, end.TX)
	}
}

// Change one variable at a time. The gate runs in the application sending
// into the gVisor link. The Windows application remains independently paced.
func BenchmarkWintunQueues(b *testing.B) {
	for _, tc := range []struct {
		queue, batch, depth int
		gate                string
	}{
		{1024, 1, 1024, "off"}, {4096, 1, 1024, "off"}, {8192, 1, 1024, "off"}, {16384, 1, 1024, "off"},
		{1024, 16, 1024, "off"}, {1024, 1, 256, "off"}, {1024, 1, 4096, "off"},
		{1024, 1, 1024, "sleep"}, {1024, 1, 1024, "drain"},
	} {
		for _, mbps := range []int{100, 250} {
			name := fmt.Sprintf("queue=%d/batch=%d/rio=%d/gate=%s/mbps=%d", tc.queue, tc.batch, tc.depth, tc.gate, mbps)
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
				var gate func(context.Context) error
				switch tc.gate {
				case "sleep":
					gate = func(ctx context.Context) error {
						for p.stack.OutboundQueueStats().Queued >= tc.queue*3/4 {
							if err := ctx.Err(); err != nil {
								return err
							}
							time.Sleep(100 * time.Microsecond)
						}
						return nil
					}
				case "drain":
					gate = p.stack.WaitForOutboundSpace
				}
				port := uint16(31000)
				runWithSchedule(b, p, &port, "udp", "duplex", 4, 64, mbps, loadSchedule{wait: gate})
			})
		}
	}
}
