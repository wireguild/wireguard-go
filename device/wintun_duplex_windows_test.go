//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
	"github.com/wireguild/wireguard-go/tun/netstack"
)

// Keep the generators, pacing, verification and drain identical across
// profiles. A fresh port range separates successive rates on each tunnel.
func BenchmarkWintunDuplexRates(b *testing.B) {
	const streams = 4
	for index, profile := range []struct {
		name                      string
		batch, buffer, depth      int
		drain, remoteRIO          bool
		rioBatch, socket, rxDepth int
	}{
		{"default", 1, 0, 1024, false, false, 0, 0, 0},
		{"windows8", 1, 0, 1024, false, false, 8, 0, 0},
		{"buffers", 1, 2 << 20, 1024, false, false, 0, 0, 0},
		{"batch", 8, 0, 1024, false, false, 0, 0, 0},
		{"combined", 8, 2 << 20, 1024, false, false, 0, 0, 0},
		{"burst", 8, 2 << 20, 4096, false, false, 0, 0, 0},
		{"drain", 8, 2 << 20, 4096, true, false, 0, 0, 0},
		{"dualRIO", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"pipelined", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"pipelined-burst", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"pipelined-piggyback", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"rxBurst", 8, 2 << 20, 4096, true, true, 0, 0, 16384},
		{"adaptive", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"slow", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"slow-adaptive", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"piggyback", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"slow-piggyback", 8, 2 << 20, 4096, true, true, 0, 0, 0},
		{"wide", 8, 2 << 20, 4096, true, true, 32, 0, 0},
		{"socket", 8, 2 << 20, 4096, true, true, 8, 4 << 20, 0},
		{"wideSocket", 8, 2 << 20, 4096, true, true, 32, 4 << 20, 0},
		{"deep", 8, 2 << 20, 8192, true, true, 32, 0, 0},
		{"deepSocket", 8, 2 << 20, 8192, true, true, 32, 4 << 20, 0},
	} {
		b.Run(profile.name, func(b *testing.B) {
			var tx, rx atomic.Pointer[stagePath]
			batch := max(profile.rioBatch, profile.batch)
			opts := conn.WinRingOptions{BatchSize: batch, QueueSize: profile.depth, ReceiveQueueSize: profile.rxDepth, ReceiveBufferSize: profile.socket, SendBufferSize: profile.socket}
			if strings.HasPrefix(profile.name, "pipelined") {
				opts.ReceiveBatchQueue = 16
			}
			local, err := conn.NewWinRingBindWithOptions(opts)
			checkWindows(b, err)
			if _, ok := local.(*conn.WinRingBind); !ok {
				b.Fatal("RIO unavailable")
			}
			// Windows can still be removing the previous profile's alias.
			// Isolate local batching without changing the remote gVisor link.
			tunBatch := profile.batch
			if profile.name == "windows8" {
				tunBatch = batch
			}
			nic, err := tun.CreateTUNWithOptions(fmt.Sprintf("WGDuplex%d-%d", os.Getpid(), index), tun.WintunOptions{MTU: 1420, BatchSize: tunBatch})
			checkWindows(b, err)
			p := newWintunStackPair(b, stageTun{nic, &tx, &rx}, stageBind{local, local.(conn.BindSocketToInterface), &tx, &rx},
				func(dev tun.Device, bind conn.Bind) (tun.Device, conn.Bind) {
					if profile.remoteRIO {
						remote, err := conn.NewWinRingBindWithOptions(opts)
						checkWindows(b, err)
						if _, ok := remote.(*conn.WinRingBind); !ok {
							b.Fatal("remote RIO unavailable")
						}
						bind = remote
					}
					return stageTun{dev, &rx, &tx}, stageBind{bind, bind.(conn.BindSocketToInterface), &rx, &tx}
				},
				func(ips, dns []netip.Addr, mtu int) (tun.Device, *netstack.Net, error) {
					return netstack.CreateNetTUNWithOptions(ips, dns, mtu, netstack.Options{
						BatchSize: profile.batch, ReceiveBufferSize: profile.buffer, OutboundQueueSize: profile.depth,
					})
				})
			verifyEcho(b, p.echo(b, false))
			port := uint16(31200)
			for _, tc := range []struct{ size, mbps int }{{64, 50}, {1300, 500}, {64, 100}, {1300, 1000}, {64, 150}, {1300, 2000}, {64, 0}, {1300, 0}} {
				slow := strings.HasPrefix(profile.name, "slow")
				if profile.name == "pipelined-burst" && tc.size < 1200 {
					continue
				}
				if slow && tc.mbps != 0 {
					continue
				}
				b.Run(fmt.Sprintf("bytes=%d-mbps=%d", tc.size, tc.mbps), func(b *testing.B) {
					piggy := strings.HasSuffix(profile.name, "piggyback")
					out, in := newStagePath(tc.size, port, streams, true), newStagePath(tc.size, port, streams, false)
					out.piggyback, in.piggyback = piggy, piggy
					tx.Store(out)
					rx.Store(in)
					defer func() {
						tx.Swap(nil).report(b, "tx")
						rx.Swap(nil).report(b, "rx")
					}()
					s := defaultLoadSchedule("udp", tc.mbps)
					s.windowsBuffer = profile.buffer
					s.cooperative = profile.name == "pipelined-burst"
					s.piggyback = piggy
					s.adaptive = piggy || strings.HasSuffix(profile.name, "adaptive")
					s.slow = slow
					if profile.drain {
						s.wait = p.stack.WaitForOutboundSpace
					}
					runWithSchedule(b, p, &port, "udp", "duplex", streams, tc.size, tc.mbps, s)
				})
			}
		})
	}
}
