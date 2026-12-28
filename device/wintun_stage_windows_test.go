//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
)

// Set by the branch-only batch tests. The baseline lacks NativeTun.Stats.
var readRingDrops func(tun.Device) uint64

func BenchmarkWintunStages(b *testing.B) {
	for _, mbps := range []int{10, 100, 0} {
		for _, size := range []int{64, 1300} {
			b.Run(fmt.Sprintf("mbps=%d/bytes=%d", mbps, size), func(b *testing.B) {
				benchmarkWintunStages(b, size, mbps, defaultLoadSchedule("udp", mbps))
			})
		}
	}
}

func benchmarkWintunStages(b *testing.B, size, mbps int, schedule loadSchedule) {
	const streams = 4
	nic := defaultWintun(b)
	p, tx, rx := newStagePair(b, nic)
	port := uint16(31000)
	tx.Store(newStagePath(size, port, streams, true))
	rx.Store(newStagePath(size, port, streams, false))
	if readRingDrops != nil {
		before := readRingDrops(nic)
		defer func() {
			drops := readRingDrops(nic) - before
			b.ReportMetric(float64(drops), "rx-ring-drops")
			if b.Failed() {
				b.Logf("rx-ring-drops=%d", drops)
			}
		}()
	}
	defer func() {
		tx.Swap(nil).report(b, "tx")
		rx.Swap(nil).report(b, "rx")
	}()
	runWithSchedule(b, p, &port, "udp", "duplex", streams, size, mbps, schedule)
}

func newStagePair(b *testing.B, nic tun.Device) (wintunPair, *atomic.Pointer[stagePath], *atomic.Pointer[stagePath]) {
	var tx, rx atomic.Pointer[stagePath]
	local := conn.NewDefaultBind()
	p := newWintunPairWithRemote(b, stageTun{nic, &tx, &rx},
		stageBind{local, local.(conn.BindSocketToInterface), &tx, &rx},
		func(dev tun.Device, bind conn.Bind) (tun.Device, conn.Bind) {
			return stageTun{dev, &rx, &tx}, stageBind{bind, bind.(conn.BindSocketToInterface), &rx, &tx}
		})
	verifyEcho(b, p.echo(b, false))
	return p, &tx, &rx
}
