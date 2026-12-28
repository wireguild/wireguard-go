//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
)

type transportBind struct {
	stageBind
	size          int
	receive, send atomic.Int64
}

func (t *transportBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := t.stageBind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	rcv, snd, err := conn.ConfigureTestBuffers(t.Bind, t.size)
	if err != nil {
		return nil, 0, errors.Join(err, t.Close())
	}
	t.receive.Store(int64(rcv))
	t.send.Store(int64(snd))
	return fns, actual, nil
}

func newTransportBind(tb testing.TB, kind string, size int, out, in *atomic.Pointer[stagePath]) *transportBind {
	tb.Helper()
	var bind conn.Bind
	switch kind {
	case "std":
		bind = conn.NewStdNetBind()
	case "rio":
		bind = conn.NewWinRingBind()
		if _, ok := bind.(*conn.WinRingBind); !ok {
			tb.Fatal("RIO unavailable")
		}
	default:
		tb.Fatalf("unknown transport %q", kind)
	}
	return &transportBind{
		stageBind: stageBind{bind, bind.(conn.BindSocketToInterface), out, in},
		size:      size,
	}
}

func TestWintunTransportBuffers(t *testing.T) {
	for _, kind := range []string{"rio", "std"} {
		t.Run(kind, func(t *testing.T) {
			var tx, rx atomic.Pointer[stagePath]
			bind := newTransportBind(t, kind, 0, &tx, &rx)
			defer bind.Close()
			if _, _, err := bind.Open(0); err == nil {
				t.Fatal("accepted zero buffer size")
			}
			// A configuration failure must leave the bind ready to reopen.
			for _, size := range []int{128 << 10, 1 << 20} {
				bind.size = size
				_, _, err := bind.Open(0)
				checkWindows(t, err)
				r, s := bind.receive.Load(), bind.send.Load()
				if r <= 0 || s <= 0 {
					t.Fatalf("invalid socket sizes: receive=%d send=%d", r, s)
				}
				if rio, ok := bind.Bind.(*conn.WinRingBind); ok {
					stats := rio.Stats().IPv4
					if int64(stats.ReceiveBufferBytes) != r || int64(stats.SendBufferBytes) != s {
						t.Fatalf("stale RIO stats: %+v", stats)
					}
				}
				checkWindows(t, bind.Close())
			}
		})
	}
}

// Hold load, batching, queue depths and ring sizes constant. Each case
// gets a fresh tunnel so late encrypted packets cannot cross cases.
func BenchmarkWintunTransport(b *testing.B) {
	const streams, payload, mbps = 4, 64, 100
	kinds := []string{"rio", "std"}
	for _, local := range kinds {
		for _, remote := range kinds {
			for _, size := range []int{128 << 10, 1 << 20, 4 << 20, 8 << 20, 16 << 20} {
				name := fmt.Sprintf("local=%s/remote=%s/buffer=%d", local, remote, size)
				b.Run(name, func(b *testing.B) {
					var tx, rx atomic.Pointer[stagePath]
					left := newTransportBind(b, local, size, &tx, &rx)
					right := newTransportBind(b, remote, size, &rx, &tx)
					p := newWintunPairWithRemote(b, stageTun{defaultWintun(b), &tx, &rx}, left,
						func(dev tun.Device, _ conn.Bind) (tun.Device, conn.Bind) {
							return stageTun{dev, &rx, &tx}, right
						})
					verifyEcho(b, p.echo(b, false))
					port := uint16(31000)
					tx.Store(newStagePath(payload, port, streams, true))
					rx.Store(newStagePath(payload, port, streams, false))
					defer func() {
						tx.Swap(nil).report(b, "tx")
						rx.Swap(nil).report(b, "rx")
					}()
					runWintunDuplex(b, p, &port, streams, payload, mbps)
				})
			}
		}
	}
}
