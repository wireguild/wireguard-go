// SPDX-License-Identifier: MIT

package netstack

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func outboundUDP(t testing.TB, options Options) (tun.Device, *Net, io.Writer) {
	t.Helper()
	dev, network, err := CreateNetTUNWithOptions([]netip.Addr{local4}, nil, 1420, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	c, err := network.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return dev, network, c
}

func TestOutboundOptions(t *testing.T) {
	dev, network := testStack(t, []netip.Addr{local4}, nil)
	if dev.BatchSize() != 1 || network.OutboundQueueStats() != (OutboundQueueStats{Capacity: 1024}) {
		t.Fatalf("defaults: batch %d, queue %+v", dev.BatchSize(), network.OutboundQueueStats())
	}
	for _, opts := range []Options{{OutboundQueueSize: -1}, {OutboundQueueSize: 65537}, {BatchSize: -1}, {BatchSize: 129}} {
		if dev, _, err := CreateNetTUNWithOptions(nil, nil, 1420, opts); err == nil {
			dev.Close()
			t.Errorf("accepted %+v", opts)
		}
	}
}

func TestOutboundBurst(t *testing.T) {
	const burst = 16385
	for _, capacity := range []int{1024, 4096, 8192, 16384} {
		t.Run(fmt.Sprint(capacity), func(t *testing.T) {
			dev, network, c := outboundUDP(t, Options{OutboundQueueSize: capacity})
			packet := make([]byte, 64)
			for range burst {
				if n, err := c.Write(packet); err != nil || n != len(packet) {
					t.Fatalf("write %d: %v", n, err)
				}
			}
			want := OutboundQueueStats{Capacity: capacity, Queued: capacity, Dropped: uint64(burst - capacity)}
			if got := network.OutboundQueueStats(); got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
			dev.Close()
			want.Queued = 0
			if got := network.OutboundQueueStats(); got != want {
				t.Fatalf("after close got %+v, want %+v", got, want)
			}
		})
	}
}

func TestOutboundPartialWrite(t *testing.T) {
	dev, network, _ := outboundUDP(t, Options{OutboundQueueSize: 1})
	var list stack.PacketBufferList
	defer list.Reset()
	for range 3 {
		list.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{}))
	}
	if n, err := network.ep.WritePackets(list); n != 1 || err != nil {
		t.Fatalf("partial write %d: %v", n, err)
	}
	dev.Close()
	if n, err := network.ep.WritePackets(list); n != 0 || err == nil {
		t.Fatalf("closed write %d: %v", n, err)
	}
	if got := network.OutboundQueueStats().Dropped; got != 2 {
		t.Fatalf("dropped %d, want 2", got)
	}
}

func TestOutboundSinglePacketLifetime(t *testing.T) {
	dev, network, _ := outboundUDP(t, Options{OutboundQueueSize: 1})
	// gVisor returns UDP send credit via OnRelease. Queued and rejected
	// datagrams must both return it before the TUN reader runs.
	released := 0
	for _, payload := range []string{"first", "dropped"} {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload:   buffer.MakeWithData([]byte(payload)),
			OnRelease: func() { released++ },
		})
		err := network.ep.WritePacket(pkt)
		pkt.DecRef()
		if err != nil {
			t.Fatal(err)
		}
	}
	if q := network.OutboundQueueStats(); released != 2 || q.Queued != 1 || q.Dropped != 1 {
		t.Fatalf("released %d, queue %+v", released, q)
	}
	buf, sizes := make([]byte, 8), []int{0}
	if n, err := dev.Read([][]byte{buf}, sizes, 0); err != nil || n != 1 || string(buf[:sizes[0]]) != "first" {
		t.Fatalf("read %d, data %q: %v", n, buf, err)
	}
}

func TestOutboundWireBytes(t *testing.T) {
	dev, network, _ := outboundUDP(t, Options{})
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 64,
		Payload:            buffer.MakeWithData([]byte("payload")),
	})
	copy(pkt.NetworkHeader().Push(4), "head")
	var list stack.PacketBufferList
	list.PushBack(pkt)
	n, err := network.ep.WritePackets(list)
	// A queued packet must survive release of the stack's reference and
	// omit unused header space, even with separate header and payload views.
	list.Reset()
	if n != 1 || err != nil {
		t.Fatalf("write %d: %v", n, err)
	}
	const want = "headpayload"
	buf, sizes := make([]byte, len(want)), []int{0}
	if n, err := dev.Read([][]byte{buf}, sizes, 0); n != 1 || err != nil || sizes[0] != len(want) || string(buf) != want {
		t.Fatalf("read %d, size %d, data %q: %v", n, sizes[0], buf, err)
	}
}

func TestOutboundBatchRead(t *testing.T) {
	dev, network, c := outboundUDP(t, Options{OutboundQueueSize: 4, BatchSize: 2})
	if dev.BatchSize() != 2 {
		t.Fatalf("batch size %d", dev.BatchSize())
	}
	// Bound a regression that waits for a full batch on the final read.
	timer := time.AfterFunc(5*time.Second, func() { dev.Close() })
	defer timer.Stop()
	for i := range 3 {
		if _, err := c.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	const offset = 16
	bufs := [][]byte{make([]byte, 128), make([]byte, 128), make([]byte, 128)}
	sizes := make([]int, len(bufs))
	if _, err := dev.Read(bufs, sizes[:1], offset); err != os.ErrInvalid {
		t.Fatalf("missing sizes: %v", err)
	}
	if _, err := dev.Read([][]byte{bufs[0], nil}, sizes, offset); err != os.ErrInvalid {
		t.Fatalf("bad offset: %v", err)
	}
	for _, step := range []struct{ first, count int }{{0, 2}, {2, 1}} {
		n, err := dev.Read(bufs, sizes, offset)
		if n != step.count || err != nil {
			t.Fatalf("read %d: %v", n, err)
		}
		for i := range n {
			if sizes[i] != 29 || bufs[i][offset+28] != byte(step.first+i) || bufs[i][0] != 0 {
				t.Fatalf("packet %d: size %d, data %x", step.first+i, sizes[i], bufs[i])
			}
		}
	}
	for range 3 {
		if _, err := c.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
	}
	bufs[1] = bufs[1][:offset]
	if n, err := dev.Read(bufs, sizes, offset); n != 1 || err != io.ErrShortBuffer || sizes[0] != 32 {
		t.Fatalf("short buffer: %d packets, sizes %v, error %v", n, sizes, err)
	}
	if got := network.OutboundQueueStats(); got.Queued != 1 || got.Dropped != 0 {
		t.Fatalf("after short buffer: %+v", got)
	}
}

func BenchmarkOutboundBurst(b *testing.B) {
	const burst = 64
	for _, capacity := range []int{1024, 4096, 8192, 16384} {
		for _, batch := range []int{1, 16, 64} {
			b.Run(fmt.Sprintf("queue=%d/batch=%d", capacity, batch), func(b *testing.B) {
				dev, network, c := outboundUDP(b, Options{OutboundQueueSize: capacity, BatchSize: batch})
				payload := make([]byte, 64)
				bufs := make([][]byte, batch)
				sizes := make([]int, batch)
				for i := range bufs {
					bufs[i] = make([]byte, 128)
				}
				b.ReportAllocs()
				b.SetBytes(burst * int64(len(payload)))
				for b.Loop() {
					for range burst {
						if _, err := c.Write(payload); err != nil {
							b.Fatal(err)
						}
					}
					for range burst / batch {
						if n, err := dev.Read(bufs, sizes, 16); err != nil || n != batch {
							b.Fatalf("read %d: %v", n, err)
						}
					}
				}
				if got := network.OutboundQueueStats(); got.Queued != 0 || got.Dropped != 0 {
					b.Fatalf("after drain: %+v", got)
				}
			})
		}
	}
}

func TestOutboundSpace(t *testing.T) {
	for _, mode := range []string{"drain", "cancel", "close"} {
		t.Run(mode, func(t *testing.T) {
			dev, network, c := outboundUDP(t, Options{OutboundQueueSize: 4})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for range 3 {
				if err := network.WaitForOutboundSpace(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 4)
			for range cap(done) {
				go func() { done <- network.WaitForOutboundSpace(ctx) }()
			}
			for network.ep.waiters.Load() == nil {
				select {
				case err := <-done:
					t.Fatalf("sender returned early: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
			var want error
			switch mode {
			case "drain":
				if _, err := dev.Read([][]byte{make([]byte, 1500)}, []int{0}, 0); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
				want = context.Canceled
			case "close":
				dev.Close()
				want = os.ErrClosed
			}
			for range cap(done) {
				if err := <-done; err != want {
					t.Fatalf("wait = %v, want %v", err, want)
				}
			}
		})
	}
}

func TestOutboundPacedBurst(t *testing.T) {
	const packets = 16385
	dev, network, c := outboundUDP(t, Options{OutboundQueueSize: 64, BatchSize: 8})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	defer dev.Close()
	done := make(chan error, 1)
	go func() {
		bufs := make([][]byte, dev.BatchSize())
		sizes := make([]int, len(bufs))
		for i := range bufs {
			bufs[i] = make([]byte, 1500)
		}
		for want := 0; want < packets; {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				done <- err
				return
			}
			for i := range n {
				if sizes[i] != 20+8+64 || binary.BigEndian.Uint32(bufs[i][28:]) != uint32(want) {
					done <- fmt.Errorf("invalid datagram at %d, size %d", want, sizes[i])
					return
				}
				want++
			}
		}
		done <- nil
	}()
	buf := make([]byte, 64)
	for i := range packets {
		if err := network.WaitForOutboundSpace(ctx); err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint32(buf, uint32(i))
		if _, err := c.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if q := network.OutboundQueueStats(); q.Queued != 0 || q.Dropped != 0 {
		t.Fatalf("unexpected queue stats: %+v", q)
	}
}

func TestReceiveBufferSize(t *testing.T) {
	for _, size := range []int{0, stack.MinBufferSize, 1 << 20, stack.DefaultMaxBufferSize} {
		_, n, _ := outboundUDP(t, Options{ReceiveBufferSize: size})
		want := size
		if want == 0 {
			want = stack.DefaultBufferSize
		}
		if got, err := n.configureReceiveBuffer(0); err != nil || got != want {
			t.Fatalf("size %d: got %d, %v", size, got, err)
		}
	}
	for _, size := range []int{-1, stack.MinBufferSize - 1, stack.DefaultMaxBufferSize + 1} {
		if d, _, err := CreateNetTUNWithOptions(nil, nil, 1420, Options{ReceiveBufferSize: size}); err == nil {
			d.Close()
			t.Errorf("accepted receive buffer %d", size)
		}
	}
}
