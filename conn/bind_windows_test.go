// SPDX-License-Identifier: MIT

package conn

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

var rioBatchSizes = []int{1, 8, 16, 32, 64}

func openWinRing(tb testing.TB, size int) (*WinRingBind, []ReceiveFunc, []Endpoint) {
	tb.Helper()
	return openWinRingQueue(tb, size, 0)
}

func openWinRingQueue(tb testing.TB, size, depth int) (*WinRingBind, []ReceiveFunc, []Endpoint) {
	tb.Helper()
	return openWinRingOptions(tb, WinRingOptions{BatchSize: size, QueueSize: depth})
}

func openWinRingOptions(tb testing.TB, opts WinRingOptions) (*WinRingBind, []ReceiveFunc, []Endpoint) {
	tb.Helper()
	size := opts.BatchSize
	b, err := NewWinRingBindWithOptions(opts)
	if err != nil {
		tb.Fatal(err)
	}
	bind, ok := b.(*WinRingBind)
	if !ok {
		tb.Skip("Windows registered I/O unavailable")
	}
	if b.BatchSize() != size {
		tb.Fatalf("BatchSize = %d, want %d", b.BatchSize(), size)
	}
	fns, port, err := bind.Open(0)
	if err != nil {
		tb.Fatal(err)
	}
	// Bound a lost datagram or a wait for a full batch.
	timeout := time.AfterFunc(30*time.Second, func() { bind.Close() })
	tb.Cleanup(func() {
		timeout.Stop()
		if err := bind.Close(); err != nil {
			tb.Error(err)
		}
	})
	var eps []Endpoint
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		ep, err := bind.ParseEndpoint(fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			tb.Fatal(err)
		}
		eps = append(eps, ep)
	}
	return bind, fns, eps
}

func TestWinRingBatchSize(t *testing.T) {
	if b, ok := NewWinRingBind().(*WinRingBind); ok && b.BatchSize() != 1 {
		t.Fatalf("default batch = %d", b.BatchSize())
	}
	for _, size := range []int{-1, 0, 2, 63, 65, 128} {
		if _, err := NewWinRingBindWithBatchSize(size); err == nil {
			t.Errorf("accepted size %d", size)
		}
	}
}

func TestWinRingQueue(t *testing.T) {
	for _, depth := range []int{-1, 1, 63, 8193} {
		if _, err := NewWinRingBindWithQueueSize(1, depth); err == nil {
			t.Errorf("accepted depth %d", depth)
		}
	}
	// The batch crosses the ring boundary on the third send.
	const depth, batch = 65, 32
	bind, fns, dst := openWinRingQueue(t, batch, depth)
	tx, rx := rioBuffers(batch, 128), rioBuffers(batch, 128)
	sizes, eps := make([]int, batch), make([]Endpoint, batch)
	for range 3 {
		if err := bind.Send(tx, dst[0]); err != nil {
			t.Fatal(err)
		}
		for left := batch; left > 0; {
			n, err := fns[0](rx, sizes, eps)
			if err != nil || n < 1 || n > left {
				t.Fatalf("receive (%d, %v)", n, err)
			}
			left -= n
		}
	}
	stats := bind.Stats()
	r, s := stats.IPv4.RX, stats.IPv4.TX
	if r.Capacity != depth || r.HighWater != depth || r.Outstanding != depth || r.Completions != 3*batch || r.CompletionErrors+r.SubmitErrors+r.DequeueErrors != 0 {
		t.Fatalf("unexpected RX: %+v", r)
	}
	if s.Capacity != depth || s.HighWater != depth || s.Completions == 0 || s.Completions+uint64(s.Outstanding) != 3*batch || s.CompletionErrors+s.SubmitErrors+s.DequeueErrors != 0 {
		t.Fatalf("unexpected TX: %+v", s)
	}
	if stats.IPv6.RX.Outstanding != depth || stats.IPv6.RX.Completions != 0 || stats.IPv6.TX.Outstanding != 0 {
		t.Fatalf("unexpected IPv6 counters: %+v", stats.IPv6)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	if closed := bind.Stats().IPv4; closed.TX.Outstanding != 0 || closed.RX.Outstanding != 0 {
		t.Fatalf("pending after close: %+v", closed)
	}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if reopened := bind.Stats().IPv4; reopened.RX.Completions != 0 || reopened.TX.HighWater != 0 {
		t.Fatalf("stale counters: %+v", reopened)
	}
}

func rioBuffers(count, length int) [][]byte {
	bufs := make([][]byte, count)
	for i := range bufs {
		bufs[i] = make([]byte, length)
	}
	return bufs
}

func TestWinRingLoopback(t *testing.T) {
	for _, size := range rioBatchSizes {
		t.Run(fmt.Sprintf("batch=%d", size), func(t *testing.T) {
			bind, fns, dst := openWinRing(t, size)
			if _, _, err := bind.Open(0); !errors.Is(err, ErrBindAlreadyOpen) {
				t.Fatalf("second Open: %v", err)
			}
			if err := bind.Send([][]byte{make([]byte, bytesPerPacket+1)}, dst[0]); !errors.Is(err, io.ErrShortBuffer) {
				t.Fatalf("oversize send: %v", err)
			}
			if s := bind.Stats().IPv4; s.TX.Oversized != 1 || s.RX.Capacity != packetsPerRing {
				t.Fatalf("default queue: %+v", s)
			}
			tx, rx := rioBuffers(size, 128), rioBuffers(size, 128)
			sizes, eps := make([]int, size), make([]Endpoint, size)
			for family, recv := range fns {
				for base := 0; base <= packetsPerRing; base += size {
					count := size
					if base == 0 {
						count = 1
					}
					for i, buf := range tx[:count] {
						binary.LittleEndian.PutUint64(buf, uint64(base+i))
						buf[127] = byte(base + i)
					}
					if err := bind.Send(tx[:count], dst[family]); err != nil {
						t.Fatal(err)
					}
					var seen [maxRIOBatch]bool
					for left := count; left > 0; {
						limit := size
						if base == size {
							limit = 1
						}
						n, err := recv(rx[:limit], sizes, eps)
						if err != nil || n < 1 || n > min(limit, left) {
							t.Fatalf("receive (%d, %v), left %d", n, err, left)
						}
						for i, buf := range rx[:n] {
							id := int(binary.LittleEndian.Uint64(buf)) - base
							if id < 0 || id >= count || seen[id] || !bytes.Equal(buf[:sizes[i]], tx[id]) || eps[i].DstToString() != dst[family].DstToString() {
								t.Fatalf("unexpected packet %d in batch %d, size %d, source %v", id, base, sizes[i], eps[i])
							}
							seen[id] = true
						}
						left -= n
					}
				}
			}
		})
	}
}

func TestWinRingReceiveEndpoints(t *testing.T) {
	const batch, depth = 8, 64
	a, fns, dst := openWinRingQueue(t, batch, depth)
	b, _, other := openWinRingQueue(t, batch, depth)
	rx := rioBuffers(batch, 1)
	sizes, eps := make([]int, batch), make([]Endpoint, batch)
	senders := []*WinRingBind{a, b}
	sources := []string{dst[0].DstToString(), other[0].DstToString()}
	var saved []Endpoint
	var ids []byte
	// Retain the returned endpoints across refills and a complete ring wrap.
	for round := range depth/batch + 1 {
		for i := range batch {
			id := byte((i + round/(depth/batch)) % 2)
			if err := senders[id].Send([][]byte{{id}}, dst[0]); err != nil {
				t.Fatal(err)
			}
		}
		for left := batch; left > 0; {
			n, err := fns[0](rx, sizes, eps)
			if err != nil || n < 1 || n > left {
				t.Fatalf("receive (%d, %v)", n, err)
			}
			for i := range n {
				if sizes[i] != 1 || rx[i][0] > 1 {
					t.Fatal("invalid source identifier")
				}
				saved = append(saved, eps[i])
				ids = append(ids, rx[i][0])
			}
			left -= n
		}
	}
	for i, ep := range saved {
		if got, want := ep.DstToString(), sources[ids[i]]; got != want {
			t.Fatalf("endpoint %d = %s, want %s", i, got, want)
		}
	}
}

func TestWinRingOversizeReceive(t *testing.T) {
	_, fns, dst := openWinRing(t, 8)
	sender, err := net.Dial("udp4", dst[0].DstToString())
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	want := []byte("next datagram")
	for _, buf := range [][]byte{make([]byte, bytesPerPacket+1), want} {
		if _, err := sender.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	rx, sizes, eps := rioBuffers(8, bytesPerPacket), make([]int, 8), make([]Endpoint, 8)
	n, err := fns[0](rx, sizes, eps)
	if err != nil || n != 1 || !bytes.Equal(rx[0][:sizes[0]], want) || eps[0].DstToString() != sender.LocalAddr().String() {
		t.Fatalf("receive after oversized datagram: n=%d err=%v sizes=%v source=%v", n, err, sizes, eps[0])
	}
}

func TestWinRingClose(t *testing.T) {
	bind, fns, _ := openWinRing(t, 8)
	done := make(chan error, 4)
	for _, recv := range fns {
		for range 2 {
			go func() {
				_, err := recv(rioBuffers(1, 128), make([]int, 1), make([]Endpoint, 1))
				done <- err
			}()
		}
	}
	// Wait until each family's first reader owns its queue.
	deadline := time.Now().Add(5 * time.Second)
	for _, af := range []*afWinRingBind{&bind.v4, &bind.v6} {
		for af.rx.mu.TryLock() {
			af.rx.mu.Unlock()
			if time.Now().After(deadline) {
				t.Fatal("reader did not start")
			}
			time.Sleep(time.Millisecond)
		}
	}
	// Sampling must not need either reader's queue lock.
	if s := bind.Stats(); s.IPv4.RX.Outstanding != packetsPerRing || s.IPv6.RX.Outstanding != packetsPerRing {
		t.Fatalf("blocked receivers: %+v", s)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked reader: %v", err)
		}
	}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	for _, recv := range fns {
		if _, err := recv(rioBuffers(1, 128), make([]int, 1), make([]Endpoint, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("stale reader: %v", err)
		}
	}
}

func BenchmarkWinRingLoopback(b *testing.B) {
	for _, depth := range []int{256, packetsPerRing, 4096} {
		for _, size := range rioBatchSizes {
			for _, length := range []int{64, 1420} {
				b.Run(fmt.Sprintf("batch=%d/bytes=%d/depth=%d", size, length, depth), func(b *testing.B) {
					bind, fns, dst := openWinRingQueue(b, size, depth)
					tx, rx := rioBuffers(size, length), rioBuffers(size, length)
					sizes, eps := make([]int, size), make([]Endpoint, size)
					b.ReportAllocs()
					b.SetBytes(int64(size * length))
					var reads int64
					for b.Loop() {
						if err := bind.Send(tx, dst[0]); err != nil {
							b.Fatal(err)
						}
						for left := size; left > 0; {
							n, err := fns[0](rx, sizes, eps)
							if err != nil || n < 1 || n > left {
								b.Fatalf("receive (%d, %v)", n, err)
							}
							left -= n
							reads++
						}
					}
					packets := float64(b.N) * float64(size)
					b.ReportMetric(packets/b.Elapsed().Seconds(), "packets/s")
					b.ReportMetric(packets/float64(reads), "packets/read")
					stats := bind.Stats().IPv4
					b.ReportMetric(float64(stats.TX.Waits)/packets, "tx-waits/packet")
					b.ReportMetric(float64(stats.RX.Waits)/packets, "rx-waits/packet")
					b.ReportMetric(float64(stats.TX.CompletionErrors), "tx-errors")
				})
			}
		}
	}
}

func TestWinRingOptions(t *testing.T) {
	for _, opts := range []WinRingOptions{{BatchSize: 2}, {QueueSize: 63}, {ReceiveQueueSize: 63}, {ReceiveQueueSize: 16385}, {ReceiveBatchQueue: -1}, {ReceiveBatchQueue: 65}, {ReceiveBufferSize: -1}, {SendBufferSize: -1}} {
		if _, err := NewWinRingBindWithOptions(opts); err == nil {
			t.Errorf("accepted %+v", opts)
		}
	}
	b, err := NewWinRingBindWithOptions(WinRingOptions{})
	if err != nil || b.BatchSize() != 1 {
		t.Fatalf("defaults: %T, %v", b, err)
	}
	opts := WinRingOptions{BatchSize: 32, QueueSize: 128, ReceiveQueueSize: 257, ReceiveBufferSize: 4 << 20, SendBufferSize: 1 << 20}
	b, err = NewWinRingBindWithOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	rio, ok := b.(*WinRingBind)
	if !ok {
		t.Skip("Windows registered I/O unavailable")
	}
	if rio.BatchSize() != opts.BatchSize {
		t.Fatalf("batch=%d", rio.BatchSize())
	}
	for range 2 {
		if _, _, err := rio.Open(0); err != nil {
			t.Fatal(err)
		}
		stats := rio.Stats()
		if err := rio.Close(); err != nil {
			t.Fatal(err)
		}
		for _, s := range []WinRingFamilyStats{stats.IPv4, stats.IPv6} {
			if s.ReceiveBufferBytes != opts.ReceiveBufferSize || s.SendBufferBytes != opts.SendBufferSize || s.RX.Capacity != opts.ReceiveQueueSize || s.TX.Capacity != opts.QueueSize {
				t.Fatalf("unexpected RIO options after Open: %+v", s)
			}
		}
	}
}

// Let the sender wrap its smaller ring repeatedly while the reader is
// stalled. All receives must already be posted before the first Send.
func TestWinRingReceiveBurst(t *testing.T) {
	const batch, burst = 8, 512
	bind, fns, dst := openWinRingOptions(t, WinRingOptions{BatchSize: batch, QueueSize: 64, ReceiveQueueSize: burst})
	tx, rx := rioBuffers(batch, 1300), rioBuffers(batch, 1300)
	sizes, eps := make([]int, batch), make([]Endpoint, batch)
	for family, ep := range dst {
		host := ep.DstToString()
		for round := range 3 {
			for base := 0; base < burst; base += batch {
				for i, packet := range tx {
					binary.LittleEndian.PutUint32(packet, uint32(round*burst+base+i))
				}
				if err := bind.Send(tx, ep); err != nil {
					t.Fatal(err)
				}
			}
			var seen [burst]bool
			for received := 0; received < burst; {
				n, err := fns[family](rx, sizes, eps)
				if err != nil || n == 0 {
					t.Fatalf("%s round %d received %d/%d: %v", host, round, received, burst, err)
				}
				for i := range n {
					id := int(binary.LittleEndian.Uint32(rx[i])) - round*burst
					if sizes[i] != len(tx[0]) || id < 0 || id >= burst || seen[id] {
						t.Fatalf("%s round %d invalid packet %d, size %d", host, round, id, sizes[i])
					}
					seen[id] = true
				}
				received += n
			}
		}
	}
	stats := bind.Stats()
	for _, af := range []WinRingFamilyStats{stats.IPv4, stats.IPv6} {
		if af.RX.Outstanding != burst || af.RX.Completions != 3*burst || af.TX.Capacity != 64 || af.RX.CompletionErrors+af.RX.SubmitErrors+af.RX.DequeueErrors != 0 {
			t.Fatalf("unexpected burst stats: %+v", af)
		}
	}
}
