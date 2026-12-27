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
	b, err := NewWinRingBindWithBatchSize(size)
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
	for _, size := range rioBatchSizes {
		for _, length := range []int{64, 1420} {
			b.Run(fmt.Sprintf("batch=%d/bytes=%d", size, length), func(b *testing.B) {
				bind, fns, dst := openWinRing(b, size)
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
			})
		}
	}
}
