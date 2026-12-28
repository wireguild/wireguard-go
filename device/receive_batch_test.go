// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/wireguard-go/conn"
)

func TestReceiveBatchHandoff(t *testing.T) {
	for _, depth := range []int{0, 1, 16, 64} {
		t.Run(fmt.Sprintf("depth=%d", depth), func(t *testing.T) {
			const batches = 256
			var dev Device
			dev.pool.messageBuffers = NewWaitPool(uint32(2*(depth+1)), func() any { return new([MaxMessageSize]byte) })
			// Block processing the first packet until the reader reaches its limit.
			filled, proceed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			reads, processed := 0, 0
			recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
				if reads == batches {
					return 0, net.ErrClosed
				}
				reads++
				n := 1 + reads%2
				for i := range n {
					binary.LittleEndian.PutUint32(bufs[i], uint32(2*reads+i))
					sizes[i] = 4
				}
				if reads == depth+1 {
					close(filled)
				}
				return n, nil
			}
			go func() {
				defer close(done)
				dev.readBatches(2, depth, recv, func(b *receiveBatch) {
					if processed == 0 {
						<-proceed
					}
					processed++
					if b.count != 1+processed%2 {
						t.Errorf("batch %d size %d", processed, b.count)
					}
					for i := range b.count {
						if b.sizes[i] != 4 || binary.LittleEndian.Uint32(b.buffers[i][:]) != uint32(2*processed+i) {
							t.Errorf("overwritten or reordered batch %d packet %d", processed, i)
						}
					}
				})
			}()
			select {
			case <-filled:
			case <-time.After(5 * time.Second):
				close(proceed)
				t.Fatal("reader stalled behind consumer")
			}
			close(proceed)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("reader failed to drain")
			}
			if processed != batches || dev.pool.messageBuffers.count != 0 {
				t.Fatalf("processed %d of %d, %d buffers still owned", processed, batches, dev.pool.messageBuffers.count)
			}
		})
	}
}

// A burst fills the queue while the consumer owns the first buffer.
// After the idle read the reader must be able to get ahead again.
func TestReceiveBatchResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dev Device
		dev.pool.messageBuffers = NewWaitPool(2, func() any { return new([MaxMessageSize]byte) })
		var reads, processed int
		first := make(chan struct{})
		fifth := make(chan struct{})
		done := make(chan struct{})
		recv := func(_ [][]byte, _ []int, _ []conn.Endpoint) (int, error) {
			reads++
			switch reads {
			case 3:
				time.Sleep(10 * time.Millisecond)
			case 5:
				close(fifth)
			case 6:
				return 0, net.ErrClosed
			}
			return 1, nil
		}
		go func() {
			defer close(done)
			dev.readBatches(1, 1, recv, func(_ *receiveBatch) {
				processed++
				switch processed {
				case 1:
					<-first
				case 4:
					<-fifth
				}
			})
		}()
		synctest.Wait()
		if reads != 2 || processed != 1 {
			t.Errorf("blocked at reads=%d processed=%d", reads, processed)
		}
		close(first)
		<-done
		if processed != 5 {
			t.Fatalf("processed %d of 5", processed)
		}
	})
}

// A short read with no backlog must finish before the next socket read.
func TestReceiveBatchSparse(t *testing.T) {
	var dev Device
	dev.pool.messageBuffers = NewWaitPool(4, func() any { return new([MaxMessageSize]byte) })
	reads, processed := 0, 0
	dev.readBatches(2, 1, func(bufs [][]byte, sizes []int, _ []conn.Endpoint) (int, error) {
		if processed != reads {
			t.Fatalf("started read %d with %d processed", reads+1, processed)
		}
		if reads == 100 {
			return 0, net.ErrClosed
		}
		reads++
		bufs[0][0] = byte(reads)
		sizes[0] = 1
		return 1, nil
	}, func(b *receiveBatch) {
		processed++
		if b.count != 1 || b.buffers[0][0] != byte(processed) {
			t.Errorf("invalid short batch %d", processed)
		}
	})
	if processed != 100 || dev.pool.messageBuffers.count != 0 {
		t.Fatalf("processed %d, retained %d buffers", processed, dev.pool.messageBuffers.count)
	}
}

// A pending wakeup may reach the worker after the reader has drained the ring.
func TestReceiveRingTakeover(t *testing.T) {
	q := receiveRing{slots: make([]*receiveBatch, 3), consumer: make(chan struct{}, 1)}
	var want int
	process := func(b *receiveBatch) {
		if b.count != want {
			t.Fatalf("got batch %d, expected %d", b.count, want)
		}
		want++
	}
	for i := 0; i < 30; i += 3 {
		for j := range q.slots {
			q.slots[j] = &receiveBatch{count: i + j}
		}
		q.tail.Store(uint64(i + 3))
		q.drain(process)
		q.drain(process)
		if want != i+3 || q.head.Load() != q.tail.Load() {
			t.Fatalf("incomplete drain after %d", want)
		}
	}
}

// A scheduling pause followed by another full batch is not evidence that
// the socket went idle. Only rearm after a gap between short reads.
func TestReceiveBatchBusyPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dev Device
		dev.pool.messageBuffers = NewWaitPool(4, func() any { return new([MaxMessageSize]byte) })
		first := make(chan struct{})
		fourth := make(chan struct{})
		resume := make(chan struct{})
		eighth := make(chan struct{})
		done := make(chan struct{})
		var reads, processed int
		recv := func(_ [][]byte, _ []int, _ []conn.Endpoint) (int, error) {
			reads++
			switch reads {
			case 3:
				time.Sleep(10 * time.Millisecond)
			case 5:
				return 1, nil
			case 6:
				time.Sleep(10 * time.Millisecond)
				return 1, nil
			case 8:
				close(eighth)
			case 9:
				return 0, net.ErrClosed
			}
			return 2, nil
		}
		go func() {
			defer close(done)
			dev.readBatches(2, 1, recv, func(_ *receiveBatch) {
				processed++
				switch processed {
				case 1:
					<-first
				case 4:
					close(fourth)
					<-resume
				case 7:
					<-eighth
				}
			})
		}()
		synctest.Wait()
		close(first)
		<-fourth
		synctest.Wait()
		if reads != 4 {
			t.Errorf("resumed with a full queue, reads=%d", reads)
		}
		close(resume)
		<-done
		if processed != 8 {
			t.Fatalf("processed %d of 8", processed)
		}
	})
}
