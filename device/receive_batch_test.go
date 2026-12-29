// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

func transportBatch(indices []uint32) (*Device, *Peer, *receiveBatch) {
	d := new(Device)
	d.net.bind = &fakeBindSized{len(indices)}
	d.tun.device = &fakeTUNDeviceSized{len(indices)}
	d.PopulatePools()
	d.indexTable.Init()
	peer := new(Peer)
	peer.isRunning.Store(true)
	peer.queue.inbound = &autodrainingInboundQueue{c: make(chan *QueueInboundElementsContainer, 1)}
	d.queue.decryption = &inboundQueue{c: make(chan *QueueInboundElementsContainer, 1)}
	now := time.Now()
	for _, id := range []uint32{1, 2, 3} {
		created := now
		if id == 3 {
			created = now.Add(-RejectAfterTime - time.Second)
		}
		d.indexTable.table[id] = IndexTableEntry{peer: peer, keypair: &Keypair{created: created, localIndex: id}}
	}
	b := d.newReceiveBatch(len(indices))
	b.count = len(indices)
	for i, id := range indices {
		b.sizes[i] = MessageTransportSize
		binary.LittleEndian.PutUint32(b.bufs[i], MessageTransportType)
		binary.LittleEndian.PutUint32(b.bufs[i][4:], id)
		b.bufs[i][8] = byte(i)
	}
	return d, peer, b
}

func TestIncomingTransportRuns(t *testing.T) {
	d, p, b := transportBatch([]uint32{1, 1, 1, 2, 3, 3, 4, 1, 1})
	b.sizes[2] = MessageTransportSize - 1
	defer d.releaseReceiveBatch(b)
	var groups peerBatches[QueueInboundElementsContainer]
	d.processIncoming(b, &groups)
	if len(p.queue.inbound.c) != 1 || len(d.queue.decryption.c) != 1 {
		t.Fatal("missing transport batch")
	}
	c := <-p.queue.inbound.c
	if <-d.queue.decryption.c != c || len(c.elems) != 5 {
		t.Fatal("wrong batch or packet count")
	}
	for i, pos := range []byte{0, 1, 3, 7, 8} {
		e := c.elems[i]
		if e.packet[8] != pos || e.keypair.localIndex != binary.LittleEndian.Uint32(e.packet[4:]) {
			t.Fatalf("invalid packet or key at %d", i)
		}
		d.releaseInboundElement(e)
	}
	d.PutInboundElementsContainer(c)
}

func BenchmarkIncomingTransport(b *testing.B) {
	for _, n := range []int{1, 4, 32} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			indices := make([]uint32, n)
			for i := range indices {
				indices[i] = 1
			}
			d, p, batch := transportBatch(indices)
			defer d.releaseReceiveBatch(batch)
			var groups peerBatches[QueueInboundElementsContainer]
			for b.Loop() {
				d.processIncoming(batch, &groups)
				c := <-p.queue.inbound.c
				if <-d.queue.decryption.c != c || len(c.elems) != n {
					b.Fatal("bad batch")
				}
				for i, e := range c.elems {
					// Restore headers when processIncoming took ownership of a buffer.
					if e.buffer != nil {
						copy(batch.bufs[i], e.packet[:8])
					}
					d.releaseInboundElement(e)
				}
				d.PutInboundElementsContainer(c)
			}
		})
	}
}

func TestIncomingBufferCapacity(t *testing.T) {
	if MaxMessageSize <= len(mediumBuffer{}) {
		t.Skip("no intermediate buffer on this platform")
	}
	const n = 4
	limit := len(mediumBuffer{}) / n
	d, p, b := transportBatch([]uint32{1, 1, 1, 1})
	defer d.releaseReceiveBatch(b)
	var groups peerBatches[QueueInboundElementsContainer]
	for _, size := range []int{limit, limit + 1, MessageTransportSize, limit - 1} {
		for i := range b.sizes {
			b.sizes[i] = size
			binary.LittleEndian.PutUint32(b.bufs[i], MessageTransportType)
			binary.LittleEndian.PutUint32(b.bufs[i][4:], 1)
			b.bufs[i][size-1] = byte(i + 1)
		}
		d.processIncoming(b, &groups)
		if len(p.queue.inbound.c) != 1 || len(d.queue.decryption.c) != 1 {
			t.Fatal("missing packet group")
		}
		c := <-p.queue.inbound.c
		if <-d.queue.decryption.c != c || len(c.elems) != n {
			t.Fatal("bad group")
		}
		for i, e := range c.elems {
			b.bufs[i][size-1] = 0
			if len(e.packet) != size || cap(e.packet) < size*n || e.packet[size-1] != byte(i+1) {
				t.Fatalf("packet %d size %d was overwritten or lacks GRO capacity", i, size)
			}
			if (e.medium != nil) != (size <= limit && size > len(e.small)/n) {
				t.Fatalf("incorrect buffer selection for size %d", size)
			}
			d.releaseInboundElement(e)
		}
		d.PutInboundElementsContainer(c)
	}
}
