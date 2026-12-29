// SPDX-License-Identifier: MIT

package device

import (
	"testing"
	"time"
)

func stagedPeer() *Peer {
	d := new(Device)
	d.state.state.Store(uint32(deviceStateUp))
	d.queue.encryption = &outboundQueue{c: make(chan *QueueOutboundElementsContainer, 4)}
	p := &Peer{device: d}
	p.isRunning.Store(true)
	p.queue.outbound = &autodrainingOutboundQueue{c: make(chan *QueueOutboundElementsContainer, 4)}
	p.queue.staged = make(chan *QueueOutboundElementsContainer, 4)
	p.keypairs.current = &Keypair{created: time.Now()}
	return p
}

func TestSendOrStage(t *testing.T) {
	p := stagedPeer()
	first := &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{{}, {}}}
	second := &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{{}}}
	third := &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{{}}}
	p.device.state.state.Store(uint32(deviceStateDown))
	p.sendOrStage(first)
	if len(p.queue.staged) != 1 || len(p.queue.outbound.c) != 0 {
		t.Fatal("down device did not stage the batch")
	}
	p.device.state.state.Store(uint32(deviceStateUp))
	p.sendOrStage(second)
	p.sendOrStage(third)
	if len(p.queue.staged) != 0 || len(p.queue.outbound.c) != 3 || len(p.device.queue.encryption.c) != 3 {
		t.Fatal("missing or duplicate batch")
	}
	var nonce uint64
	for _, want := range []*QueueOutboundElementsContainer{first, second, third} {
		if <-p.queue.outbound.c != want || <-p.device.queue.encryption.c != want {
			t.Fatal("packet order changed")
		}
		for _, e := range want.elems {
			if e.keypair != p.keypairs.current || e.nonce != nonce {
				t.Fatal("incorrect key or nonce")
			}
			nonce++
		}
		want.Unlock()
	}
}

func BenchmarkSendOrStage(b *testing.B) {
	p := stagedPeer()
	c := &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{{}}}
	for b.Loop() {
		p.sendOrStage(c)
		if <-p.queue.outbound.c != c || <-p.device.queue.encryption.c != c {
			b.Fatal("unexpected batch")
		}
		c.Unlock()
	}
}

func TestSendOrStageWaitsForKey(t *testing.T) {
	for _, kp := range []*Keypair{nil, {created: time.Now().Add(-RejectAfterTime - time.Second)}} {
		p := stagedPeer()
		p.handshake.lastSentHandshake = time.Now() // suppress handshake I/O
		p.keypairs.current = kp
		batch := &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{{}}}
		p.sendOrStage(batch)
		if len(p.queue.staged) != 1 || len(p.queue.outbound.c) != 0 || len(p.device.queue.encryption.c) != 0 {
			t.Fatal("batch not staged while waiting for a usable key")
		}
		p.keypairs.current = &Keypair{created: time.Now()}
		p.SendStagedPackets()
		if len(p.queue.staged) != 0 || len(p.queue.outbound.c) != 1 || len(p.device.queue.encryption.c) != 1 || <-p.queue.outbound.c != batch || <-p.device.queue.encryption.c != batch || batch.elems[0].keypair != p.keypairs.current {
			t.Fatal("new key did not resume staged send")
		}
		batch.Unlock()
	}
}
