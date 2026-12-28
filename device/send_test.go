// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkSendStagedPackets(b *testing.B) {
	for _, size := range []int{1, 16, 64} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			d := new(Device)
			d.state.state.Store(uint32(deviceStateUp))
			d.queue.encryption = &outboundQueue{c: make(chan *QueueOutboundElementsContainer, 1)}
			p := &Peer{device: d}
			p.isRunning.Store(true)
			p.keypairs.current = &Keypair{created: time.Now()}
			p.queue.staged = make(chan *QueueOutboundElementsContainer, 1)
			p.queue.outbound = &autodrainingOutboundQueue{c: make(chan *QueueOutboundElementsContainer, 1)}
			batch := &QueueOutboundElementsContainer{elems: make([]*QueueOutboundElement, size)}
			for i := range batch.elems {
				batch.elems[i] = new(QueueOutboundElement)
			}
			for b.Loop() {
				p.StagePackets(batch)
				p.SendStagedPackets()
				(<-d.queue.encryption.c).Unlock()
				batch = <-p.queue.outbound.c
			}
			if len(batch.elems) != size || batch.elems[size-1].nonce != uint64(size*b.N-1) {
				b.Fatal("incorrect batch or nonce")
			}
		})
	}
}

func TestReserveNoncesConcurrentLimit(t *testing.T) {
	const start = RejectAfterMessages - 101
	var kp Keypair
	kp.sendNonce.Store(start)
	type reservation struct {
		first uint64
		count int
	}
	results := make(chan reservation, 16)
	for range cap(results) {
		go func() {
			first, count := kp.reserveNonces(8)
			results <- reservation{first, count}
		}()
	}
	seen := make(map[uint64]bool)
	for range cap(results) {
		r := <-results
		if r.count < 0 || r.count > 8 {
			t.Fatalf("invalid count %d", r.count)
		}
		for i := range r.count {
			nonce := r.first + uint64(i)
			if nonce < start || nonce >= RejectAfterMessages || seen[nonce] {
				t.Fatalf("invalid or duplicate nonce %d", nonce)
			}
			seen[nonce] = true
		}
	}
	if len(seen) != RejectAfterMessages-start || kp.sendNonce.Load() != RejectAfterMessages {
		t.Fatal("expected to exhaust exactly the remaining nonces")
	}
}

func TestSendStagedPacketsAcrossRekey(t *testing.T) {
	d := new(Device)
	d.state.state.Store(uint32(deviceStateUp))
	d.pool.outboundElementsContainer = NewWaitPool(0, func() any { return new(QueueOutboundElementsContainer) })
	d.queue.encryption = &outboundQueue{c: make(chan *QueueOutboundElementsContainer, 2)}
	p := &Peer{device: d}
	p.isRunning.Store(true)
	p.queue.staged = make(chan *QueueOutboundElementsContainer, 1)
	p.queue.outbound = &autodrainingOutboundQueue{c: make(chan *QueueOutboundElementsContainer, 2)}
	p.handshake.lastSentHandshake = time.Now() // Suppress a network handshake in this test.
	old := &Keypair{created: time.Now()}
	old.sendNonce.Store(RejectAfterMessages - 1)
	p.keypairs.current = old
	a, b, c := new(QueueOutboundElement), new(QueueOutboundElement), new(QueueOutboundElement)
	p.StagePackets(&QueueOutboundElementsContainer{elems: []*QueueOutboundElement{a, b, c}})
	p.SendStagedPackets()
	check := func(key *Keypair, first uint64, want ...*QueueOutboundElement) {
		t.Helper()
		if len(d.queue.encryption.c) != 1 || len(p.queue.outbound.c) != 1 {
			t.Fatal("expected exactly one batch in each queue")
		}
		batch := <-d.queue.encryption.c
		batch.Unlock()
		if batch != <-p.queue.outbound.c || len(batch.elems) != len(want) {
			t.Fatal("unexpected outbound batch")
		}
		for i, elem := range batch.elems {
			if elem != want[i] || elem.keypair != key || elem.nonce != first+uint64(i) {
				t.Fatalf("wrong packet, key or nonce at index %d", i)
			}
		}
	}
	check(old, RejectAfterMessages-1, a)
	if len(p.queue.staged) != 1 || b.keypair != nil || c.keypair != nil {
		t.Fatal("remaining packets must wait for a new key")
	}
	p.keypairs.current = &Keypair{created: time.Now()}
	p.SendStagedPackets()
	check(p.keypairs.current, 0, b, c)
	if len(p.queue.staged) != 0 {
		t.Fatal("unexpected staged packets after rekey")
	}
}
