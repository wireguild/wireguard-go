// SPDX-License-Identifier: MIT

package device

import "testing"

func TestPairReady(t *testing.T) {
	d := new(Device)
	d.pool.outboundElementsContainer = NewWaitPool(0, nil)
	queue := make(chan *QueueOutboundElementsContainer, 3)
	batch := func(nonce uint64) *QueueOutboundElementsContainer {
		return &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{{nonce: nonce}}}
	}
	head := batch(1)
	head.Lock()
	if pending, stop := d.pairReady(head, queue); pending != nil || stop || len(head.elems) != 1 {
		t.Fatal("empty queue changed the batch")
	}
	next := batch(2)
	next.Lock()
	queue <- next
	large := batch(3)
	large.elems = append(large.elems, &QueueOutboundElement{nonce: 4})
	queue <- large
	queue <- nil
	if pending, stop := d.pairReady(head, queue); pending != next || stop || len(head.elems) != 1 {
		t.Fatal("skipped unfinished batch")
	}
	next.Unlock()
	if pending, stop := d.pairReady(head, queue); pending != large || stop || len(head.elems) != 1 || !large.TryLock() {
		t.Fatal("lost or locked larger batch")
	}
	large.Unlock()
	if pending, stop := d.pairReady(head, queue); pending != nil || !stop || len(head.elems) != 1 {
		t.Fatal("lost shutdown signal")
	}
	queue <- next
	if pending, stop := d.pairReady(head, queue); pending != nil || stop || len(head.elems) != 2 || head.elems[0].nonce != 1 || head.elems[1].nonce != 2 {
		t.Fatal("ready packets not paired in order")
	}
}
