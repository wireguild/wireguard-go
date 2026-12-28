// SPDX-License-Identifier: MIT

package device

// peerBatches groups one read for the parallel and sequential queues.
// Most reads belong to one peer. Keep that path free of map operations,
// including when a previous read contained many peers.
type peerBatches[T any] struct {
	groups []peerBatch[T]
	other  map[*Peer]int
}

type peerBatch[T any] struct {
	peer      *Peer
	container *T
}

func (b *peerBatches[T]) slot(peer *Peer) *peerBatch[T] {
	if len(b.groups) != 0 {
		if b.groups[0].peer == peer {
			return &b.groups[0]
		}
		if i := b.other[peer]; i != 0 {
			return &b.groups[i]
		}
		if b.other == nil {
			b.other = make(map[*Peer]int)
		}
		b.other[peer] = len(b.groups)
	}
	b.groups = append(b.groups, peerBatch[T]{peer: peer})
	return &b.groups[len(b.groups)-1]
}

func (b *peerBatches[T]) reset() {
	if len(b.groups) > 1 {
		clear(b.other)
	}
	clear(b.groups)
	b.groups = b.groups[:0]
}
