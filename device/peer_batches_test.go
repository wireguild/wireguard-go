// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"slices"
	"testing"
)

func TestPeerBatches(t *testing.T) {
	var b peerBatches[[]int]
	peers := make([]Peer, 128)
	for _, order := range [][]int{nil, {0, 0}, {2, 1, 2, 0, 1}, {1, 2, 1}, {2}} {
		want := map[*Peer][]int{}
		for i, id := range order {
			p := &peers[id]
			s := b.slot(p)
			if s.container == nil {
				s.container = new([]int)
			}
			*s.container = append(*s.container, i)
			want[p] = append(want[p], i)
		}
		for _, g := range b.groups {
			if got := *g.container; !slices.Equal(got, want[g.peer]) {
				t.Fatalf("order %v: got %v, want %v", order, got, want[g.peer])
			}
			delete(want, g.peer)
		}
		if len(want) != 0 {
			t.Fatal("missing peer")
		}
		used := b.groups
		b.reset()
		if len(b.groups) != 0 || len(b.other) != 0 {
			t.Fatal("stale index")
		}
		for _, g := range used {
			if g.peer != nil || g.container != nil {
				t.Fatal("retained peer or container")
			}
		}
	}
}

func BenchmarkPeerBatches(b *testing.B) {
	for _, tc := range []struct{ packets, peers int }{{1, 1}, {8, 1}, {64, 1}, {64, 8}, {128, 128}} {
		peers := make([]Peer, tc.peers)
		packets := make([]*Peer, tc.packets)
		for i := range packets {
			packets[i] = &peers[i%len(peers)]
		}
		name := fmt.Sprintf("packets=%d/peers=%d", len(packets), len(peers))
		b.Run(name+"/map", func(b *testing.B) {
			groups := make(map[*Peer]*int, len(packets))
			var counter int
			for b.Loop() {
				for _, p := range packets {
					c := groups[p]
					if c == nil {
						c = &counter
						groups[p] = c
					}
					*c++
				}
				for p, c := range groups {
					*c = 0
					delete(groups, p)
				}
			}
		})
		b.Run(name+"/group", func(b *testing.B) {
			var groups peerBatches[int]
			var counter int
			for b.Loop() {
				for _, p := range packets {
					g := groups.slot(p)
					if g.container == nil {
						g.container = &counter
					}
					*g.container++
				}
				for _, g := range groups.groups {
					*g.container = 0
				}
				groups.reset()
			}
		})
	}
}
