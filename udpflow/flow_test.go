// SPDX-License-Identifier: MIT

package udpflow

import "testing"

func BenchmarkFlow(b *testing.B) {
	for _, mode := range []string{"adaptive", "piggyback"} {
		b.Run(mode, func(b *testing.B) {
			ctx := b.Context()
			s := NewSender()
			var r Receiver
			var p *Piggyback
			if mode == "piggyback" {
				p = NewPiggyback()
			}
			b.ReportAllocs()
			for b.Loop() {
				id, err := s.Next(ctx)
				if err != nil {
					b.Fatal(err)
				}
				h, n, due := r.Processed(id)
				if p != nil {
					if due {
						p.Queue(h, n)
					}
					h, n, due = p.Take()
				}
				if due {
					s.Feedback(h, n)
				}
			}
		})
	}
}
