// SPDX-License-Identifier: MIT

package conn

import (
	"fmt"
	"net"
	"testing"
)

func BenchmarkMessagePoolMiss(b *testing.B) {
	bind := NewStdNetBind().(*StdNetBind)
	b.ReportAllocs()
	for b.Loop() {
		bind.msgsPool.New()
	}
}

func TestMessageStorageIsolation(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	msgs := *bind.getMessages()
	controlSize := stickyControlSize + gsoControlSize
	if bind.TrafficClassMask() != 0 {
		controlSize += trafficClassControlSize
	}
	for i := range msgs {
		m := &msgs[i]
		if len(m.Buffers) != 1 || cap(m.Buffers) != 1 || len(m.OOB) != 0 || cap(m.OOB) != controlSize {
			t.Fatalf("unexpected storage bounds for message %d", i)
		}
		m.Buffers[0] = []byte{byte(i)}
		m.OOB = m.OOB[:controlSize]
		for j := range m.OOB {
			m.OOB[j] = byte(i)
		}
	}
	for i, m := range msgs {
		if m.Buffers[0][0] != byte(i) {
			t.Fatalf("message %d shares a buffer slot", i)
		}
		for _, v := range m.OOB {
			if v != byte(i) {
				t.Fatalf("message %d shares control data", i)
			}
		}
	}
}

func BenchmarkMessagePool(b *testing.B) {
	for _, size := range []int{1, 16, IdealBatchSize} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			bind := NewStdNetBind().(*StdNetBind)
			addr := new(net.UDPAddr)
			packet := make([]byte, 1420)
			b.ReportAllocs()
			for b.Loop() {
				msgs := bind.getMessages()
				for i := range (*msgs)[:size] {
					m := &(*msgs)[i]
					m.Buffers[0] = packet
					m.Addr = addr
					m.OOB = m.OOB[:cap(m.OOB)]
				}
				bind.putMessages(msgs, size)
			}
		})
	}
}

func TestPutMessages(t *testing.T) {
	for _, size := range []int{1, 16, IdealBatchSize} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			bind := NewStdNetBind().(*StdNetBind)
			msgs := bind.getMessages()
			controlCap := cap((*msgs)[0].OOB)
			// A sentinel detects an accidental return to clearing the entire batch.
			if size < len(*msgs) {
				(*msgs)[size].N = 1
			}
			for i := range (*msgs)[:size] {
				m := &(*msgs)[i]
				m.Buffers[0] = []byte{1}
				m.OOB = m.OOB[:cap(m.OOB)]
				m.Addr = new(net.UDPAddr)
				m.N, m.NN, m.Flags = 1, len(m.OOB), 1
			}
			bind.putMessages(msgs, size)
			// This bind is private to the test. Inspect the returned batch
			// directly since sync.Pool.Get may give us a fresh allocation.
			if len(*msgs) != IdealBatchSize {
				t.Fatalf("batch length = %d, want %d", len(*msgs), IdealBatchSize)
			}
			if size < len(*msgs) && (*msgs)[size].N != 1 {
				t.Fatal("reset extended past the used messages")
			}
			for i, m := range (*msgs)[:size] {
				if len(m.Buffers) != 1 || m.Buffers[0] != nil || len(m.OOB) != 0 || cap(m.OOB) != controlCap ||
					m.Addr != nil || m.N != 0 || m.NN != 0 || m.Flags != 0 {
					t.Fatalf("message %d was not reset", i)
				}
			}
		})
	}
}
