// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"testing"

	"github.com/wireguild/wireguard-go/tun"
	"github.com/wireguild/wireguard-go/tun/tuntest"
)

type firstReadTUN struct {
	tun.Device
	size      int
	firstRead chan int
}

func (t *firstReadTUN) BatchSize() int { return t.size }

func (t *firstReadTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	t.firstRead <- len(bufs)
	return t.Device.Read(bufs, sizes, offset)
}

func startTUNReader(tunSize, bindSize int) int {
	t := &firstReadTUN{Device: tuntest.NewChannelTUN().TUN(), size: tunSize, firstRead: make(chan int, 1)}
	d := NewDevice(t, &fakeBindSized{size: bindSize}, NewLogger(LogLevelSilent, ""))
	n := <-t.firstRead
	d.Close()
	return n
}

func TestTUNReaderBuffers(t *testing.T) {
	for _, tc := range [][2]int{{1, 128}, {16, 128}, {128, 128}, {128, 1}} {
		if got := startTUNReader(tc[0], tc[1]); got != tc[0] {
			t.Errorf("TUN %d, bind %d: got %d read buffers", tc[0], tc[1], got)
		}
	}
}

func BenchmarkTUNReaderStartup(b *testing.B) {
	for _, size := range []int{1, 16, 128} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if startTUNReader(size, 128) < size {
					b.Fatal("insufficient read buffers")
				}
			}
		})
	}
}

func TestOutboundBufferOwnership(t *testing.T) {
	d := new(Device)
	d.PopulatePools()
	const overhead = MessageTransportSize + PaddingMultiple - 1
	const inlineLimit = len(QueueOutboundElement{}.small) - overhead
	const mtuLimit = len(mtuBuffer{}) - overhead
	for _, size := range []int{inlineLimit, inlineLimit + 1, 1420, 1500, mtuLimit, mtuLimit + 1} {
		if size+overhead > MaxMessageSize {
			continue
		}
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			elem := d.NewOutboundElement()
			defer d.releaseOutboundElement(elem)
			read := elem.buffer
			elem.packet = read[MessageTransportHeaderSize : MessageTransportHeaderSize+size]
			for i := range elem.packet {
				elem.packet[i] = byte(i + 1)
			}
			next := d.nextTUNElement(elem)
			defer d.releaseOutboundElement(next)
			wantMTU := MaxMessageSize > len(mtuBuffer{}) && size > inlineLimit && size <= mtuLimit
			if (elem.mtu != nil) != wantMTU {
				t.Fatal("unexpected MTU buffer selection")
			}
			if size <= inlineLimit || wantMTU {
				if next.buffer != read || elem.buffer != nil {
					t.Fatal("TUN lost its read buffer")
				}
			} else if elem.buffer != read || next.buffer == read {
				t.Fatal("full buffer was not transferred to the queue")
			}
			clear(next.buffer[:])
			if len(elem.packet) != size || cap(elem.packet) < size+overhead-MessageTransportHeaderSize {
				t.Fatal("invalid packet length or insufficient encryption space")
			}
			for i, v := range elem.packet {
				if v != byte(i+1) {
					t.Fatalf("queued packet changed at byte %d", i)
				}
			}
		})
	}
}
