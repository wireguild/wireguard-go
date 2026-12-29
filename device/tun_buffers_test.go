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
