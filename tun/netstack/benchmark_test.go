// SPDX-License-Identifier: MIT

package netstack

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"
)

func BenchmarkPacketRead(b *testing.B) {
	dev, n := testStack(b, []netip.Addr{local4}, nil)
	c, err := n.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.2:53"))
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	payload := make([]byte, 1392)
	buf := [][]byte{make([]byte, 1420)}
	sizes := []int{0}
	// Synchronize each send with one TUN read so the queue cannot overflow.
	reads := make(chan error)
	go func() {
		defer close(reads)
		for {
			_, err := dev.Read(buf, sizes, 0)
			if errors.Is(err, os.ErrClosed) {
				return
			}
			if err == nil && sizes[0] != 1420 {
				err = io.ErrUnexpectedEOF
			}
			reads <- err
		}
	}()
	defer func() {
		dev.Close()
		for range reads {
		}
	}()
	b.ReportAllocs()
	b.SetBytes(1420)
	for b.Loop() {
		if _, err = c.Write(payload); err != nil {
			b.Fatal(err)
		}
		if err, ok := <-reads; !ok {
			b.Fatal("packet reader stopped")
		} else if err != nil {
			b.Fatal(err)
		}
	}
}
