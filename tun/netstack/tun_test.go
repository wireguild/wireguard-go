// SPDX-License-Identifier: MIT

package netstack

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/tun"
)

func linkStacks(t *testing.T, a, b tun.Device) {
	t.Helper()
	var wg sync.WaitGroup
	pump := func(src, dst tun.Device) {
		defer wg.Done()
		buf := make([]byte, 2048)
		sizes := make([]int, 1)
		const offset = 16
		for {
			_, err := src.Read([][]byte{buf}, sizes, offset)
			if errors.Is(err, os.ErrClosed) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			if _, err = dst.Write([][]byte{buf[:offset+sizes[0]]}, offset); err != nil && !errors.Is(err, os.ErrClosed) {
				t.Error(err)
				return
			}
		}
	}
	wg.Add(2)
	go pump(a, b)
	go pump(b, a)
	t.Cleanup(func() { a.Close(); b.Close(); wg.Wait() })
}

func TestStackPair(t *testing.T) {
	for _, pair := range [][2]netip.Addr{{local4, netip.MustParseAddr("192.0.2.2")}, {local6, netip.MustParseAddr("2001:db8::2")}} {
		t.Run(pair[0].String(), func(t *testing.T) {
			a, client := testStack(t, pair[:1], nil)
			b, server := testStack(t, pair[1:], nil)
			linkStacks(t, a, b)
			addr := netip.AddrPortFrom(pair[1], 12345)
			udp, err := server.ListenUDPAddrPort(addr)
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			tcp, err := server.ListenTCPAddrPort(addr)
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			deadline := time.Now().Add(5 * time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			payload := "wireguild"
			for _, network := range []string{"udp", "tcp"} {
				c, err := client.DialContext(ctx, network, addr.String())
				if err != nil {
					t.Fatal(network, err)
				}
				defer c.Close()
				c.SetDeadline(deadline)
				if _, err = c.Write([]byte(payload)); err != nil {
					t.Fatal(network, err)
				}
				var r io.Reader = udp
				if network == "tcp" {
					stop := context.AfterFunc(ctx, func() { tcp.Close() })
					defer stop()
					conn, err := tcp.Accept()
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					conn.SetDeadline(deadline)
					r = conn
				} else {
					udp.SetDeadline(deadline)
				}
				got := make([]byte, len(payload))
				if _, err = io.ReadFull(r, got); err != nil || string(got) != payload {
					t.Fatalf("%s read %q: %v", network, got, err)
				}
			}
		})
	}
}

func TestCloseUnblocksRead(t *testing.T) {
	for range 5 {
		dev, n := testStack(t, []netip.Addr{local4}, nil)
		p, err := n.ListenPingAddr(local4)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 2)
		go func() { _, err := dev.Read([][]byte{make([]byte, 1500)}, []int{0}, 0); done <- err }()
		go func() { _, err := p.Read(make([]byte, 128)); done <- err }()
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("read succeeded after close")
				}
			case <-time.After(time.Second):
				t.Fatal("read blocked after close")
			}
		}
		p.Close()
	}
}

func TestCloseWithQueuedTraffic(t *testing.T) {
	dev, n := testStack(t, []netip.Addr{local4}, nil)
	c, err := n.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	started := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 2048 {
			_, err := c.Write([]byte("test"))
			if i == 0 {
				started <- err
			}
			if err != nil {
				return
			}
		}
	}()
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("first queued datagram: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sender blocked without reader")
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sender blocked after close")
	}
	if _, err := dev.Write([][]byte{{0x45}}, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

func TestShortBuffer(t *testing.T) {
	dev, n := testStack(t, []netip.Addr{local4}, nil)
	c, err := n.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = c.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}
	if _, err = dev.Read([][]byte{make([]byte, 10)}, []int{0}, 1); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short buffer: %v", err)
	}
}
