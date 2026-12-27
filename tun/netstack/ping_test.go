// SPDX-License-Identifier: MIT

package netstack

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestPingDeadlines(t *testing.T) {
	_, n := testStack(t, []netip.Addr{local4}, nil)
	p, err := n.ListenPingAddr(local4)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err = p.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = p.WriteTo(make([]byte, 8), PingAddrFromAddr(local4)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("write: %v", err)
	}
	if _, err = p.Read(make([]byte, 32)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err = p.Read(make([]byte, 32)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline lost on repeated read: %v", err)
	}
	if err = p.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := p.Read(make([]byte, 32)); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("cleared deadline: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	if err = p.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("read still blocked")
	}
}

func TestPingEcho(t *testing.T) {
	for _, ip := range []netip.Addr{local4, local6} {
		t.Run(ip.String(), func(t *testing.T) {
			_, n := testStack(t, []netip.Addr{ip}, nil)
			p, err := n.DialPingAddr(netip.Addr{}, ip)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err = p.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if err = p.SetWriteDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			if err = p.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			msg := []byte{8, 0, 0, 0, 0, 1, 0, 1, 42}
			var reply byte
			if ip.Is6() {
				msg[0] = 128
				reply = 129
			}
			if _, err = p.Write(msg); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 128)
			size, peer, err := p.ReadFrom(buf)
			if err != nil || size < len(msg) || peer.String() != ip.String() {
				t.Fatalf("echo from %v length %d: %v", peer, size, err)
			}
			if buf[size-len(msg)] != reply || buf[size-1] != 42 {
				t.Fatalf("unexpected echo response: %x", buf[:size])
			}
		})
	}
}

func TestPingRemoteAddr(t *testing.T) {
	_, n := testStack(t, []netip.Addr{local4}, nil)
	p, err := n.DialPingAddr(netip.Addr{}, local4)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err = p.WriteTo([]byte{8, 0, 0, 0, 0, 1, 0, 1}, p.RemoteAddr()); err != nil {
		t.Fatal(err)
	}
}
