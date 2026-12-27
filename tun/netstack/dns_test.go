// SPDX-License-Identifier: MIT

package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsReply(query []byte, truncated bool) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return nil, err
	}
	if len(msg.Questions) != 1 || msg.Questions[0].Name.String() != "example.test." {
		return nil, fmt.Errorf("unexpected questions %v", msg.Questions)
	}
	msg.Response = true
	msg.RecursionAvailable = true
	msg.Truncated = truncated
	if !truncated {
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}}}
	}
	return msg.Pack()
}

// Resolve an absolute name using only the in-memory stack. The UDP reply
// forces a retry over TCP, including the two-byte message length prefix.
func TestDNSFallback(t *testing.T) {
	t.Run("reply", func(t *testing.T) { testDNSFallback(t, false) })
	t.Run("cancel", func(t *testing.T) { testDNSFallback(t, true) })
}

func testDNSFallback(t *testing.T, cancelTCP bool) {
	_, n := testStack(t, []netip.Addr{local4}, []netip.Addr{local4})
	addr := netip.AddrPortFrom(local4, 53)
	udp, err := n.ListenUDPAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := n.ListenTCPAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	deadline := time.Now().Add(4 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	type result struct {
		ips []string
		err error
	}
	done := make(chan result, 1)
	go func() { ips, err := n.LookupContextHost(ctx, "example.test."); done <- result{ips, err} }()
	query := make([]byte, 512)
	udp.SetDeadline(deadline)
	size, peer, err := udp.ReadFrom(query)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := dnsReply(query[:size], true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = udp.WriteTo(reply, peer); err != nil {
		t.Fatal(err)
	}
	stop := context.AfterFunc(ctx, func() { tcp.Close() })
	defer stop()
	c, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(deadline)
	if _, err = io.ReadFull(c, query[:2]); err != nil {
		t.Fatal(err)
	}
	query = make([]byte, binary.BigEndian.Uint16(query))
	if _, err = io.ReadFull(c, query); err != nil {
		t.Fatal(err)
	}
	if cancelTCP {
		cancel()
		select {
		case r := <-done:
			if !errors.Is(r.err, context.Canceled) {
				t.Fatalf("TCP DNS cancellation: %v", r.err)
			}
		case <-time.After(time.Second):
			t.Fatal("cancellation did not interrupt TCP lookup")
		}
		return
	}
	reply, err = dnsReply(query, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || len(r.ips) != 1 || r.ips[0] != "192.0.2.10" {
			t.Fatal(r)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestDNSCancellation(t *testing.T) {
	_, n := testStack(t, []netip.Addr{local4}, []netip.Addr{local4})
	server, err := n.ListenUDPAddrPort(netip.AddrPortFrom(local4, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, e := n.LookupContextHost(ctx, "example.test"); result <- e }()
	server.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := server.ReadFrom(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("lookup: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt lookup")
	}
}

func TestNoDNS(t *testing.T) {
	_, n := testStack(t, []netip.Addr{local4}, nil)
	if a, err := n.LookupHost(local4.String()); err != nil || len(a) != 1 || a[0] != local4.String() {
		t.Fatal(a, err)
	}
	_, err := n.LookupHost("example.test")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || dnsErr.Err != "no DNS servers configured" {
		t.Fatal(err)
	}
}

func answerDNS(t *testing.T, server net.PacketConn) dnsmessage.Type {
	t.Helper()
	b := make([]byte, 512)
	size, peer, err := server.ReadFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err = m.Unpack(b[:size]); err != nil {
		t.Fatal(err)
	}
	if len(m.Questions) != 1 {
		t.Fatalf("unexpected questions: %v", m.Questions)
	}
	q := m.Questions[0]
	m.Response = true
	m.RecursionAvailable = true
	ans := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}}
	switch q.Type {
	case dnsmessage.TypeAAAA:
		ans.Body = &dnsmessage.AAAAResource{AAAA: local6.As16()}
	case dnsmessage.TypeA:
		ans.Body = &dnsmessage.AResource{A: local4.As4()}
	default:
		t.Fatal(q.Type)
	}
	m.Answers = []dnsmessage.Resource{ans}
	reply, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = server.WriteTo(reply, peer); err != nil {
		t.Fatal(err)
	}
	return q.Type
}

func TestDualStackDNS(t *testing.T) {
	_, n := testStack(t, []netip.Addr{local4, local6}, []netip.Addr{local4})
	server, err := n.ListenUDPAddrPort(netip.AddrPortFrom(local4, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		got, err := n.LookupContextHost(ctx, "example.test")
		if err == nil && (len(got) != 2 || got[0] != local6.String() || got[1] != local4.String()) {
			err = fmt.Errorf("wrong address order: %v", got)
		}
		done <- err
	}()
	deadline, _ := ctx.Deadline()
	server.SetDeadline(deadline)
	for range 2 {
		answerDNS(t, server)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A family-specific dial must not wait for a DNS reply it cannot use.
func TestDialDNSFamily(t *testing.T) {
	for _, tc := range []struct {
		network string
		qtype   dnsmessage.Type
	}{
		{"udp4", dnsmessage.TypeA}, {"udp6", dnsmessage.TypeAAAA},
	} {
		t.Run(tc.network, func(t *testing.T) {
			_, n := testStack(t, []netip.Addr{local4, local6}, []netip.Addr{local4})
			server, err := n.ListenUDPAddrPort(netip.AddrPortFrom(local4, 53))
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				c, err := n.DialContext(ctx, tc.network, "example.test:1234")
				if err == nil {
					c.Close()
				}
				result <- err
			}()
			deadline, _ := ctx.Deadline()
			server.SetDeadline(deadline)
			if got := answerDNS(t, server); got != tc.qtype {
				t.Fatalf("requested %v, want %v", got, tc.qtype)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("dial blocked despite receiving the requested address")
			}
		})
	}
}
