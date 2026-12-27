/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	errNoSuchHost                   = errors.New("no such host")
	errLameReferral                 = errors.New("lame referral")
	errCannotUnmarshalDNSMessage    = errors.New("cannot unmarshal DNS message")
	errCannotMarshalDNSMessage      = errors.New("cannot marshal DNS message")
	errServerMisbehaving            = errors.New("server misbehaving")
	errInvalidDNSResponse           = errors.New("invalid DNS response")
	errNoAnswerFromDNSServer        = errors.New("no answer from DNS server")
	errServerTemporarilyMisbehaving = errors.New("server misbehaving")
)

func (net *Net) LookupHost(host string) (addrs []string, err error) {
	return net.LookupContextHost(context.Background(), host)
}

func isDomainName(s string) bool {
	l := len(s)
	if l == 0 || l > 254 || l == 254 && s[l-1] != '.' {
		return false
	}
	last := byte('.')
	nonNumeric := false
	partlen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		default:
			return false
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_':
			nonNumeric = true
			partlen++
		case '0' <= c && c <= '9':
			partlen++
		case c == '-':
			if last == '.' {
				return false
			}
			partlen++
			nonNumeric = true
		case c == '.':
			if last == '.' || last == '-' {
				return false
			}
			if partlen > 63 || partlen == 0 {
				return false
			}
			partlen = 0
		}
		last = c
	}
	if last == '-' || partlen > 63 {
		return false
	}
	return nonNumeric
}

func (tnet *Net) exchange(ctx context.Context, server netip.Addr, q dnsmessage.Question, timeout time.Duration) (dnsmessage.Parser, dnsmessage.Header, error) {
	id, udpReq, tcpReq, err := newRequest(q)
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errCannotMarshalDNSMessage
	}

	for _, useUDP := range []bool{true, false} {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		p, h, err := tnet.roundTrip(attempt, server, q, id, udpReq, tcpReq, useUDP)
		cancel()
		if err != nil {
			return dnsmessage.Parser{}, dnsmessage.Header{}, err
		}
		if err := p.SkipQuestion(); err != dnsmessage.ErrSectionDone {
			return dnsmessage.Parser{}, dnsmessage.Header{}, errInvalidDNSResponse
		}
		if h.Truncated {
			continue
		}
		return p, h, nil
	}
	return dnsmessage.Parser{}, dnsmessage.Header{}, errNoAnswerFromDNSServer
}

func (tnet *Net) roundTrip(ctx context.Context, server netip.Addr, q dnsmessage.Question, id uint16, udpReq, tcpReq []byte, udp bool) (dnsmessage.Parser, dnsmessage.Header, error) {
	var c net.Conn
	var err error
	addr := netip.AddrPortFrom(server, 53)
	if udp {
		c, err = tnet.DialUDPAddrPort(netip.AddrPort{}, addr)
	} else {
		c, err = tnet.DialContextTCPAddrPort(ctx, addr)
	}
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	// Each attempt owns its socket. Closing it interrupts both reads and
	// writes even when the caller cancels without a deadline.
	closeConn := sync.OnceFunc(func() { c.Close() })
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	var p dnsmessage.Parser
	var h dnsmessage.Header
	if udp {
		p, h, err = dnsPacketRoundTrip(c, id, q, udpReq)
	} else {
		p, h, err = dnsStreamRoundTrip(c, id, q, tcpReq)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return p, h, err
}

func (n *Net) lookupType(ctx context.Context, name dnsmessage.Name, qtype dnsmessage.Type) ([]netip.Addr, error) {
	q := dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}
	var lastErr error
	for range 2 {
		for _, server := range n.dnsServers {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			p, h, err := n.exchange(ctx, server, q, 5*time.Second)
			if err == nil {
				err = checkHeader(&p, h)
			}
			if err == nil {
				var ips []netip.Addr
				ips, err = readAnswers(&p, qtype)
				if err == nil {
					return ips, nil
				}
			}
			dnsErr := &net.DNSError{Err: err.Error(), Name: name.String(), Server: server.String(), IsNotFound: err == errNoSuchHost}
			if dnsErr.IsNotFound {
				return nil, dnsErr
			}
			if e, ok := err.(net.Error); ok {
				dnsErr.IsTimeout = e.Timeout()
			}
			_, opError := err.(*net.OpError)
			dnsErr.IsTemporary = opError || dnsErr.IsTimeout || err == errServerTemporarilyMisbehaving
			lastErr = dnsErr
		}
	}
	return nil, lastErr
}

func (n *Net) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	ips, err := n.lookupIPs(ctx, host, true, true)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out, nil
}

func (n *Net) lookupIPs(ctx context.Context, host string, want4, want6 bool) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if host == "" || (!n.hasV6 && !n.hasV4) {
		return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.WithZone("")}, nil
	}
	if !isDomainName(host) {
		return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}
	want4 = want4 && n.hasV4
	want6 = want6 && n.hasV6
	if !want4 && !want6 {
		return nil, errNoSuitableAddress
	}
	if len(n.dnsServers) == 0 {
		return nil, &net.DNSError{Err: "no DNS servers configured", Name: host}
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, &net.DNSError{Err: errCannotMarshalDNSMessage.Error(), Name: host}
	}

	// Query only the requested families. For dual-stack lookups, prefer IPv6
	// regardless of reply order.
	type result struct {
		ips []netip.Addr
		err error
	}
	var v4, v6 result
	var wg sync.WaitGroup
	if want4 {
		wg.Go(func() { v4.ips, v4.err = n.lookupType(ctx, name, dnsmessage.TypeA) })
	}
	if want6 {
		wg.Go(func() { v6.ips, v6.err = n.lookupType(ctx, name, dnsmessage.TypeAAAA) })
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(v4.ips)+len(v6.ips) > 0 {
		return append(v6.ips, v4.ips...), nil
	}
	if v4.err != nil {
		return nil, v4.err
	}
	return nil, v6.err
}
