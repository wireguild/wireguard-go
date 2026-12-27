/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type PingConn struct {
	laddr                       PingAddr
	raddr                       PingAddr
	wq                          waiter.Queue
	ep                          tcpip.Endpoint
	mu                          sync.Mutex
	readDeadline, writeDeadline time.Time
	changed                     chan struct{}
	closed                      bool
}

type PingAddr struct{ addr netip.Addr }

func (ia PingAddr) String() string {
	return ia.addr.String()
}

func (ia PingAddr) Network() string {
	if ia.addr.Is4() {
		return "ping4"
	} else if ia.addr.Is6() {
		return "ping6"
	}
	return "ping"
}

func (ia PingAddr) Addr() netip.Addr {
	return ia.addr
}

func PingAddrFromAddr(addr netip.Addr) *PingAddr {
	return &PingAddr{addr}
}

func (net *Net) DialPingAddr(laddr, raddr netip.Addr) (*PingConn, error) {
	if !laddr.IsValid() && !raddr.IsValid() {
		return nil, errors.New("ping dial: invalid address")
	}
	v6 := laddr.Is6() || raddr.Is6()
	bind := laddr.IsValid()
	if !bind {
		if v6 {
			laddr = netip.IPv6Unspecified()
		} else {
			laddr = netip.IPv4Unspecified()
		}
	}

	tn := icmp.ProtocolNumber4
	pn := ipv4.ProtocolNumber
	if v6 {
		tn = icmp.ProtocolNumber6
		pn = ipv6.ProtocolNumber
	}

	pc := &PingConn{
		laddr:   PingAddr{laddr},
		changed: make(chan struct{}),
	}

	ep, tcpipErr := net.stack.NewEndpoint(tn, pn, &pc.wq)
	if tcpipErr != nil {
		return nil, fmt.Errorf("ping socket: endpoint: %s", tcpipErr)
	}
	pc.ep = ep

	if bind {
		fa, _ := convertToFullAddr(netip.AddrPortFrom(laddr, 0))
		if tcpipErr = pc.ep.Bind(fa); tcpipErr != nil {
			ep.Close()
			return nil, fmt.Errorf("ping bind: %s", tcpipErr)
		}
	}

	if raddr.IsValid() {
		pc.raddr = PingAddr{raddr}
		fa, _ := convertToFullAddr(netip.AddrPortFrom(raddr, 0))
		if tcpipErr = pc.ep.Connect(fa); tcpipErr != nil {
			ep.Close()
			return nil, fmt.Errorf("ping connect: %s", tcpipErr)
		}
	}

	return pc, nil
}

func (net *Net) ListenPingAddr(laddr netip.Addr) (*PingConn, error) {
	return net.DialPingAddr(laddr, netip.Addr{})
}

func (net *Net) DialPing(laddr, raddr *PingAddr) (*PingConn, error) {
	var la, ra netip.Addr
	if laddr != nil {
		la = laddr.addr
	}
	if raddr != nil {
		ra = raddr.addr
	}
	return net.DialPingAddr(la, ra)
}

func (net *Net) ListenPing(laddr *PingAddr) (*PingConn, error) {
	var la netip.Addr
	if laddr != nil {
		la = laddr.addr
	}
	return net.ListenPingAddr(la)
}

func (pc *PingConn) LocalAddr() net.Addr {
	return pc.laddr
}

func (pc *PingConn) RemoteAddr() net.Addr {
	return pc.raddr
}

func (pc *PingConn) Close() error {
	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		return nil
	}
	pc.closed = true
	close(pc.changed)
	pc.mu.Unlock()
	pc.ep.Close()
	return nil
}

func (pc *PingConn) SetWriteDeadline(t time.Time) error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.closed {
		return net.ErrClosed
	}
	pc.writeDeadline = t
	return nil
}

func (pc *PingConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	pc.mu.Lock()
	closed, deadline := pc.closed, pc.writeDeadline
	pc.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	// ICMP writes are nonblocking, so only check expiry on entry.
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	var na netip.Addr
	switch v := addr.(type) {
	case PingAddr:
		na = v.addr
	case *PingAddr:
		if v == nil {
			return 0, net.InvalidAddrError("nil ping address")
		}
		na = v.addr
	case *net.IPAddr:
		if v == nil {
			return 0, net.InvalidAddrError("nil IP address")
		}
		na, _ = netip.AddrFromSlice(v.IP)
		na = na.Unmap()
	default:
		return 0, fmt.Errorf("ping write: wrong net.Addr type")
	}
	if !((na.Is4() && pc.laddr.addr.Is4()) || (na.Is6() && pc.laddr.addr.Is6())) {
		return 0, fmt.Errorf("ping write: mismatched protocols")
	}

	buf := bytes.NewReader(p)
	rfa, _ := convertToFullAddr(netip.AddrPortFrom(na, 0))

	n64, tcpipErr := pc.ep.Write(buf, tcpip.WriteOptions{
		To: &rfa,
	})
	if tcpipErr != nil {
		return int(n64), fmt.Errorf("ping write: %s", tcpipErr)
	}

	return int(n64), nil
}

func (pc *PingConn) Write(p []byte) (n int, err error) {
	return pc.WriteTo(p, &pc.raddr)
}

func (pc *PingConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	e, notify := waiter.NewChannelEntry(waiter.EventIn | waiter.EventHUp | waiter.EventErr)
	pc.wq.EventRegister(&e)
	defer pc.wq.EventUnregister(&e)
	for {
		pc.mu.Lock()
		closed, deadline, changed := pc.closed, pc.readDeadline, pc.changed
		pc.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		// Read first: an echo reply may already be queued when we register.
		w := tcpip.SliceWriter(p)
		res, err := pc.ep.Read(&w, tcpip.ReadOptions{NeedRemoteAddr: true})
		switch err.(type) {
		case nil:
			return res.Count, PingAddrFromAddr(res.RemoteAddr.Addr), nil
		case *tcpip.ErrClosedForReceive:
			return 0, nil, net.ErrClosed
		case *tcpip.ErrWouldBlock:
		default:
			return 0, nil, fmt.Errorf("ping read: %s", err)
		}
		var expiry <-chan time.Time
		if !deadline.IsZero() {
			expiry = time.After(time.Until(deadline))
		}
		select {
		case <-notify:
		case <-changed:
		case <-expiry:
		}
	}
}

func (pc *PingConn) Read(p []byte) (int, error) {
	n, _, err := pc.ReadFrom(p)
	return n, err
}

func (pc *PingConn) SetDeadline(t time.Time) error     { return pc.setReadDeadline(t, true) }
func (pc *PingConn) SetReadDeadline(t time.Time) error { return pc.setReadDeadline(t, false) }

func (pc *PingConn) setReadDeadline(t time.Time, both bool) error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.closed {
		return net.ErrClosed
	}
	if both {
		pc.writeDeadline = t
	}
	pc.readDeadline = t
	// Wake every pending reader, including when clearing a deadline.
	close(pc.changed)
	pc.changed = make(chan struct{})
	return nil
}
