/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"io"
	"os"
	"syscall"

	"github.com/wireguild/wireguard-go/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func (t *netTun) Name() (string, error) {
	return "go", nil
}

func (t *netTun) File() *os.File {
	return nil
}

func (t *netTun) Events() <-chan tun.Event {
	return t.events
}

func (t *netTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset > len(bufs[0]) {
		return 0, os.ErrInvalid
	}
	// Endpoint.Close wakes pending reads. Read directly from the endpoint
	// instead of copying each packet to a second queue in a notification.
	pkt := t.ep.ReadContext(context.Background())
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	dst := bufs[0][offset:]
	if len(dst) < pkt.Size() {
		return 0, io.ErrShortBuffer
	}
	views, skip := pkt.AsViewList()
	n := 0
	for v := views.Front(); v != nil; v = v.Next() {
		if skip >= v.Size() {
			skip -= v.Size()
			continue
		}
		n += copy(dst[n:], v.AsSlice()[skip:])
		skip = 0
	}
	sizes[0] = n
	return 1, nil
}

func (t *netTun) Write(bufs [][]byte, offset int) (int, error) {
	if t.closed.Load() {
		return 0, os.ErrClosed
	}
	for i, b := range bufs {
		if offset < 0 || offset > len(b) {
			return i, os.ErrInvalid
		}
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch packet[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			return i, syscall.EAFNOSUPPORT
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		t.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

func (t *netTun) Close() error {
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		t.ep.Close()
		t.stack.RemoveNIC(1)
		t.stack.Destroy()
		close(t.events)
	})
	return nil
}

func (t *netTun) MTU() (int, error) {
	return t.mtu, nil
}

func (t *netTun) BatchSize() int {
	return 1
}
