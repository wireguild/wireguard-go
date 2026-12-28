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
	limit := min(t.batchSize, len(bufs))
	if limit == 0 || len(sizes) < limit || offset < 0 {
		return 0, os.ErrInvalid
	}
	for _, buf := range bufs[:limit] {
		if offset > len(buf) {
			return 0, os.ErrInvalid
		}
	}
	// Endpoint.Close wakes pending reads. Read directly from the endpoint
	// instead of copying each packet to a second queue in a notification.
	pkt := t.ep.ReadContext(context.Background())
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer t.ep.notifySenders()
	for i := range limit {
		if i > 0 {
			pkt = t.ep.Read()
			if pkt == nil {
				return i, nil
			}
		}
		dst := bufs[i][offset:]
		if len(dst) < pkt.Size() {
			pkt.DecRef()
			return i, io.ErrShortBuffer
		}
		sizes[i] = copyPacket(dst, pkt)
		pkt.DecRef()
	}
	return limit, nil
}

func copyPacket(dst []byte, pkt *stack.PacketBuffer) int {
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
	return n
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
	return t.batchSize
}
