//go:build wintun_integration

// SPDX-License-Identifier: MIT

package conn

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// ConfigureTestBuffers sizes the IPv4 loopback socket for an integration
// benchmark. Call immediately after Open, before starting receive workers.
// Return Winsock's actual buffer sizes, which can differ from the request.
func ConfigureTestBuffers(bind Bind, size int) (receive, send int, err error) {
	if size <= 0 || size > 1<<31-1 {
		return 0, 0, fmt.Errorf("invalid socket buffer size %d", size)
	}
	configure := func(sock windows.Handle) error {
		if err := windows.SetsockoptInt(sock, windows.SOL_SOCKET, windows.SO_RCVBUF, size); err != nil {
			return fmt.Errorf("SO_RCVBUF: %w", err)
		}
		if err := windows.SetsockoptInt(sock, windows.SOL_SOCKET, windows.SO_SNDBUF, size); err != nil {
			return fmt.Errorf("SO_SNDBUF: %w", err)
		}
		receive = socketBufferBytes(sock, windows.SO_RCVBUF)
		send = socketBufferBytes(sock, windows.SO_SNDBUF)
		if receive < 0 || send < 0 {
			return fmt.Errorf("cannot query socket buffers: receive=%d send=%d", receive, send)
		}
		return nil
	}
	switch b := bind.(type) {
	case *WinRingBind:
		b.mu.Lock()
		defer b.mu.Unlock()
		if !b.isOpen.Load() {
			return 0, 0, net.ErrClosed
		}
		if err = configure(b.v4.sock); err == nil {
			b.v4.receiveBufferBytes, b.v4.sendBufferBytes = receive, send
		}
	case *StdNetBind:
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.ipv4 == nil {
			return 0, 0, net.ErrClosed
		}
		raw, e := b.ipv4.SyscallConn()
		if e != nil {
			return 0, 0, e
		}
		if e := raw.Control(func(fd uintptr) { err = configure(windows.Handle(fd)) }); e != nil {
			return 0, 0, e
		}
	default:
		return 0, 0, fmt.Errorf("unsupported test bind %T", bind)
	}
	return receive, send, err
}
