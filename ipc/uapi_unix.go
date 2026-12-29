//go:build linux || darwin || freebsd || openbsd

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	IpcErrorIO        = -int64(unix.EIO)
	IpcErrorProtocol  = -int64(unix.EPROTO)
	IpcErrorInvalid   = -int64(unix.EINVAL)
	IpcErrorPortInUse = -int64(unix.EADDRINUSE)
	IpcErrorUnknown   = -55 // ENOANO
)

// socketDirectory is variable because it is modified by a linker
// flag in wireguard-android.
var socketDirectory = "/var/run/wireguard"

func sockPath(iface string) string {
	return fmt.Sprintf("%s/%s.sock", socketDirectory, iface)
}

func UAPIOpen(name string) (*os.File, error) {
	if err := os.MkdirAll(socketDirectory, 0o755); err != nil {
		return nil, err
	}

	socketPath := sockPath(name)
	addr, err := net.ResolveUnixAddr("unix", socketPath)
	if err != nil {
		return nil, err
	}

	oldUmask := unix.Umask(0o077)
	defer unix.Umask(oldUmask)

	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		// Test socket, if not in use clean up and try again.
		if c, err := net.Dial("unix", socketPath); err == nil {
			c.Close()
			return nil, errors.New("unix socket in use")
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, err
		}
		listener, err = net.ListenUnix("unix", addr)
		if err != nil {
			return nil, err
		}
	}
	defer listener.Close()
	file, err := listener.File()
	if err == nil {
		listener.SetUnlinkOnClose(false)
	}
	return file, err
}

type UAPIListener struct {
	listener net.Listener
	cancel   func() error
	once     sync.Once
	watchErr chan error
}

func (l *UAPIListener) Accept() (net.Conn, error) {
	c, err := l.listener.Accept()
	if err != nil {
		select {
		case err = <-l.watchErr:
		default:
		}
	}
	return c, err
}

func (l *UAPIListener) Addr() net.Addr { return l.listener.Addr() }

func (l *UAPIListener) Close() error {
	err := error(net.ErrClosed)
	l.once.Do(func() {
		err = errors.Join(l.listener.Close(), l.cancel())
	})
	return err
}

func UAPIListen(name string, file *os.File) (net.Listener, error) {
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	watch, cancel, err := watchSocket(sockPath(name))
	if err != nil {
		listener.Close()
		return nil, err
	}
	if unixListener, ok := listener.(*net.UnixListener); ok {
		unixListener.SetUnlinkOnClose(true)
	}
	l := &UAPIListener{listener: listener, cancel: cancel, watchErr: make(chan error, 1)}
	go func() {
		// Closing the listener wakes all pending Accept calls.
		if err := watch(); err != nil {
			l.watchErr <- err
			l.Close()
		}
	}()
	return l, nil
}
