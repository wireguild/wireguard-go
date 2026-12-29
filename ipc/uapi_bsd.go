//go:build darwin || freebsd || openbsd

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package ipc

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func watchSocket(path string) (watch func() error, cancel func() error, err error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, nil, err
	}
	dir, err := os.Open(socketDirectory)
	if err != nil {
		unix.Close(kq)
		return nil, nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		dir.Close()
		unix.Close(kq)
		return nil, nil, err
	}
	// Register before checking the path to avoid missing a deletion.
	changes := []unix.Kevent_t{
		{Filter: unix.EVFILT_VNODE, Flags: unix.EV_ADD | unix.EV_CLEAR, Fflags: unix.NOTE_WRITE},
		{Filter: unix.EVFILT_READ, Flags: unix.EV_ADD},
	}
	// Ident can be either 32 or 64 bits.
	*(*uintptr)(unsafe.Pointer(&changes[0].Ident)) = dir.Fd()
	*(*uintptr)(unsafe.Pointer(&changes[1].Ident)) = r.Fd()
	if _, err := unix.Kevent(kq, changes, nil, nil); err != nil {
		w.Close()
		r.Close()
		dir.Close()
		unix.Close(kq)
		return nil, nil, err
	}
	watch = func() error {
		defer unix.Close(kq)
		defer dir.Close()
		defer r.Close()
		events := make([]unix.Kevent_t, 1)
		for {
			if _, err := os.Lstat(path); err != nil {
				return err
			}
			n, err := unix.Kevent(kq, nil, events, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			if n == 0 {
				return errors.New("kqueue returned empty")
			}
			if events[0].Filter == unix.EVFILT_READ {
				return nil
			}
		}
	}
	return watch, w.Close, nil
}
