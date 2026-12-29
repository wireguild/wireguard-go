/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package ipc

import (
	"os"

	"github.com/wireguild/wireguard-go/rwcancel"
	"golang.org/x/sys/unix"
)

func watchSocket(path string) (watch func() error, cancel func() error, err error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return nil, nil, err
	}
	if _, err := unix.InotifyAddWatch(fd, path, unix.IN_ATTRIB|unix.IN_DELETE_SELF); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	rw, err := rwcancel.NewRWCancel(fd)
	if err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	watch = func() error {
		defer unix.Close(fd)
		defer rw.Close()
		var buf [4096]byte
		for {
			if _, err := os.Lstat(path); err != nil {
				return err
			}
			if _, err := rw.Read(buf[:]); err != nil {
				return err
			}
		}
	}
	return watch, rw.Cancel, nil
}
