//go:build darwin || freebsd || openbsd

// SPDX-License-Identifier: MIT

package tun

import (
	"io"
	"testing"
)

func TestShortPacketBuffer(t *testing.T) {
	dev := new(NativeTun)
	for _, offset := range []int{0, 4, 10} {
		t.Run("read", func(t *testing.T) {
			if n, err := dev.Read([][]byte{make([]byte, 4)}, make([]int, 1), offset); n != 0 || err != io.ErrShortBuffer {
				t.Fatalf("offset %d: %d, %v", offset, n, err)
			}
		})
		t.Run("write", func(t *testing.T) {
			if n, err := dev.Write([][]byte{make([]byte, 4)}, offset); n != 0 || err != io.ErrShortBuffer {
				t.Fatalf("offset %d: %d, %v", offset, n, err)
			}
		})
	}
}
