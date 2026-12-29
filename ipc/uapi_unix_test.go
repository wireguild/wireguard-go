//go:build linux || darwin || freebsd || openbsd

// SPDX-License-Identifier: MIT

package ipc

import (
	"net"
	"os"
	"testing"
	"time"
)

func testListener(t *testing.T) net.Listener {
	t.Helper()
	old := socketDirectory
	socketDirectory = t.TempDir()
	t.Cleanup(func() { socketDirectory = old })
	file, err := UAPIOpen("wg")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	l, err := UAPIListen("wg", file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestAcceptAfterClose(t *testing.T) {
	l := testListener(t)
	l.Close()
	done := make(chan error, 3)
	for range 3 {
		go func() { _, err := l.Accept(); done <- err }()
	}
	for range 3 {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("accepted after Close")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Accept blocked after Close")
		}
	}
}

func TestSocketRemoval(t *testing.T) {
	l := testListener(t)
	if err := os.Remove(sockPath("wg")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := l.Accept(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted after removal")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept blocked after socket removal")
	}
}
