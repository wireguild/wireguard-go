//go:build linux || darwin || freebsd || openbsd

// SPDX-License-Identifier: MIT

package tun

import (
	"testing"
	"time"
)

func TestEventShutdownWithFullQueue(t *testing.T) {
	dev := &NativeTun{statusListenersShutdown: make(chan struct{}), events: make(chan Event, 1)}
	if !dev.sendEvent(EventUp) {
		t.Fatal("initial event dropped")
	}
	done := make(chan bool, 1)
	go func() { done <- dev.sendEvent(EventDown) }()
	close(dev.statusListenersShutdown)
	select {
	case ok := <-done:
		if ok {
			t.Fatal("unexpected second event")
		}
	case <-time.After(time.Second):
		t.Fatal("listener blocked on shutdown")
	}
}
