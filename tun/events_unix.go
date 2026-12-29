//go:build linux || darwin || freebsd || openbsd

// SPDX-License-Identifier: MIT

package tun

// Close must be able to stop a listener even when the event queue is full.
func (tun *NativeTun) sendEvent(event Event) bool {
	select {
	case tun.events <- event:
		return true
	case <-tun.statusListenersShutdown:
		return false
	}
}
