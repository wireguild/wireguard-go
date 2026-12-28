// SPDX-License-Identifier: MIT

package device

import (
	"testing"
	"time"
)

func TestTimerDeleteAndRearm(t *testing.T) {
	fired := make(chan struct{}, 1)
	timer := new(Peer).NewTimer(func(*Peer) { fired <- struct{}{} })
	defer timer.DelSync()
	timer.Mod(time.Hour)
	if !timer.IsPending() {
		t.Fatal("timer not armed")
	}
	timer.Del()
	timer.Del()
	if timer.IsPending() {
		t.Fatal("timer still armed after delete")
	}
	timer.Mod(0)
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("rearmed timer did not fire")
	}
	if timer.IsPending() {
		t.Fatal("expired timer still pending")
	}
}

func newDataTimerPeer(tb testing.TB) *Peer {
	peer := &Peer{device: new(Device)}
	peer.device.state.state.Store(uint32(deviceStateUp))
	peer.isRunning.Store(true)
	peer.timersInit()
	tb.Cleanup(peer.timersStop)
	return peer
}

func TestPeerDataTimers(t *testing.T) {
	peer := newDataTimerPeer(t)
	for range 2 {
		peer.timersAnyAuthenticatedPacketSent()
		peer.timersDataSent()
		if !peer.timers.newHandshake.IsPending() || peer.timers.sendKeepalive.IsPending() {
			t.Fatal("only the handshake timer should be pending after sending")
		}
		peer.timersAnyAuthenticatedPacketReceived()
		peer.timersDataReceived()
		if peer.timers.newHandshake.IsPending() || !peer.timers.sendKeepalive.IsPending() {
			t.Fatal("only the keepalive timer should be pending after receiving")
		}
	}
}

func BenchmarkPeerDataTimers(b *testing.B) {
	peer := newDataTimerPeer(b)
	send := func() {
		peer.timersAnyAuthenticatedPacketSent()
		peer.timersDataSent()
	}
	receive := func() {
		peer.timersAnyAuthenticatedPacketReceived()
		peer.timersDataReceived()
	}
	b.Run("Send", func(b *testing.B) {
		for b.Loop() {
			send()
		}
	})
	b.Run("Alternating", func(b *testing.B) {
		for b.Loop() {
			send()
			receive()
		}
	})
	b.Run("Duplex", func(b *testing.B) {
		done := make(chan struct{})
		go func() {
			for range b.N {
				send()
			}
			close(done)
		}()
		for range b.N {
			receive()
		}
		<-done
	})
}
