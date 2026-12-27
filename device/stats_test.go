// SPDX-License-Identifier: MIT

package device

import (
	"testing"
	"time"
)

func TestPeerStats(t *testing.T) {
	var dev Device
	pk := NoisePublicKey{1}
	peer := new(Peer)
	dev.peers.keyMap = map[NoisePublicKey]*Peer{pk: peer}
	want := PeerStats{RxBytes: 1<<34 + 1, TxBytes: 1<<35 + 2, LastHandshake: time.Unix(1234567890, 123456789)}
	peer.rxBytes.Store(want.RxBytes)
	peer.txBytes.Store(want.TxBytes)
	peer.lastHandshakeNano.Store(want.LastHandshake.UnixNano())
	if got, ok := dev.PeerStats(pk); !ok || got != want {
		t.Errorf("PeerStats = (%+v, %v), want (%+v, true)", got, ok, want)
	}
	if got, ok := dev.PeerStats(NoisePublicKey{2}); ok || got != (PeerStats{}) {
		t.Errorf("unknown peer = (%+v, %v), want zero stats and false", got, ok)
	}
}

func TestPeerStatsTraffic(t *testing.T) {
	pair := genTestPair(t, false)
	dev := pair[0].dev
	pk := pair[1].dev.staticIdentity.publicKey
	if got, ok := dev.PeerStats(pk); !ok || got != (PeerStats{}) {
		t.Fatalf("new peer = (%+v, %v), want zero stats and true", got, ok)
	}

	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
	if got, ok := dev.PeerStats(pk); !ok || got.RxBytes == 0 || got.TxBytes == 0 || got.LastHandshake.IsZero() {
		t.Errorf("peer after traffic = (%+v, %v), want traffic and a completed handshake", got, ok)
	}

	dev.RemovePeer(pk)
	if got, ok := dev.PeerStats(pk); ok || got != (PeerStats{}) {
		t.Errorf("removed peer = (%+v, %v), want zero stats and false", got, ok)
	}
}
