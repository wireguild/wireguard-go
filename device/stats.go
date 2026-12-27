/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import "time"

// PeerStats holds the same per-peer counters and handshake time as the UAPI.
type PeerStats struct {
	RxBytes uint64 // Bytes received from the peer.
	TxBytes uint64 // Bytes sent to the peer.

	// LastHandshake is the time of the last completed handshake.
	// It is the zero time if no handshake has completed.
	LastHandshake time.Time
}

// PeerStats returns statistics for the peer with public key pk.
// If the peer is unknown, it returns the zero value and false.
// Each field is read atomically and may reflect a slightly different instant.
func (device *Device) PeerStats(pk NoisePublicKey) (PeerStats, bool) {
	peer := device.LookupPeer(pk)
	if peer == nil {
		return PeerStats{}, false
	}

	stats := PeerStats{
		RxBytes: peer.rxBytes.Load(),
		TxBytes: peer.txBytes.Load(),
	}
	if nano := peer.lastHandshakeNano.Load(); nano != 0 {
		stats.LastHandshake = time.Unix(0, nano)
	}
	return stats, true
}
