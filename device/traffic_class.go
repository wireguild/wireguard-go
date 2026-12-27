// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"

	"github.com/wireguild/wireguard-go/conn"
)

// Optional extension. The ordinary Bind path never receives traffic metadata.
type trafficClassBind interface {
	TrafficClassMask() byte
	SendWithTrafficClass([][]byte, conn.Endpoint, []byte) error
}

// SetECNCompatibility selects RFC 6040 compatibility mode for outbound
// packets to this peer. Enable it when the remote endpoint cannot propagate
// congestion marks. It leaves inbound ECN processing and DSCP unchanged.
func (peer *Peer) SetECNCompatibility(enabled bool) {
	peer.ecnCompatibility.Store(enabled)
}

// SendsECN reports whether the local configuration copies ECN to outer
// headers for this peer. WireGuard does not negotiate remote ECN support.
func (peer *Peer) SendsECN() bool {
	b := peer.device.trafficBind
	return b != nil && b.TrafficClassMask()&3 != 0 && !peer.ecnCompatibility.Load()
}

// The caller has already checked the packet version and minimum length.
func innerTrafficClass(packet []byte) byte {
	if packet[0]>>4 == 4 {
		return packet[1]
	}
	return packet[0]<<4 | packet[1]>>4
}

// decapsulateECN applies RFC 6040 section 4.2 after authentication and
// source validation. Return false to discard a CE-marked Not-ECT packet.
func decapsulateECN(packet []byte, outer byte) bool {
	const (
		notECT = 0
		ect1   = 1
		ect0   = 2
		ce     = 3
	)
	inner := innerTrafficClass(packet) & 3
	switch {
	case outer == ce && inner == notECT:
		return false
	case outer == ce && inner != ce, outer == ect1 && inner == ect0:
		if packet[0]>>4 == 6 {
			packet[1] = packet[1]&^0x30 | outer<<4
		} else {
			// RFC 1624 incremental update. Only the low two bits of the
			// first 16-bit word changed, including for headers with options.
			old := binary.BigEndian.Uint16(packet)
			packet[1] = packet[1]&^3 | outer
			sum := uint32(^binary.BigEndian.Uint16(packet[10:])) + uint32(^old) + uint32(binary.BigEndian.Uint16(packet))
			sum = sum&0xffff + sum>>16
			binary.BigEndian.PutUint16(packet[10:], ^uint16(sum+sum>>16))
		}
	}
	return true
}
