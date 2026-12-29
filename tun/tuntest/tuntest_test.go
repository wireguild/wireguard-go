// SPDX-License-Identifier: MIT

package tuntest

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestPingChecksums(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("192.0.2.2")
	for _, pkt := range [][]byte{
		Ping(dst, src),
		PingWithPayload([]byte{1, 2, 3}, dst, src),
		PingWithPayload(make([]byte, DefaultMTU-28), dst, src),
	} {
		if int(binary.BigEndian.Uint16(pkt[2:])) != len(pkt) {
			t.Errorf("incorrect IPv4 length for %d bytes", len(pkt))
		}
		if checksum(pkt[:20], 0) != 0 || checksum(pkt[20:], 0) != 0 {
			t.Errorf("invalid IPv4 or ICMP checksum for %d bytes", len(pkt))
		}
	}
}
