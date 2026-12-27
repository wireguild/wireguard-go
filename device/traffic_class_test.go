// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"testing"
)

func ipv4TestChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func TestDecapsulateECN(t *testing.T) {
	// RFC 6040 figure 4 in numeric order (Not-ECT, ECT(1), ECT(0), CE).
	const drop = 255
	want := [4][4]byte{
		{0, 0, 0, drop},
		{1, 1, 1, 3},
		{2, 1, 2, 3},
		{3, 3, 3, 3},
	}
	for inner, row := range want {
		for outer, result := range row {
			class := byte(0xb8 | inner)
			v4 := make([]byte, 24)
			v4[0], v4[1], v4[3], v4[20] = 0x46, class, 24, 1
			binary.BigEndian.PutUint16(v4[10:], ipv4TestChecksum(v4))
			v6 := make([]byte, 40)
			v6[0], v6[1], v6[2], v6[3] = 0x60|class>>4, class<<4|0xf, 0xab, 0xcd
			for _, packet := range [][]byte{v4, v6} {
				if got := innerTrafficClass(packet); got != class {
					t.Fatalf("class %x, expected %x", got, class)
				}
				ok := decapsulateECN(packet, byte(outer))
				if ok != (result != drop) || ok && innerTrafficClass(packet) != 0xb8|result {
					t.Errorf("IPv%d inner=%d outer=%d got %x (accepted %t), expected %d", packet[0]>>4, inner, outer, innerTrafficClass(packet), ok, result)
				}
			}
			if ipv4TestChecksum(v4) != 0 {
				t.Errorf("bad checksum for %d/%d", inner, outer)
			}
			if v6[0]>>4 != 6 || binary.BigEndian.Uint32(v6)&0xfffff != 0xfabcd {
				t.Fatal("IPv6 version or flow label changed")
			}
		}
	}
}
