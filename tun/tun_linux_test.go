// SPDX-License-Identifier: MIT

package tun

import (
	"os"
	"testing"
)

func TestWritePacketCount(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "packets")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, gro := range []bool{false, true} {
		dev := &NativeTun{tunFile: f, vnetHdr: gro, udpGSO: gro, tcpGROTable: newTCPGROTable(), udpGROTable: newUDPGROTable()}
		packets := [][]byte{udp4PacketMutateIPFields(ip4PortA, ip4PortB, 100, nil), udp4PacketMutateIPFields(ip4PortA, ip4PortB, 50, nil)}
		if n, err := dev.Write(packets, offset); n != 2 || err != nil {
			t.Errorf("GRO %v: got %d packets, %v", gro, n, err)
		}
	}
}
