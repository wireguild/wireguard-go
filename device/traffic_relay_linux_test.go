//go:build !android

// SPDX-License-Identifier: MIT

package device

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun/tuntest"
	"golang.org/x/sys/unix"
)

// TestTrafficClassRelay marks an encrypted packet as congested between two
// devices. The receiver should import CE but keep the original inner DSCP.
func TestTrafficClassRelay(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		copyDSCP, compatibility bool
		wantOuter               byte
	}{
		{"default", false, false, 2},
		{"copy DSCP", true, false, 0xba},
		{"legacy", false, true, 0},
		{"legacy with DSCP", true, true, 0xb8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binds := [2]conn.Bind{conn.NewDefaultBind(), conn.NewDefaultBind()}
			if tc.copyDSCP {
				cfg := conn.DefaultTrafficClassConfig()
				cfg.CopyDSCP = true
				b, err := conn.NewStdNetBindWithTrafficClass(cfg)
				if err != nil {
					t.Fatal(err)
				}
				binds[1] = b
			}
			testTrafficClassRelay(t, binds, tc.compatibility, tc.wantOuter)
		})
	}
}

func testTrafficClassRelay(t *testing.T, binds [2]conn.Bind, compatibility bool, wantOuter byte) {
	pair := genTestPairWithBinds(t, binds)
	pair.Send(t, Ping, nil) // Complete the handshake before redirecting data.
	src, dst := pair[1], pair[0]
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	raw, err := relay.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
		if sockErr == nil {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 3)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	ep, err := binds[1].ParseEndpoint(relay.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer := src.dev.LookupPeer(dst.dev.staticIdentity.publicKey)
	peer.SetEndpointFromPacket(ep)
	peer.SetECNCompatibility(compatibility)
	if peer.SendsECN() == compatibility {
		t.Fatalf("unexpected ECN mode for compatibility=%t", compatibility)
	}

	ping := func(tos byte) []byte {
		p := tuntest.Ping(dst.ip, src.ip)
		p[1] = tos
		clear(p[10:12])
		binary.BigEndian.PutUint16(p[10:], ipv4TestChecksum(p[:20]))
		return p
	}
	const sent = 0xba // EF with ECT(0)
	src.tun.Outbound <- ping(sent)
	if err := relay.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf, oob := make([]byte, 2048), make([]byte, 128)
	n, nn, _, _, err := relay.ReadMsgUDP(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	hdr, data, _, err := unix.ParseOneSocketControlMessage(oob[:nn])
	if err != nil || hdr.Level != unix.IPPROTO_IP || hdr.Type != unix.IP_TOS || len(data) == 0 || data[0] != wantOuter {
		t.Fatalf("expected outer TOS %#x, got header %+v, data %x, error %v", wantOuter, hdr, data, err)
	}
	if _, err := relay.WriteToUDP(buf[:n], &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(dst.dev.ListenPort())}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-dst.tun.Inbound:
		if want := ping(sent | 3); !bytes.Equal(got, want) {
			t.Fatalf("received %x, want %x", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("marked packet did not arrive")
	}
}
