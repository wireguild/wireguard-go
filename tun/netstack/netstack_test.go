// SPDX-License-Identifier: MIT

package netstack

import (
	"net/netip"
	"testing"

	"github.com/wireguild/wireguard-go/tun"
)

var local4 = netip.MustParseAddr("192.0.2.1")
var local6 = netip.MustParseAddr("2001:db8::1")

func testStack(t testing.TB, ips, servers []netip.Addr) (tun.Device, *Net) {
	t.Helper()
	dev, n, err := CreateNetTUN(ips, servers, 1420)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	return dev, n
}

func TestClosedStack(t *testing.T) {
	dev, n := testStack(t, []netip.Addr{local4}, nil)
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	local := netip.AddrPortFrom(local4, 0)
	if c, err := n.ListenUDPAddrPort(local); err == nil {
		c.Close()
		t.Error("UDP listener created after Close")
	}
	if c, err := n.ListenTCPAddrPort(local); err == nil {
		c.Close()
		t.Error("TCP listener created after Close")
	}
	if c, err := n.ListenPingAddr(local4); err == nil {
		c.Close()
		t.Error("ping listener created after Close")
	}
}
