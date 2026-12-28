// SPDX-License-Identifier: MIT

package main

import (
	"testing"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/device"
	"github.com/wireguild/wireguard-go/tun"
)

func TestWindowsTransport(t *testing.T) {
	for input, want := range map[string]int{"": 1, "1": 1, "8": 8, "16": 16, "32": 32, "64": 64} {
		bind, opts, err := windowsTransport(input)
		if err != nil {
			t.Fatal(input, err)
		}
		if _, fallback := bind.(*conn.StdNetBind); fallback {
			want = 1
		}
		if bind.BatchSize() != want || opts.BatchSize != want {
			t.Fatalf("%q: bind %d, Wintun %d, want %d", input, bind.BatchSize(), opts.BatchSize, want)
		}
		if opts.MTU != device.DefaultMTU || !opts.RestartOnInvalidData || opts.RequestedGUID != tun.WintunStaticRequestedGUID {
			t.Fatalf("unexpected adapter options: %+v", opts)
		}
	}
	for _, input := range []string{"0", "-1", "3", "128", "auto"} {
		if _, _, err := windowsTransport(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}
