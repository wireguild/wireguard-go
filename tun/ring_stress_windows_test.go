//go:build wintun_integration

// SPDX-License-Identifier: MIT

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/wintun-go"
	"golang.org/x/sys/windows"
)

// Exercise Windows UDP -> WintunReceivePacket without a tunnel peer. Saturating
// the receive ring can lose datagrams. Recovery cases require delivery after replacement.
func TestWintunRingStress(t *testing.T) {
	t.Run("recovery", testWintunRingRecovery)
	t.Run("small-packets-recovery", func(t *testing.T) {
		stressWintunRing(t, nil)
	})
	t.Run("saturation-with-restart", func(t *testing.T) {
		stressWintunRing(t, &WintunOptions{MTU: 1420, RestartOnInvalidData: true})
	})
	for _, capacity := range []uint32{wintun.RingCapacityMin, 8 << 20} {
		for _, batch := range []int{1, 64} {
			t.Run(fmt.Sprintf("ring=%d/batch=%d", capacity, batch), func(t *testing.T) {
				stressWintunRing(t, &WintunOptions{MTU: 1420, RingCapacity: capacity, BatchSize: batch})
			})
		}
	}
}

var ringAdapterID atomic.Uint32

// A nil options pointer exercises the public CreateTUN defaults.
func openRingAdapter(t *testing.T, opts *WintunOptions) (*NativeTun, func()) {
	name := fmt.Sprintf("WGRing%d-%d", os.Getpid(), ringAdapterID.Add(1))
	var nic *NativeTun
	var err error
	if opts == nil {
		var dev Device
		dev, err = CreateTUN(name, 1420)
		if err == nil {
			nic = dev.(*NativeTun)
		}
	} else {
		nic, err = CreateTUNWithOptions(name, *opts)
	}
	if err != nil {
		t.Fatal(err)
	}
	// Close once, including on setup failure. Calling Close again after
	// a shutdown timeout would block on the same sync.Once.
	closing := false
	closeAdapter := func() {
		if closing {
			return
		}
		closing = true
		closed := make(chan error, 1)
		go func() { closed <- nic.Close() }()
		select {
		case err := <-closed:
			if err != nil {
				t.Errorf("close Wintun: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Wintun close blocked")
		}
	}
	t.Cleanup(closeAdapter)
	return nic, closeAdapter
}

func configureRingAdapter(t *testing.T, nic *NativeTun) {
	const setup = `
$ErrorActionPreference = 'Stop'
$alias = $env:WIREGUILD_TEST_ADAPTER
while (!(Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    Start-Sleep -Milliseconds 100
}
New-NetIPAddress -InterfaceAlias $alias -IPAddress 192.0.2.5 -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
while ((Get-NetIPAddress -InterfaceAlias $alias -IPAddress 192.0.2.5).AddressState -ne 'Preferred') {
    Start-Sleep -Milliseconds 100
}`
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", setup)
	cmd.Env = append(os.Environ(), "WIREGUILD_TEST_ADAPTER="+nic.name)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configure Wintun: %v: %s", err, out)
	}
}

func ringEndpoints() (*net.UDPAddr, *net.UDPAddr) {
	src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 5)}
	dst := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 6), Port: 42042}
	return src, dst
}

func isRingUDP(p []byte, src, dst *net.UDPAddr) bool {
	return len(p) >= 28 && p[0] == 0x45 && p[9] == 17 &&
		bytes.Equal(p[12:16], src.IP.To4()) && bytes.Equal(p[16:20], dst.IP.To4()) &&
		int(binary.BigEndian.Uint16(p[22:24])) == dst.Port
}

type ringFaultOnce struct {
	wintunSession
	injected  bool
	remaining int
}

func (s *ringFaultOnce) ReceivePacket() ([]byte, error) {
	if s.remaining > 0 {
		p, err := s.wintunSession.ReceivePacket()
		if err == nil {
			s.remaining--
		}
		return p, err
	}
	if !s.injected {
		s.injected = true
		return nil, windows.ERROR_INVALID_DATA
	}
	return s.wintunSession.ReceivePacket()
}

func testWintunRingRecovery(t *testing.T) {
	nic, _ := openRingAdapter(t, &WintunOptions{MTU: 1420, RestartOnInvalidData: true})
	configureRingAdapter(t, nic)
	luid := nic.LUID()
	old := &ringFaultOnce{wintunSession: nic.session}
	nic.session = old
	src, dst := ringEndpoints()
	const marker = "Wintun replacement ring UDP probe"
	done := make(chan error, 1)
	go func() {
		bufs := [][]byte{make([]byte, wintun.PacketSizeMax)}
		sizes := []int{0}
		for {
			_, err := nic.Read(bufs, sizes, 0)
			if err != nil {
				done <- err
				return
			}
			p := bufs[0][:sizes[0]]
			if isRingUDP(p, src, dst) && string(p[28:]) == marker {
				done <- nil
				return
			}
		}
	}()

	// Keep the existing address. The new ring must work without reconfiguring
	// the adapter. Allow Windows a short interval to restore the route.
	timeout := time.After(5 * time.Second)
	for nic.Stats().SessionRestarts == 0 {
		select {
		case err := <-done:
			t.Fatalf("read before probe: %v", err)
		case <-timeout:
			t.Fatalf("session replacement timed out: %+v", nic.Stats())
		case <-time.After(10 * time.Millisecond):
		}
	}
	deadline := time.Now().Add(5 * time.Second)
probe:
	for {
		c, err := net.DialUDP("udp4", src, dst)
		if err == nil {
			if err = c.SetWriteDeadline(deadline); err == nil {
				_, err = c.Write([]byte(marker))
			}
			c.Close()
		}
		select {
		case readErr := <-done:
			if readErr != nil {
				t.Fatal(readErr)
			}
			break probe
		case <-time.After(100 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatalf("no probe on replacement ring, last send error: %v", err)
			}
		}
	}
	stats := nic.Stats()
	if !old.injected || nic.session == old || stats.InvalidReads != 1 || stats.SessionRestarts != 1 {
		t.Fatalf("expected one replacement: %+v", stats)
	}
	if luid == 0 || nic.LUID() != luid || nic.wt.LUID() != luid {
		t.Fatalf("adapter LUID changed: %d -> %d", luid, nic.wt.LUID())
	}
	t.Logf("received UDP probe after replacement: LUID=%d stats=%+v", luid, stats)
}

func stressWintunRing(t *testing.T, opts *WintunOptions) {
	inject := opts == nil
	nic, closeAdapter := openRingAdapter(t, opts)
	configureRingAdapter(t, nic)
	src, dst := ringEndpoints()
	var fault *ringFaultOnce
	if inject {
		fault = &ringFaultOnce{wintunSession: nic.session, remaining: 4096}
		nic.session = fault
	}
	var writers [4]*net.UDPConn
	for i := range writers {
		c, err := net.DialUDP("udp4", src, dst)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := c.Close(); err != nil {
				t.Errorf("close UDP: %v", err)
			}
		})
		writers[i] = c
	}

	type counts struct {
		packets, other, batches, full, afterRestart int
		err                                         error
	}
	done := make(chan counts, 1)
	go func() {
		var r counts
		bufs := make([][]byte, nic.BatchSize())
		sizes := make([]int, len(bufs))
		for i := range bufs {
			bufs[i] = make([]byte, wintun.PacketSizeMax)
		}
		for {
			n, err := nic.Read(bufs, sizes, 0)
			restarted := (inject || opts.RestartOnInvalidData) && nic.Stats().SessionRestarts > 0
			if n > 0 {
				r.batches++
				if n == len(bufs) {
					r.full++
				}
			}
			for i := range n {
				p := bufs[i][:sizes[i]]
				// Exclude unrelated traffic such as IPv6 discovery.
				if isRingUDP(p, src, dst) {
					r.packets++
					if restarted {
						r.afterRestart++
					}
				} else {
					r.other++
				}
			}
			if err != nil {
				if !errors.Is(err, os.ErrClosed) || !nic.closed.Load() {
					r.err = err
				}
				done <- r
				return
			}
		}
	}()

	type result struct {
		sent int
		err  error
	}
	sends := make(chan result, len(writers))
	stop := time.Now().Add(5 * time.Second)
	for _, c := range writers {
		go func() {
			var w result
			defer func() { sends <- w }()
			if w.err = c.SetWriteDeadline(stop.Add(time.Second)); w.err != nil {
				return
			}
			var payload [1300]byte
			for time.Now().Before(stop) {
				size := len(payload)
				if inject || w.sent%2 == 0 {
					size = 64
				}
				n, err := c.Write(payload[:size])
				if err != nil || n != size {
					w.err = fmt.Errorf("UDP write %d/%d: %v", n, size, err)
					return
				}
				w.sent++
			}
		}()
	}
	var sent int
	for range writers {
		w := <-sends
		sent += w.sent
		if w.err != nil {
			t.Error(w.err)
		}
	}
	// Drain queued datagrams, then wake the reader even if the last was lost.
	time.Sleep(500 * time.Millisecond)
	closeAdapter()
	select {
	case r := <-done:
		t.Logf("sent=%d received=%d missing=%d other=%d batches=%d full=%d afterRestart=%d stats=%+v",
			sent, r.packets, sent-r.packets, r.other, r.batches, r.full, r.afterRestart, nic.Stats())
		if r.err != nil {
			t.Fatalf("Wintun read: %v", r.err)
		}
		if r.packets == 0 || r.packets > sent {
			t.Fatalf("unexpected UDP count %d for %d writes", r.packets, sent)
		}
		if !inject && nic.Stats().InvalidReads != 0 {
			t.Errorf("unexpected native receive error: %+v", nic.Stats())
		}
		if inject && (!fault.injected || nic.Stats().InvalidReads != 1 || nic.Stats().SessionRestarts != 1) {
			t.Fatalf("injected=%t stats=%+v", fault.injected, nic.Stats())
		}
		if nic.Stats().SessionRestarts > 0 && r.afterRestart == 0 {
			t.Fatal("no UDP traffic after session restart")
		}
	case <-time.After(time.Second):
		t.Fatal("reader still running after close")
	}
}
