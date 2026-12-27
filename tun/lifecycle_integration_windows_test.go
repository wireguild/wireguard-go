//go:build wintun_integration

// SPDX-License-Identifier: MIT

package tun

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"github.com/wireguild/wintun-go"
	"golang.org/x/sys/windows"
)

func processHandles(t *testing.T) uint32 {
	t.Helper()
	var n uint32
	get := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
	if ok, _, err := get.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n))); ok == 0 {
		t.Fatal(err)
	}
	return n
}

func TestWintunReopenAndShutdown(t *testing.T) {
	name := fmt.Sprintf("WGOpen%d", os.Getpid())
	owner, err := wintun.CreateAdapter(name, WintunTunnelType, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	reopen := func(i int) {
		t.Helper()
		nic, err := OpenTUN(name, WintunOptions{RingCapacity: wintun.RingCapacityMin, BatchSize: 8})
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		if nic.LUID() == 0 || nic.LUID() != owner.LUID() {
			nic.Close()
			t.Fatal("opened wrong adapter")
		}
		done := make(chan error, 1)
		go func() {
			bufs := [][]byte{make([]byte, 65535)}
			for {
				if _, err := nic.Read(bufs, []int{0}, 0); err != nil {
					done <- err
					return
				}
			}
		}()
		deadline := time.Now().Add(5 * time.Second)
		for nic.readMu.TryLock() {
			nic.readMu.Unlock()
			if time.Now().After(deadline) {
				nic.Close()
				t.Fatal("reader not running")
			}
			time.Sleep(time.Millisecond)
		}
		if err := nic.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, os.ErrClosed) {
				t.Fatalf("read at shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("reader still blocked")
		}
		if err := nic.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Count the whole process after the reader and MTU monitor have exited.
	// Keep the samples in memory so logging cannot affect the next count.
	var counts [10]uint32
	for i := range counts {
		reopen(i)
		counts[i] = processHandles(t)
	}
	before, after := counts[1], counts[len(counts)-1]
	// Keep the original allowance after two warmup cycles. Give transient
	// process handles up to one second to close without opening new sessions.
	deadline := time.Now().Add(time.Second)
	for after > before+4 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		after = processHandles(t)
	}
	if after > before+4 {
		// Record a second window to distinguish a plateau from continued
		// growth. A failure in the first window still fails the test.
		var extra [8]uint32
		for i := range extra {
			reopen(len(counts) + i)
			extra[i] = processHandles(t)
		}
		t.Fatalf("handle growth after warmup: %d -> %d, counts=%v, additional cycles=%v", before, after, counts, extra)
	}
	t.Logf("process handles after each close: %v, final=%d", counts, after)
}

func TestWintunWindowsMTU(t *testing.T) {
	name := fmt.Sprintf("WGMTU%d", os.Getpid())
	nic, err := CreateTUNWithOptions(name, WintunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer nic.Close()
	for _, mtu := range []int{1360, 1320} {
		out, err := exec.CommandContext(t.Context(), "netsh", "interface", "ipv4", "set", "subinterface", name, fmt.Sprintf("mtu=%d", mtu), "store=active").CombinedOutput()
		if err != nil {
			t.Fatalf("set MTU: %v: %s", err, out)
		}
		deadline := time.After(8 * time.Second)
		for {
			select {
			case ev := <-nic.Events():
				got, err := nic.MTU()
				if err != nil {
					t.Fatal(err)
				}
				if ev&EventMTUUpdate != 0 && got == mtu {
					goto changed
				}
			case <-deadline:
				got, _ := nic.MTU()
				t.Fatalf("no MTU event for %d, got %d", mtu, got)
			}
		}
	changed:
	}
}
