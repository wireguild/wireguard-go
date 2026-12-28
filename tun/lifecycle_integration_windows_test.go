//go:build wintun_integration

// SPDX-License-Identifier: MIT

package tun

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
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
			t.Fatalf("cycle %d: opened wrong adapter", i)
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
				t.Fatalf("cycle %d: reader not running", i)
			}
			time.Sleep(time.Millisecond)
		}
		// Close itself waits for readMu, so start the timeout before Close.
		closed := make(chan error, 1)
		go func() { closed <- nic.Close() }()
		timeout := time.After(3 * time.Second)
		select {
		case err := <-closed:
			if err != nil {
				t.Fatalf("cycle %d: close: %v", i, err)
			}
		case <-timeout:
			t.Fatalf("cycle %d: close still blocked", i)
		}
		select {
		case err := <-done:
			if !errors.Is(err, os.ErrClosed) {
				t.Fatalf("cycle %d: read at shutdown: %v", i, err)
			}
		case <-timeout:
			t.Fatalf("cycle %d: reader still blocked", i)
		}
		if err := nic.Close(); err != nil {
			t.Fatalf("cycle %d: second close: %v", i, err)
		}
	}

	// Count the whole process after the reader and MTU monitor have exited.
	// Keep the samples in memory so logging cannot affect the next count.
	// Go may open several handles per OS thread on Windows. Track thread
	// counts for diagnosis only, without subtracting from measured growth.
	var counts [100]uint32
	var threads [len(counts)]int
	for i := range counts {
		reopen(i + 1)
		counts[i] = processHandles(t)
		threads[i], _ = runtime.ThreadCreateProfile(nil)
	}
	before, start, ok := handleBaseline(counts[:], threads[:])
	if !ok {
		t.Fatalf("no stable handle baseline in 30 cycles: handles=%v threads=%v", counts[:30], threads[:30])
	}
	after := counts[len(counts)-1]
	// Give transient handles up to one second to close. Never move the
	// baseline forward once the first stable window has been found.
	deadline := time.Now().Add(time.Second)
	for after > before+4 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		after = processHandles(t)
	}
	for i := 0; i < len(counts); i += 10 {
		t.Logf("cycles %d-%d: handles=%v Go threads=%v", i+1, i+10, counts[i:i+10], threads[i:i+10])
	}
	if after > before+4 {
		t.Fatalf("handle growth after warmup: %d -> %d", before, after)
	}
	t.Logf("stable window starts at cycle %d: handles=%d final=%d", start+1, before, after)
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
