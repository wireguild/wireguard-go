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

	"github.com/wireguild/wintun-go"
)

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
		adapter, session := nic.wt, nic.session.(wintun.Session)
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
		if session.ReadWaitEvent() != 0 || adapter.LUID() != 0 {
			t.Fatalf("cycle %d: session or adapter still active", i)
		}
		// Drain any buffered MTU update before checking for closure.
		events := nic.Events()
		for len(events) > 0 {
			<-events
		}
		select {
		case _, ok := <-events:
			if ok {
				t.Fatalf("cycle %d: unexpected pending event", i)
			}
		default:
			t.Fatalf("cycle %d: events channel still open", i)
		}
	}

	measureHandles(t, 1000, reopen)
}

// Run each control in its own process so one component cannot warm up
// another's DLLs, thread pools or other process-wide resources.
func TestWintunHandleControls(t *testing.T) {
	name := fmt.Sprintf("WGCtrl%d", os.Getpid())
	owner, err := wintun.CreateAdapter(name, WintunTunnelType, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	t.Run("Adapter", func(t *testing.T) {
		measureHandles(t, 100, func(i int) {
			a, err := wintun.OpenAdapter(name)
			if err != nil {
				t.Fatalf("cycle %d: open: %v", i, err)
			}
			if err := a.Close(); err != nil {
				t.Fatalf("cycle %d: close: %v", i, err)
			}
		})
	})
	t.Run("Session", func(t *testing.T) {
		measureHandles(t, 100, func(i int) {
			s, err := owner.StartSession(wintun.RingCapacityMin)
			if err != nil {
				t.Fatalf("cycle %d: start session: %v", i, err)
			}
			s.End()
			if s.ReadWaitEvent() != 0 {
				t.Fatalf("cycle %d: session still active", i)
			}
		})
	})
	t.Run("MTU", func(t *testing.T) {
		luid := owner.LUID()
		measureHandles(t, 100, func(int) {
			nic := &NativeTun{luid: luid, events: make(chan Event, 1)}
			nic.startMonitor()
			nic.mtuMu.Lock()
			nic.stopMonitorLocked()
			nic.mtuMu.Unlock()
			nic.monitor.Wait()
		})
	})
}

func measureHandles(t *testing.T, cycles int, cycle func(int)) {
	t.Helper()
	counts := make([]uint32, cycles)
	threads := make([]int, cycles)
	inventories := make(map[int]map[string]int)
	inventories[0] = handleInventory(t)
	for i := range counts {
		cycle(i + 1)
		counts[i] = processHandles(t)
		threads[i], _ = runtime.ThreadCreateProfile(nil)
		// Record the first stable window and later checkpoints. Keep
		// logging outside the measurement loop, even on a noisy run.
		n := i + 1
		if n >= 11 && n <= 30 || n == 50 || n%100 == 0 {
			inventories[n] = handleInventory(t)
		}
	}
	before, start, ok := handleBaseline(counts, threads)
	after := counts[len(counts)-1]
	deadline := time.Now().Add(time.Second)
	for ok && after > before+4 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		after = processHandles(t)
	}
	final := handleInventory(t)
	for i := 0; i < min(len(counts), 100); i += 10 {
		end := min(i+10, len(counts))
		t.Logf("cycles %d-%d: handles=%v Go threads=%v", i+1, end, counts[i:end], threads[i:end])
	}
	t.Logf("before first cycle: %v", inventories[0])
	for n := 1; n <= cycles; n++ {
		if inventory := inventories[n]; inventory != nil && n >= 30 {
			t.Logf("cycle %d: handles=%d Go threads=%d %v", n, counts[n-1], threads[n-1], inventory)
		}
	}
	t.Logf("final: handles=%d Go threads=%d %v", after, threads[cycles-1], final)
	if !ok {
		t.Fatal("no stable handle baseline in 30 cycles")
	}
	base := start
	for counts[base] != before {
		base++
	}
	delta := make(map[string]int)
	for name, n := range final {
		delta[name] = n
	}
	for name, n := range inventories[base+1] {
		delta[name] -= n
		if delta[name] == 0 {
			delete(delta, name)
		}
	}
	t.Logf("baseline cycle %d: handles=%d %v, final change by type=%v", base+1, before, inventories[base+1], delta)
	if after > before+4 {
		t.Fatalf("handle growth after warmup: %d -> %d", before, after)
	}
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
