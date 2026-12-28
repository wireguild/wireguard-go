//go:build wintun_integration

// SPDX-License-Identifier: MIT

package tun

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/wintun-go"
	"golang.org/x/sys/windows"
)

func TestWintunSessionHandoff(t *testing.T) {
	owner, err := wintun.CreateAdapter(fmt.Sprintf("WGHandoff%d", os.Getpid()), WintunTunnelType, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	first, err := owner.StartSession(wintun.RingCapacityMin)
	if err != nil {
		t.Fatal(err)
	}
	defer first.End()
	attempts := 0
	next, err := startWintunSession(func(capacity uint32) (wintun.Session, error) {
		attempts++
		session, err := owner.StartSession(capacity)
		// Hold the original registration across the first real DLL call.
		// Release it before the retry without depending on scheduler timing.
		if attempts == 1 {
			first.End()
		}
		return session, err
	}, wintun.RingCapacityMin)
	if err != nil {
		t.Fatalf("handoff after %d attempts: %v", attempts, err)
	}
	defer next.End()
	if attempts < 2 || first.ReadWaitEvent() != 0 || next.ReadWaitEvent() == 0 {
		t.Fatalf("unexpected session state after %d registration attempts", attempts)
	}
}

func TestWintunReopenAndShutdown(t *testing.T) {
	// Keep adapter opens on the same OS thread. The first open on each
	// thread can allocate an extra Thread/Event pair for its lifetime.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name := fmt.Sprintf("WGOpen%d", os.Getpid())
	owner, err := wintun.CreateAdapter(name, WintunTunnelType, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	buf := make([]byte, 65535)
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
		closeWithReader(t, nic, i, buf)
		if session.ReadWaitEvent() != 0 || adapter.LUID() != 0 {
			t.Fatalf("cycle %d: session or adapter still active", i)
		}
	}

	measureHandles(t, 1000, reopen)
}

// Match the blocking Windows wait, goroutine scheduling and shutdown of
// the real reopen test without opening an adapter or starting a session.
func TestWintunReaderControl(t *testing.T) {
	buf := make([]byte, 65535)
	measureHandles(t, 1000, func(i int) {
		event, err := windows.CreateEvent(nil, 0, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		session := new(stubSession)
		nic := &NativeTun{batchSize: 8, session: session, readWait: event, events: make(chan Event, 1)}
		closeWithReader(t, nic, i, buf)
		if err := windows.CloseHandle(event); err != nil {
			t.Fatalf("cycle %d: close event: %v", i, err)
		}
		if session.ends != 1 {
			t.Fatalf("cycle %d: ended session %d times", i, session.ends)
		}
	})
}

// The reader exits before the next cycle. Reuse its scratch buffer so
// the harness does not allocate 64 MiB during the handle measurement.
func closeWithReader(t *testing.T, nic *NativeTun, i int, buf []byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		bufs := [][]byte{buf}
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
		measureHandles(t, 1000, func(i int) {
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
		var attempts int
		start := func(capacity uint32) (wintun.Session, error) {
			attempts++
			return owner.StartSession(capacity)
		}
		measureHandles(t, 1000, func(i int) {
			s, err := startWintunSession(start, wintun.RingCapacityMin)
			if err != nil {
				t.Fatalf("cycle %d: start session: %v", i, err)
			}
			s.End()
			if s.ReadWaitEvent() != 0 {
				t.Fatalf("cycle %d: session still active", i)
			}
		})
		t.Logf("1000 sessions, %d registration retries", attempts-1000)
	})
	t.Run("MTU", func(t *testing.T) {
		luid := owner.LUID()
		measureHandles(t, 1000, func(int) {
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
	// Start the blocking workers before sampling. The Windows Go runtime
	// keeps timer, event and completion handles for every new OS thread.
	var ready, done sync.WaitGroup
	release := make(chan struct{})
	ready.Add(6)
	for range 6 {
		done.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			ready.Done()
			<-release
		})
	}
	ready.Wait()
	close(release)
	done.Wait()
	counts := make([]uint32, cycles)
	threads := make([]int, cycles)
	inventories := make(map[int]map[string]int)
	inventories[0] = handleInventory(t)
	for i := range counts {
		cycle(i + 1)
		// Let asynchronous adapter cleanup finish before sampling the
		// calibration window. Maintain full speed for the stress loop.
		if i < 30 {
			time.Sleep(10 * time.Millisecond)
		}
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
	finalThreads, _ := runtime.ThreadCreateProfile(nil)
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
	t.Logf("final: handles=%d Go threads=%d %v", after, finalThreads, final)
	if !ok {
		t.Fatal("no stable handle baseline in 30 cycles")
	}
	base := start
	for counts[base] != before {
		base++
	}
	// GetProcessHandleCount and the type inventory are separate snapshots.
	// Report both totals so transient activity cannot masquerade as a leak
	// of a particular type when the snapshots disagree.
	initial := inventories[base+1]
	t.Logf("baseline cycle %d: handles=%d inventory=%d %v", base+1, before, inventoryTotal(initial), initial)
	t.Logf("final inventory=%d change by type=%v", inventoryTotal(final), inventoryDelta(initial, final))
	if after > before+4 {
		t.Errorf("handle growth after warmup: %d -> %d", before, after)
		// Record delayed cleanup without moving the baseline or changing
		// the result of the one-second check.
		started := time.Now()
		for _, delay := range []time.Duration{10 * time.Second, 65 * time.Second} {
			time.Sleep(time.Until(started.Add(delay)))
			snapshot := handleInventory(t)
			t.Logf("idle %v: inventory=%d change by type=%v", delay, inventoryTotal(snapshot), inventoryDelta(initial, snapshot))
		}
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
