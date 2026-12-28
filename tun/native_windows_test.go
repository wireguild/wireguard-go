// SPDX-License-Identifier: MIT

package tun

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/wintun-go"
	"golang.org/x/sys/windows"
)

type stubSession struct {
	wintunSession
	waiting chan struct{}
	ends    int
}

func (s *stubSession) ReceivePacket() ([]byte, error) {
	select {
	case s.waiting <- struct{}{}:
	default:
	}
	return nil, windows.ERROR_NO_MORE_ITEMS
}

func (s *stubSession) End() { s.ends++ }

func testNativeTun(t *testing.T, session wintunSession) *NativeTun {
	t.Helper()
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	tun := &NativeTun{
		batchSize: 1, session: session, readWait: event, events: make(chan Event, 1),
		mtu: defaultWintunMTU,
	}
	t.Cleanup(func() {
		tun.Close()
		windows.CloseHandle(event)
	})
	return tun
}

func TestNativeTunConcurrentClose(t *testing.T) {
	s := &stubSession{waiting: make(chan struct{}, 1)}
	tun := testNativeTun(t, s)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := tun.Read([][]byte{{0}}, make([]int, 1), 0); !errors.Is(err, os.ErrClosed) {
				t.Errorf("Read: %v", err)
			}
		})
	}
	select {
	case <-s.waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("reader never started")
	}
	tun.ForceMTU(1400)
	tun.ForceMTU(1300)
	if got, _ := tun.MTU(); got != 1300 {
		t.Fatalf("MTU = %d", got)
	}
	wg.Go(func() {
		for i := range 100 {
			tun.ForceMTU(1300 + i)
			tun.MTU()
		}
	})
	for range 4 {
		wg.Go(func() {
			if err := tun.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
	wg.Wait()
	if s.ends != 1 {
		t.Fatalf("End called %d times", s.ends)
	}
	tun.ForceMTU(1200)
	if got := <-tun.Events(); got != EventMTUUpdate {
		t.Fatalf("event = %v", got)
	}
	if _, ok := <-tun.Events(); ok {
		t.Fatal("events not closed after coalesced update")
	}
	if _, err := tun.Write(nil, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Write after close: %v", err)
	}
}

func TestNativeTunMTUMonitor(t *testing.T) {
	tun := testNativeTun(t, &stubSession{})
	tun.ForceMTU(0)
	tun.ForceMTU(1370)
	tun.monitor.Wait()
	if mtu, _ := tun.MTU(); mtu != 1370 {
		t.Fatalf("forced MTU = %d", mtu)
	}
	tun.ForceMTU(0)
	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	if tun.stopMonitor != nil {
		t.Fatal("MTU monitor still active")
	}
}

func TestWintunOptions(t *testing.T) {
	var defaults WintunOptions
	if err := defaults.normalize(); err != nil || defaults.RingCapacity != 8<<20 || defaults.BatchSize != 1 || defaults.SpinDuration != 12500*time.Nanosecond {
		t.Fatalf("defaults: %+v, %v", defaults, err)
	}
	for _, opts := range []WintunOptions{
		{RingCapacity: 128 << 10, SpinDuration: -1},
		{RingCapacity: 64 << 20, SpinDuration: time.Microsecond},
	} {
		if err := opts.normalize(); err != nil {
			t.Fatal(err)
		}
	}
	for _, opts := range []WintunOptions{
		{BatchSize: 2}, {BatchSize: 128}, {RingCapacity: 64 << 10},
		{RingCapacity: 3 << 20}, {RingCapacity: 128 << 20}, {MTU: -1},
	} {
		if err := opts.normalize(); err == nil {
			t.Errorf("accepted %+v", opts)
		}
	}
	if _, err := OpenTUN("", WintunOptions{RequestedGUID: &windows.GUID{}}); err == nil {
		t.Fatal("OpenTUN accepted RequestedGUID")
	}
}

type packetSession struct {
	stubSession
	packets     [][]byte
	released    int
	allocations int
	sent        []byte
}

func (s *packetSession) ReceivePacket() ([]byte, error) {
	if len(s.packets) == 0 {
		return s.stubSession.ReceivePacket()
	}
	p := s.packets[0]
	s.packets = s.packets[1:]
	return p, nil
}

func (s *packetSession) ReleaseReceivePacket(packet []byte) {
	s.released++
	clear(packet)
}

func (s *packetSession) AllocateSendPacket(n int) ([]byte, error) {
	s.allocations++
	if s.allocations == 2 {
		return nil, windows.ERROR_BUFFER_OVERFLOW
	}
	return make([]byte, n), nil
}

func (s *packetSession) SendPacket(p []byte) { s.sent = append(s.sent, p...) }

func TestWintunReadBatch(t *testing.T) {
	for _, size := range []int{1, 8, 16, 32, 64} {
		opts := WintunOptions{BatchSize: size}
		if err := opts.normalize(); err != nil {
			t.Fatal(err)
		}
		s := &packetSession{}
		tun := testNativeTun(t, s)
		tun.batchSize = opts.BatchSize
		tun.rate.nextStartTime.Store(nanotime())
		bufs := make([][]byte, size+1)
		sizes := make([]int, len(bufs))
		for i := range bufs {
			bufs[i] = []byte{42, 0, 0}
			s.packets = append(s.packets, []byte{byte(i), 99})
		}
		n, err := tun.Read(bufs, sizes, 1)
		if n != size || err != nil || s.released != size {
			t.Fatalf("batch %d: Read = %d, %v, released %d", size, n, err, s.released)
		}
		for i := range n {
			if sizes[i] != 2 || bufs[i][0] != 42 || bufs[i][1] != byte(i) || bufs[i][2] != 99 {
				t.Fatalf("packet %d: %v, length %d", i, bufs[i], sizes[i])
			}
		}
		if n, err := tun.Read(bufs, sizes, 1); n != 1 || err != nil || s.released != size+1 || bufs[0][1] != byte(size) {
			t.Fatalf("partial batch: Read = %d, %v, released %d", n, err, s.released)
		}
		if got := tun.rate.nextByteCount.Load(); got != uint64(2*(size+1)) {
			t.Fatalf("full and partial batches: counted %d bytes", got)
		}
	}
}

func TestWintunSendRingDrops(t *testing.T) {
	s := &packetSession{}
	tun := testNativeTun(t, s)
	n, err := tun.Write([][]byte{{0, 1}, {0, 2}, {0, 3}}, 1)
	if err != nil || n != 3 || len(s.sent) != 2 || s.sent[0] != 1 || s.sent[1] != 3 {
		t.Fatalf("Write = %d, %v, sent %v", n, err, s.sent)
	}
	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	if got := tun.Stats().SendRingDrops; got != 1 {
		t.Fatalf("SendRingDrops = %d", got)
	}
}

type readFaultSession struct {
	packetSession
	fault                    error
	before, remaining, calls int
}

func (s *readFaultSession) ReceivePacket() ([]byte, error) {
	s.calls++
	if s.calls > s.before && s.remaining > 0 {
		s.remaining--
		return nil, s.fault
	}
	return s.packetSession.ReceivePacket()
}

func TestWintunReadFaults(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		fault                  error
		count                  int
		wantErr                bool
		wantEmpty, wantInvalid uint64
	}{
		{"empty", &wintun.InvalidPacketSizeError{}, 1, false, 1, 0},
		{"emptyFlood", &wintun.InvalidPacketSizeError{}, 64, true, 64, 0},
		{"oversized", &wintun.InvalidPacketSizeError{Size: 65536}, 1, true, 0, 0},
		{"native", windows.ERROR_INVALID_DATA, 1, true, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &readFaultSession{fault: tc.fault, remaining: tc.count}
			s.packets = [][]byte{{42}}
			nic := testNativeTun(t, s)
			buf := [][]byte{{0}}
			n, err := nic.Read(buf, []int{0}, 0)
			if tc.wantErr {
				if n != 0 || !errors.Is(err, tc.fault) || s.calls != tc.count || s.released != 0 {
					t.Fatalf("Read=%d,%v calls=%d releases=%d", n, err, s.calls, s.released)
				}
			} else if n != 1 || err != nil || buf[0][0] != 42 || s.released != 1 {
				t.Fatalf("Read=%d,%v data=%v releases=%d", n, err, buf, s.released)
			}
			if got := nic.Stats(); got.EmptyReads != tc.wantEmpty || got.InvalidReads != tc.wantInvalid {
				t.Fatalf("stats %+v", got)
			}
		})
	}
}
func TestWintunPartialBatchFault(t *testing.T) {
	for _, fault := range []error{windows.ERROR_INVALID_DATA, &wintun.InvalidPacketSizeError{}} {
		s := &readFaultSession{fault: fault, before: 1, remaining: 1}
		s.packets = [][]byte{{42}, {43}}
		nic := testNativeTun(t, s)
		nic.batchSize = 8
		buf := [][]byte{{0}, {0}}
		n, err := nic.Read(buf, make([]int, 2), 0)
		if n != 1 || buf[0][0] != 42 || s.released != 1 || s.calls != 2 {
			t.Fatalf("Read=%d,%v releases=%d calls=%d", n, err, s.released, s.calls)
		}
		if fault == windows.ERROR_INVALID_DATA {
			if !errors.Is(err, fault) {
				t.Fatalf("missing DLL error: %v", err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			if n, err := nic.Read(buf, make([]int, 2), 0); n != 1 || err != nil || buf[0][0] != 43 || s.released != 2 {
				t.Fatalf("next Read=%d,%v data=%v", n, err, buf)
			}
		}
	}
}

func TestWintunReplaceSession(t *testing.T) {
	for _, tc := range []string{"resume", "partial", "repeat", "failed", "close"} {
		t.Run(tc, func(t *testing.T) {
			old := &readFaultSession{fault: windows.ERROR_INVALID_DATA, remaining: 1}
			next := &readFaultSession{fault: windows.ERROR_INVALID_DATA}
			next.packets = [][]byte{{42}}
			nic := testNativeTun(t, old)
			event, err := windows.CreateEvent(nil, 0, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(event)
			defer nic.Close()
			attempts := 0
			nic.restart = func() (wintunSession, windows.Handle, error) {
				attempts++
				if old.ends != 1 || attempts != 1 {
					t.Fatalf("old ends=%d starts=%d", old.ends, attempts)
				}
				if tc == "failed" {
					return nil, 0, windows.ERROR_ACCESS_DENIED
				}
				return next, event, nil
			}
			if tc == "partial" {
				old.before = 1
				old.packets = [][]byte{{17}}
				nic.batchSize = 8
			}
			if tc == "repeat" {
				next.remaining = 1
			}
			buf := [][]byte{{0}, {0}}
			read := func() (int, error) { return nic.Read(buf, make([]int, 2), 0) }
			if tc == "close" {
				next.packets = nil
				next.waiting = make(chan struct{}, 1)
				done := make(chan error, 1)
				go func() { _, err := read(); done <- err }()
				select {
				case <-next.waiting:
				case <-time.After(3 * time.Second):
					t.Fatal("reader never reached replacement")
				}
				if err := nic.Close(); err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, os.ErrClosed) || next.ends != 1 {
					t.Fatalf("read=%v ends=%d", err, next.ends)
				}
				return
			}
			n, err := read()
			if tc == "failed" {
				if n != 0 || !errors.Is(err, windows.ERROR_ACCESS_DENIED) || !errors.Is(err, windows.ERROR_INVALID_DATA) || nic.Stats().SessionRestarts != 0 {
					t.Fatalf("read=%d,%v stats=%+v", n, err, nic.Stats())
				}
				if _, err := nic.Write(buf, 0); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("write after failure: %v", err)
				}
				if _, err := read(); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("read after failure: %v", err)
				}
				if err := nic.Close(); err != nil || old.ends != 1 {
					t.Fatalf("close=%v ends=%d", err, old.ends)
				}
				return
			}
			if nic.Stats().SessionRestarts != 1 || nic.readWait != event {
				t.Fatalf("replacement stats=%+v event=%v", nic.Stats(), nic.readWait)
			}
			if tc == "repeat" {
				if n != 0 || !errors.Is(err, windows.ERROR_INVALID_DATA) || nic.Stats().InvalidReads != 2 {
					t.Fatalf("read=%d,%v stats=%+v", n, err, nic.Stats())
				}
				return
			}
			if tc == "partial" {
				if n != 1 || err != nil || buf[0][0] != 17 || old.released != 1 {
					t.Fatalf("partial read=%d,%v data=%v", n, err, buf)
				}
				n, err = read()
			}
			if n != 1 || err != nil || buf[0][0] != 42 || next.released != 1 {
				t.Fatalf("read=%d,%v data=%v", n, err, buf)
			}
			if _, err := nic.Write(buf[:1], 0); err != nil || len(next.sent) != 1 {
				t.Fatalf("write after restart: %v, sent=%v", err, next.sent)
			}
		})
	}
}

func TestWintunSessionRegistration(t *testing.T) {
	busy := windows.ERROR_ALREADY_INITIALIZED
	for _, tc := range []struct {
		name    string
		results []error
		want    error
	}{
		{"ready", []error{nil}, nil},
		{"recover", []error{busy, busy, nil}, nil},
		{"occupied", []error{busy, busy, busy, busy}, busy},
		{"denied", []error{windows.ERROR_ACCESS_DENIED}, windows.ERROR_ACCESS_DENIED},
		{"changed", []error{busy, windows.ERROR_INVALID_HANDLE}, windows.ERROR_INVALID_HANDLE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			_, err := startWintunSession(func(capacity uint32) (wintun.Session, error) {
				if calls >= len(tc.results) || capacity != wintun.RingCapacityMin {
					t.Fatalf("unexpected call %d, capacity %d", calls+1, capacity)
				}
				calls++
				return wintun.Session{}, tc.results[calls-1]
			}, wintun.RingCapacityMin)
			if err != tc.want || calls != len(tc.results) {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
}
