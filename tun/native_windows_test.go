// SPDX-License-Identifier: MIT

package tun

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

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
		session: session, readWait: event, events: make(chan Event, 1),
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
