/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
	_ "unsafe"

	"github.com/wireguild/wintun-go"
	"golang.org/x/sys/windows"
)

const (
	rateMeasurementGranularity = uint64((time.Second / 2) / time.Nanosecond)
	spinloopRateThreshold      = 800000000 / 8                                   // 800mbps
	spinloopDuration           = uint64(time.Millisecond / 80 / time.Nanosecond) // ~1gbit/s
)

type rateJuggler struct {
	current       atomic.Uint64
	nextByteCount atomic.Uint64
	nextStartTime atomic.Int64
	changing      atomic.Bool
}

type wintunSession interface {
	ReceivePacket() ([]byte, error)
	ReleaseReceivePacket([]byte)
	AllocateSendPacket(int) ([]byte, error)
	SendPacket([]byte)
	End()
}

type NativeTun struct {
	wt       *wintun.Adapter
	name     string
	luid     uint64
	rate     rateJuggler
	session  wintunSession
	readWait windows.Handle
	events   chan Event

	// Serialize readers so a single SetEvent always wakes the only waiter.
	// Close takes both locks before freeing the session.
	readMu, writeMu sync.Mutex
	closeOnce       sync.Once
	closed          atomic.Bool
	closeErr        error

	mtuMu       sync.Mutex
	mtu         int
	stopMonitor chan struct{}
	monitor     sync.WaitGroup
}

var (
	WintunTunnelType          = "WireGuard"
	WintunStaticRequestedGUID *windows.GUID
)

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

//go:linkname nanotime runtime.nanotime
func nanotime() int64

// CreateTUN creates a new Wintun adapter. Use OpenTUN to attach to an existing one.
func CreateTUN(ifname string, mtu int) (Device, error) {
	return CreateTUNWithRequestedGUID(ifname, WintunStaticRequestedGUID, mtu)
}

// CreateTUNWithRequestedGUID creates a new adapter with a requested GUID.
// As in CreateTUN, nonpositive MTUs select a fixed MTU of 1420.
func CreateTUNWithRequestedGUID(ifname string, requestedGUID *windows.GUID, mtu int) (Device, error) {
	if mtu <= 0 {
		mtu = defaultWintunMTU
	}
	tun, err := CreateTUNWithOptions(ifname, WintunOptions{RequestedGUID: requestedGUID, MTU: mtu})
	if err != nil {
		return nil, err
	}
	return tun, nil
}

// WintunOptions configures a Windows adapter and its session.
type WintunOptions struct {
	// RequestedGUID applies only to creation. Nil lets Windows choose.
	RequestedGUID *windows.GUID
	// MTU pins the reported MTU. Zero tracks Windows (see ForceMTU).
	MTU int
}

// CreateTUNWithOptions creates an adapter and starts a session on it.
func CreateTUNWithOptions(ifname string, opts WintunOptions) (*NativeTun, error) {
	return startWintun(ifname, opts, false)
}

// OpenTUN starts a session on an existing adapter without creating one.
func OpenTUN(ifname string, opts WintunOptions) (*NativeTun, error) {
	if opts.RequestedGUID != nil {
		return nil, errors.New("RequestedGUID cannot be used with OpenTUN")
	}
	return startWintun(ifname, opts, true)
}

func startWintun(ifname string, opts WintunOptions, openExisting bool) (*NativeTun, error) {
	if opts.MTU < 0 {
		return nil, errors.New("negative Wintun MTU")
	}
	var wt *wintun.Adapter
	var err error
	if openExisting {
		wt, err = wintun.OpenAdapter(ifname)
		if err != nil {
			return nil, fmt.Errorf("open Wintun adapter: %w", err)
		}
	} else {
		wt, err = wintun.CreateAdapter(ifname, WintunTunnelType, opts.RequestedGUID)
		if err != nil {
			return nil, fmt.Errorf("create Wintun adapter: %w", err)
		}
	}

	session, err := wt.StartSession(8 << 20)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("start Wintun session: %w", err), wt.Close())
	}
	wait := session.ReadWaitEvent()
	if wait == 0 || wait == windows.InvalidHandle {
		session.End()
		return nil, errors.Join(errors.New("invalid Wintun read event"), wt.Close())
	}
	tun := &NativeTun{
		wt: wt, name: ifname, luid: wt.LUID(),
		session: session, readWait: wait,
		events: make(chan Event, 1),
		mtu:    opts.MTU,
	}
	if opts.MTU == 0 {
		tun.mtu = defaultWintunMTU
		tun.startMonitor()
	}
	return tun, nil
}

func (tun *NativeTun) Name() (string, error) {
	return tun.name, nil
}

func (tun *NativeTun) File() *os.File {
	return nil
}

func (tun *NativeTun) Events() <-chan Event {
	return tun.events
}

func (tun *NativeTun) Close() error {
	tun.closeOnce.Do(func() {
		tun.closed.Store(true)
		wakeErr := windows.SetEvent(tun.readWait)
		tun.mtuMu.Lock()
		tun.stopMonitorLocked()
		close(tun.events)
		tun.mtuMu.Unlock()
		tun.monitor.Wait()

		tun.readMu.Lock()
		defer tun.readMu.Unlock()
		tun.writeMu.Lock()
		defer tun.writeMu.Unlock()
		tun.session.End()
		tun.closeErr = wakeErr
		if tun.wt != nil {
			tun.closeErr = errors.Join(wakeErr, tun.wt.Close())
		}
	})
	return tun.closeErr
}

func (tun *NativeTun) BatchSize() int {
	// TODO: implement batching with wintun
	return 1
}

func (tun *NativeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	tun.readMu.Lock()
	defer tun.readMu.Unlock()
retry:
	if tun.closed.Load() {
		return 0, os.ErrClosed
	}
	start := nanotime()
	shouldSpin := tun.rate.current.Load() >= spinloopRateThreshold && uint64(start-tun.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2
	for {
		if tun.closed.Load() {
			return 0, os.ErrClosed
		}
		packet, err := tun.session.ReceivePacket()
		switch err {
		case nil:
			n := copy(bufs[0][offset:], packet)
			sizes[0] = n
			tun.session.ReleaseReceivePacket(packet)
			tun.rate.update(uint64(n))
			return 1, nil
		case windows.ERROR_NO_MORE_ITEMS:
			if !shouldSpin || uint64(nanotime()-start) >= spinloopDuration {
				// Bound the wait in case SetEvent fails during shutdown.
				if _, err := windows.WaitForSingleObject(tun.readWait, 1000); err != nil {
					return 0, fmt.Errorf("wait for Wintun packet: %w", err)
				}
				goto retry
			}
			procyield(1)
			continue
		case windows.ERROR_HANDLE_EOF:
			return 0, os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			return 0, errors.New("Send ring corrupt")
		}
		return 0, fmt.Errorf("Read failed: %w", err)
	}
}

func (tun *NativeTun) Write(bufs [][]byte, offset int) (int, error) {
	tun.writeMu.Lock()
	defer tun.writeMu.Unlock()
	if tun.closed.Load() {
		return 0, os.ErrClosed
	}

	for i, buf := range bufs {
		packetSize := len(buf) - offset
		tun.rate.update(uint64(packetSize))

		packet, err := tun.session.AllocateSendPacket(packetSize)
		switch err {
		case nil:
			// TODO: Explore options to eliminate this copy.
			copy(packet, buf[offset:])
			tun.session.SendPacket(packet)
			continue
		case windows.ERROR_HANDLE_EOF:
			return i, os.ErrClosed
		case windows.ERROR_BUFFER_OVERFLOW:
			continue // Dropping when ring is full.
		default:
			return i, fmt.Errorf("Write failed: %w", err)
		}
	}
	return len(bufs), nil
}

// LUID returns Windows interface instance ID.
func (tun *NativeTun) LUID() uint64 {
	if tun.closed.Load() {
		return 0
	}
	return tun.luid
}

// RunningVersion returns the running version of the Wintun driver.
func (tun *NativeTun) RunningVersion() (version uint32, err error) {
	return wintun.RunningVersion()
}

func (rate *rateJuggler) update(packetLen uint64) {
	now := nanotime()
	total := rate.nextByteCount.Add(packetLen)
	period := uint64(now - rate.nextStartTime.Load())
	if period >= rateMeasurementGranularity {
		if !rate.changing.CompareAndSwap(false, true) {
			return
		}
		rate.nextStartTime.Store(now)
		rate.current.Store(total * uint64(time.Second/time.Nanosecond) / period)
		rate.nextByteCount.Store(0)
		rate.changing.Store(false)
	}
}
