/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"errors"
	"fmt"
	"io"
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
	wt            *wintun.Adapter
	name          string
	luid          uint64
	rate          rateJuggler
	session       wintunSession
	readWait      windows.Handle
	events        chan Event
	batchSize     int
	spinDuration  uint64
	sendRingDrops atomic.Uint64
	emptyReads    atomic.Uint64
	invalidReads  atomic.Uint64
	restarts      atomic.Uint64
	restart       func() (wintunSession, windows.Handle, error)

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
// As in CreateTUN, nonpositive MTUs select a fixed MTU of 1420. Both constructors
// replace the session once on ERROR_INVALID_DATA, discarding queued packets.
func CreateTUNWithRequestedGUID(ifname string, requestedGUID *windows.GUID, mtu int) (Device, error) {
	if mtu <= 0 {
		mtu = defaultWintunMTU
	}
	tun, err := CreateTUNWithOptions(ifname, WintunOptions{RequestedGUID: requestedGUID, MTU: mtu, RestartOnInvalidData: true})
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
	// RingCapacity in bytes must be a power of two from 128 KiB to 64 MiB.
	// Zero selects 8 MiB.
	RingCapacity uint32
	// RestartOnInvalidData allows one session replacement per adapter open
	// if the DLL rejects a receive record. Both queues are discarded.
	RestartOnInvalidData bool
	// BatchSize limits each Read to 1 (default), 8, 16, 32 or 64 packets.
	BatchSize int
	// SpinDuration limits adaptive spinning at high rates. Zero keeps
	// the default 12.5 microseconds. Negative values disable spinning.
	SpinDuration time.Duration
}

func (opts *WintunOptions) normalize() error {
	if opts.MTU < 0 {
		return errors.New("negative Wintun MTU")
	}
	if opts.RingCapacity == 0 {
		opts.RingCapacity = 8 << 20
	}
	if n := opts.RingCapacity; n < wintun.RingCapacityMin || n > wintun.RingCapacityMax || n&(n-1) != 0 {
		return fmt.Errorf("invalid Wintun ring capacity: %d", n)
	}
	switch opts.BatchSize {
	case 0:
		opts.BatchSize = 1
	case 1, 8, 16, 32, 64:
	default:
		return fmt.Errorf("invalid Wintun batch size: %d", opts.BatchSize)
	}
	if opts.SpinDuration == 0 {
		opts.SpinDuration = time.Duration(spinloopDuration)
	}
	return nil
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

// Rapidly registering rings after End can still return ERROR_ALREADY_INITIALIZED.
// Bound the retry delay so a genuinely busy adapter still fails promptly.
func startWintunSession(start func(uint32) (wintun.Session, error), capacity uint32) (wintun.Session, error) {
	session, err := start(capacity)
	for _, delay := range [...]time.Duration{time.Millisecond, 4 * time.Millisecond, 16 * time.Millisecond} {
		if !errors.Is(err, windows.ERROR_ALREADY_INITIALIZED) {
			break
		}
		time.Sleep(delay)
		session, err = start(capacity)
	}
	return session, err
}

func startWintun(ifname string, opts WintunOptions, openExisting bool) (*NativeTun, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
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

	start := func() (wintunSession, windows.Handle, error) {
		session, err := startWintunSession(wt.StartSession, opts.RingCapacity)
		if err != nil {
			return nil, 0, fmt.Errorf("start Wintun session: %w", err)
		}
		wait := session.ReadWaitEvent()
		if wait == 0 || wait == windows.InvalidHandle {
			session.End()
			return nil, 0, errors.New("invalid Wintun read event")
		}
		return session, wait, nil
	}
	session, wait, err := start()
	if err != nil {
		return nil, errors.Join(err, wt.Close())
	}
	tun := &NativeTun{
		batchSize: opts.BatchSize, spinDuration: uint64(max(0, opts.SpinDuration)),
		wt: wt, name: ifname, luid: wt.LUID(),
		session: session, readWait: wait,
		events: make(chan Event, 1),
		mtu:    opts.MTU,
	}
	if opts.RestartOnInvalidData {
		tun.restart = start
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
		// Replacement owns both locks. Release writeMu before waiting for
		// readMu, since a blocked Read needs this event to make progress.
		tun.writeMu.Lock()
		var wakeErr error
		if tun.session != nil {
			wakeErr = windows.SetEvent(tun.readWait)
		}
		tun.writeMu.Unlock()
		tun.mtuMu.Lock()
		tun.stopMonitorLocked()
		close(tun.events)
		tun.mtuMu.Unlock()
		tun.monitor.Wait()

		tun.readMu.Lock()
		defer tun.readMu.Unlock()
		tun.writeMu.Lock()
		defer tun.writeMu.Unlock()
		if tun.session != nil {
			tun.session.End()
		}
		tun.closeErr = wakeErr
		if tun.wt != nil {
			tun.closeErr = errors.Join(wakeErr, tun.wt.Close())
		}
	})
	return tun.closeErr
}

func (tun *NativeTun) BatchSize() int {
	return tun.batchSize
}

// WintunStats contains cumulative counters for this session.
type WintunStats struct {
	// SendRingDrops counts packets consumed by Write but discarded when
	// the send ring was full. Write continues with the remaining packets.
	SendRingDrops uint64
	// EmptyReads counts zero-length records released by the bindings.
	EmptyReads uint64
	// InvalidReads counts ERROR_INVALID_DATA returned directly by the DLL.
	InvalidReads uint64
	// SessionRestarts counts successful replacements after a native error.
	SessionRestarts uint64
}

// Stats remains available after Close.
func (tun *NativeTun) Stats() WintunStats {
	return WintunStats{
		SendRingDrops: tun.sendRingDrops.Load(), EmptyReads: tun.emptyReads.Load(),
		InvalidReads: tun.invalidReads.Load(), SessionRestarts: tun.restarts.Load(),
	}
}

// Called with readMu held. A borrowed event expires with its session.
func (tun *NativeTun) replaceSession() error {
	tun.writeMu.Lock()
	defer tun.writeMu.Unlock()
	if tun.closed.Load() {
		return os.ErrClosed
	}
	start := tun.restart
	tun.restart = nil
	tun.session.End()
	tun.session, tun.readWait = nil, 0
	session, wait, err := start()
	if err != nil {
		return err
	}
	tun.session, tun.readWait = session, wait
	tun.restarts.Add(1)
	return nil
}

func (tun *NativeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	tun.readMu.Lock()
	defer tun.readMu.Unlock()
	if tun.closed.Load() || tun.session == nil {
		return 0, os.ErrClosed
	}
	limit := min(len(bufs), tun.batchSize)
	if limit == 0 || len(sizes) < limit || offset < 0 {
		return 0, os.ErrInvalid
	}
	n, empty := 0, 0
	var bytesRead uint64
	defer func() {
		if bytesRead != 0 {
			tun.rate.update(bytesRead)
		}
	}()
retry:
	var spinStart int64
	for n < limit {
		if tun.closed.Load() {
			return n, os.ErrClosed
		}
		if offset > len(bufs[n]) {
			return n, os.ErrInvalid
		}
		packet, err := tun.session.ReceivePacket()
		switch err {
		case nil:
			empty = 0
			if len(packet) > len(bufs[n])-offset {
				tun.session.ReleaseReceivePacket(packet)
				return n, io.ErrShortBuffer
			}
			sizes[n] = copy(bufs[n][offset:], packet)
			tun.session.ReleaseReceivePacket(packet)
			bytesRead += uint64(sizes[n])
			n++
		case windows.ERROR_NO_MORE_ITEMS:
			empty = 0
			// Wait only for the first packet. Return a partial batch immediately.
			if n > 0 {
				return n, nil
			}
			// Only consult the clock and the shared rate estimate on an empty ring.
			if spinStart == 0 && tun.spinDuration != 0 && tun.rate.current.Load() >= spinloopRateThreshold {
				now := nanotime()
				if uint64(now-tun.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2 {
					spinStart = now
				}
			}
			if spinStart == 0 || uint64(nanotime()-spinStart) >= tun.spinDuration {
				// Bound the wait in case SetEvent fails during shutdown.
				if _, err := windows.WaitForSingleObject(tun.readWait, 1000); err != nil {
					return 0, fmt.Errorf("wait for Wintun packet: %w", err)
				}
				goto retry
			}
			procyield(1)
		case windows.ERROR_HANDLE_EOF:
			return n, os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			// A failed native read has not advanced the ring. Never retry
			// it as if the bindings had consumed an empty record.
			tun.invalidReads.Add(1)
			fault := fmt.Errorf("WintunReceivePacket DLL rejected ring data after %d packets in batch: %w", n, err)
			if tun.restart == nil {
				return n, fault
			}
			if err := tun.replaceSession(); err != nil {
				return n, errors.Join(fault, fmt.Errorf("replace Wintun session: %w", err))
			}
			if n > 0 {
				return n, nil
			}
			goto retry
		default:
			var bad *wintun.InvalidPacketSizeError
			if errors.As(err, &bad) && bad.Size == 0 {
				// The bindings already released this record. Return any
				// good packets promptly and bound a stream of empty records.
				tun.emptyReads.Add(1)
				if n != 0 {
					return n, nil
				}
				empty++
				if empty < 64 {
					continue
				}
				return 0, fmt.Errorf("%d consecutive empty Wintun records: %w", empty, err)
			}
			return n, fmt.Errorf("read Wintun packet: %w", err)
		}
	}
	return n, nil
}

func (tun *NativeTun) Write(bufs [][]byte, offset int) (int, error) {
	tun.writeMu.Lock()
	defer tun.writeMu.Unlock()
	if tun.closed.Load() || tun.session == nil {
		return 0, os.ErrClosed
	}

	for i, buf := range bufs {
		if offset < 0 || offset >= len(buf) || len(buf)-offset > wintun.PacketSizeMax {
			return i, os.ErrInvalid
		}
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
			tun.sendRingDrops.Add(1)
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
