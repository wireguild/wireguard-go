/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/wireguild/wireguard-go/conn/winrio"
)

const (
	maxRIOBatch    = 64
	bytesPerPacket = 2048 - 32
	receiveSpins   = 15
)

type ringPacket struct {
	addr WinRingEndpoint
	data [bytesPerPacket]byte
}

type ringBuffer struct {
	packets    []ringPacket
	slots      rioSlots
	counters   rioCounters
	results    [maxRIOBatch]winrio.Result
	id         winrio.BufferId
	iocp       windows.Handle
	cq         winrio.Cq
	mu         sync.Mutex
	overlapped windows.Overlapped
}

func (ring *ringBuffer) buffers(id uint16, length int) (data, address winrio.Buffer) {
	offset := uint32(id) * uint32(unsafe.Sizeof(ringPacket{}))
	address = winrio.Buffer{Id: ring.id, Offset: offset, Length: uint32(unsafe.Sizeof(WinRingEndpoint{}))}
	data = winrio.Buffer{Id: ring.id, Offset: offset + address.Length, Length: uint32(length)}
	return
}

type afWinRingBind struct {
	sock       windows.Handle
	rx, tx     ringBuffer
	rq         winrio.Rq
	mu         sync.Mutex
	blackhole  atomic.Bool
	receiveErr error

	receiveBufferBytes, sendBufferBytes int
}

// WinRingBind uses Windows registered I/O for fast ring buffered networking.
type WinRingBind struct {
	v4, v6    afWinRingBind
	mu        sync.RWMutex
	isOpen    atomic.Bool
	lifecycle sync.Mutex // serialize Open and Close without blocking wakeups
	receiver  *winRingReceiver
	options   WinRingOptions
}

func NewDefaultBind() Bind { return NewWinRingBind() }

func NewWinRingBind() Bind {
	bind, _ := NewWinRingBindWithBatchSize(1)
	return bind
}

// NewWinRingBindWithBatchSize accepts batch sizes 1, 8, 16, 32, and 64. As with
// NewWinRingBind, callers must consult BatchSize on the fallback StdNetBind.
func NewWinRingBindWithBatchSize(size int) (Bind, error) {
	return NewWinRingBindWithQueueSize(size, 0)
}

// NewWinRingBindWithQueueSize sets the number of registered 2 KiB slots per
// direction per address family. Zero selects 1024. The four rings together
// reserve 512 KiB to 64 MiB. The standard fallback bind ignores queueSize.
func NewWinRingBindWithQueueSize(batchSize, queueSize int) (Bind, error) {
	if batchSize == 0 {
		return nil, fmt.Errorf("unsupported RIO batch size %d", batchSize)
	}
	return NewWinRingBindWithOptions(WinRingOptions{BatchSize: batchSize, QueueSize: queueSize})
}

// WinRingOptions configures both address families on every RIO Open.
// Zero values select a single packet, 1024 slots per ring and system
// socket buffer defaults. Socket buffers are measured in bytes.
type WinRingOptions struct {
	BatchSize int
	QueueSize int
	// ReceiveQueueSize overrides QueueSize for RX only. Each additional
	// slot costs 2 KiB per family. Zero inherits QueueSize.
	ReceiveQueueSize  int
	ReceiveBufferSize int
	SendBufferSize    int
	// ReceiveBatchQueue enables ordered read-ahead in the WireGuard device.
	// Zero processes batches inline. Accepts up to 64 batches per family.
	ReceiveBatchQueue int
}

// NewWinRingBindWithOptions creates a registered I/O bind. The standard
// fallback ignores RIO options. Check WinRingBind.Stats after Open for
// the buffer sizes actually granted by Winsock.
func NewWinRingBindWithOptions(opts WinRingOptions) (Bind, error) {
	if opts.BatchSize == 0 {
		opts.BatchSize = 1
	}
	for _, size := range []int{opts.ReceiveBufferSize, opts.SendBufferSize} {
		if size < 0 || size > 1<<31-1 {
			return nil, fmt.Errorf("invalid RIO socket buffer size %d", size)
		}
	}
	if opts.ReceiveBatchQueue < 0 || opts.ReceiveBatchQueue > 64 {
		return nil, fmt.Errorf("unsupported RIO receive batch queue %d", opts.ReceiveBatchQueue)
	}
	batchSize, queueSize := opts.BatchSize, opts.QueueSize
	if queueSize != 0 && (queueSize < 64 || queueSize > 8192) {
		return nil, fmt.Errorf("unsupported RIO queue size %d", queueSize)
	}
	if n := opts.ReceiveQueueSize; n != 0 && (n < 64 || n > 16384) {
		return nil, fmt.Errorf("unsupported RIO receive queue size %d", n)
	}
	switch batchSize {
	case 1, 8, 16, 32, 64:
	default:
		return nil, fmt.Errorf("unsupported RIO batch size %d", batchSize)
	}
	if !winrio.Initialize() {
		return NewStdNetBind(), nil
	}
	return &WinRingBind{options: opts}, nil
}

type WinRingEndpoint struct {
	family uint16
	data   [30]byte
}

var (
	_ Bind     = (*WinRingBind)(nil)
	_ Endpoint = (*WinRingEndpoint)(nil)
)

func (*WinRingBind) ParseEndpoint(s string) (Endpoint, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	host16, err := windows.UTF16PtrFromString(host)
	if err != nil {
		return nil, err
	}
	port16, err := windows.UTF16PtrFromString(port)
	if err != nil {
		return nil, err
	}
	hints := windows.AddrinfoW{
		Flags:    windows.AI_NUMERICHOST,
		Family:   windows.AF_UNSPEC,
		Socktype: windows.SOCK_DGRAM,
		Protocol: windows.IPPROTO_UDP,
	}
	var addrinfo *windows.AddrinfoW
	err = windows.GetAddrInfoW(host16, port16, &hints, &addrinfo)
	if err != nil {
		return nil, err
	}
	defer windows.FreeAddrInfoW(addrinfo)
	if (addrinfo.Family != windows.AF_INET && addrinfo.Family != windows.AF_INET6) || addrinfo.Addrlen > unsafe.Sizeof(WinRingEndpoint{}) {
		return nil, windows.ERROR_INVALID_ADDRESS
	}
	var dst [unsafe.Sizeof(WinRingEndpoint{})]byte
	copy(dst[:], unsafe.Slice((*byte)(unsafe.Pointer(addrinfo.Addr)), addrinfo.Addrlen))
	return (*WinRingEndpoint)(unsafe.Pointer(&dst[0])), nil
}

func (*WinRingEndpoint) ClearSrc() {}

func (e *WinRingEndpoint) DstIP() netip.Addr {
	switch e.family {
	case windows.AF_INET:
		return netip.AddrFrom4(*(*[4]byte)(e.data[2:6]))
	case windows.AF_INET6:
		return netip.AddrFrom16(*(*[16]byte)(e.data[6:22]))
	}
	return netip.Addr{}
}

func (e *WinRingEndpoint) SrcIP() netip.Addr {
	return netip.Addr{} // not supported
}

func (e *WinRingEndpoint) DstToBytes() []byte {
	switch e.family {
	case windows.AF_INET:
		b := make([]byte, 0, 6)
		b = append(b, e.data[2:6]...)
		b = append(b, e.data[1], e.data[0])
		return b
	case windows.AF_INET6:
		b := make([]byte, 0, 18)
		b = append(b, e.data[6:22]...)
		b = append(b, e.data[1], e.data[0])
		return b
	}
	return nil
}

func (e *WinRingEndpoint) DstToString() string {
	switch e.family {
	case windows.AF_INET:
		return netip.AddrPortFrom(netip.AddrFrom4(*(*[4]byte)(e.data[2:6])), binary.BigEndian.Uint16(e.data[0:2])).String()
	case windows.AF_INET6:
		var zone string
		if scope := *(*uint32)(unsafe.Pointer(&e.data[22])); scope > 0 {
			zone = strconv.FormatUint(uint64(scope), 10)
		}
		return netip.AddrPortFrom(netip.AddrFrom16(*(*[16]byte)(e.data[6:22])).WithZone(zone), binary.BigEndian.Uint16(e.data[0:2])).String()
	}
	return ""
}

func (e *WinRingEndpoint) SrcToString() string {
	return ""
}

func (ring *ringBuffer) CloseAndZero() {
	if ring.cq != 0 {
		winrio.CloseCompletionQueue(ring.cq)
		ring.cq = 0
	}
	if ring.iocp != 0 {
		windows.CloseHandle(ring.iocp)
		ring.iocp = 0
	}
	if ring.id != 0 {
		winrio.DeregisterBuffer(ring.id)
		ring.id = 0
	}
	if ring.packets != nil {
		windows.VirtualFree(uintptr(unsafe.Pointer(&ring.packets[0])), 0, windows.MEM_RELEASE)
		ring.packets = nil
	}
	ring.overlapped = windows.Overlapped{}
}

// Closesocket cancels outstanding requests asynchronously. Keep both queues
// and registered buffers alive until all requests have completed.
func (ring *ringBuffer) drain(deadline time.Time) error {
	if ring.cq == 0 {
		return nil
	}
	for ring.slots.available < len(ring.slots.free) {
		n := winrio.DequeueCompletion(ring.cq, ring.results[:])
		if n == 0 {
			if time.Now().After(deadline) {
				return fmt.Errorf("waiting for %d RIO completions: %w", len(ring.slots.free)-ring.slots.available, windows.Errno(windows.WAIT_TIMEOUT))
			}
			time.Sleep(time.Millisecond)
			continue
		}
		ring.slots.available += int(n)
		ring.updateOccupancy()
	}
	return nil
}

func (bind *afWinRingBind) CloseAndZero(deadline time.Time) error {
	if bind.sock != 0 {
		if err := windows.Closesocket(bind.sock); err != nil {
			return err
		}
		bind.sock = 0
	}
	if err := bind.rx.drain(deadline); err != nil {
		return err
	}
	if err := bind.tx.drain(deadline); err != nil {
		return err
	}
	bind.rx.CloseAndZero()
	bind.tx.CloseAndZero()
	bind.rq = 0
	bind.receiveErr = nil
	bind.blackhole.Store(false)
	return nil
}

func (bind *WinRingBind) closeAndZero() error {
	bind.receiver = nil
	// If cancellation stalls, retain registered memory and retry cleanup
	// on the next Close or Open. Never free a buffer still owned by RIO.
	deadline := time.Now().Add(5 * time.Second)
	return errors.Join(bind.v4.CloseAndZero(deadline), bind.v6.CloseAndZero(deadline))
}

func (ring *ringBuffer) Open(size int) error {
	ring.counters = rioCounters{}
	ring.slots.reset(size)
	packetsLen := unsafe.Sizeof(ringPacket{}) * uintptr(size)
	base, err := windows.VirtualAlloc(0, packetsLen, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return err
	}
	ring.packets = unsafe.Slice((*ringPacket)(unsafe.Pointer(base)), size)
	ring.id, err = winrio.RegisterPointer(unsafe.Pointer(&ring.packets[0]), uint32(packetsLen))
	if err != nil {
		return err
	}
	ring.iocp, err = windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 0)
	if err != nil {
		return err
	}
	ring.cq, err = winrio.CreateIOCPCompletionQueue(uint32(size), ring.iocp, 0, &ring.overlapped)
	if err != nil {
		return err
	}
	return nil
}

func (bind *afWinRingBind) Open(family int32, sa windows.Sockaddr, opts WinRingOptions) (windows.Sockaddr, error) {
	sock, err := winrio.Socket(family, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	bind.sock = sock
	size := opts.QueueSize
	if size == 0 {
		size = packetsPerRing
	}
	if opts.ReceiveBufferSize != 0 {
		if err := windows.SetsockoptInt(sock, windows.SOL_SOCKET, windows.SO_RCVBUF, opts.ReceiveBufferSize); err != nil {
			return nil, fmt.Errorf("RIO SO_RCVBUF: %w", err)
		}
	}
	if opts.SendBufferSize != 0 {
		if err := windows.SetsockoptInt(sock, windows.SOL_SOCKET, windows.SO_SNDBUF, opts.SendBufferSize); err != nil {
			return nil, fmt.Errorf("RIO SO_SNDBUF: %w", err)
		}
	}
	rxSize := opts.ReceiveQueueSize
	if rxSize == 0 {
		rxSize = size
	}
	err = bind.rx.Open(rxSize)
	if err != nil {
		return nil, err
	}
	err = bind.tx.Open(size)
	if err != nil {
		return nil, err
	}
	bind.rq, err = winrio.CreateRequestQueue(bind.sock, uint32(rxSize), 1, uint32(size), 1, bind.rx.cq, bind.tx.cq, 0)
	if err != nil {
		return nil, err
	}
	err = windows.Bind(bind.sock, sa)
	if err != nil {
		return nil, err
	}
	sa, err = windows.Getsockname(bind.sock)
	if err != nil {
		return nil, err
	}
	bind.receiveBufferBytes = socketBufferBytes(sock, windows.SO_RCVBUF)
	bind.sendBufferBytes = socketBufferBytes(sock, windows.SO_SNDBUF)
	return sa, nil
}

func (bind *WinRingBind) Open(port uint16) (recvFns []ReceiveFunc, selectedPort uint16, err error) {
	bind.lifecycle.Lock()
	defer bind.lifecycle.Unlock()
	if bind.isOpen.Load() {
		return nil, 0, ErrBindAlreadyOpen
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if err = bind.closeAndZero(); err != nil {
		return nil, 0, err
	}
	defer func() {
		if err != nil {
			if cleanupErr := bind.closeAndZero(); cleanupErr != nil {
				err = errors.Join(err, cleanupErr)
			}
		}
	}()
	var sa windows.Sockaddr
	sa, err = bind.v4.Open(windows.AF_INET, &windows.SockaddrInet4{Port: int(port)}, bind.options)
	if err != nil {
		return nil, 0, err
	}
	sa, err = bind.v6.Open(windows.AF_INET6, &windows.SockaddrInet6{Port: sa.(*windows.SockaddrInet4).Port}, bind.options)
	if err != nil {
		return nil, 0, err
	}
	selectedPort = uint16(sa.(*windows.SockaddrInet6).Port)
	for _, af := range []*afWinRingBind{&bind.v4, &bind.v6} {
		if err = af.fillReceiveQueue(); err != nil {
			return nil, 0, err
		}
	}
	r := &winRingReceiver{bind}
	bind.receiver = r
	bind.isOpen.Store(true)
	return []ReceiveFunc{r.receiveIPv4, r.receiveIPv6}, selectedPort, nil
}

func (bind *WinRingBind) Close() error {
	bind.lifecycle.Lock()
	defer bind.lifecycle.Unlock()
	if bind.isOpen.Swap(false) {
		for _, ring := range []*ringBuffer{&bind.v4.rx, &bind.v4.tx, &bind.v6.rx, &bind.v6.tx} {
			windows.PostQueuedCompletionStatus(ring.iocp, 0, 0, nil)
		}
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	return bind.closeAndZero()
}

func (bind *WinRingBind) BatchSize() int { return max(1, bind.options.BatchSize) }

func (bind *WinRingBind) ReceiveBatchQueue() int { return bind.options.ReceiveBatchQueue }

func (bind *WinRingBind) SetMark(mark uint32) error { return nil }

func (bind *afWinRingBind) fillReceiveQueue() error {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	defer bind.rx.updateOccupancy()
	for bind.rx.slots.available > 0 {
		id := bind.rx.slots.take()
		data, address := bind.rx.buffers(id, bytesPerPacket)
		if err := winrio.ReceiveEx(bind.rq, &data, 1, nil, &address, nil, nil, 0, uintptr(id)); err != nil {
			bind.rx.slots.release(id)
			bind.rx.counters.submitErrors.Add(1)
			return err
		}
	}
	return nil
}

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

func (ring *ringBuffer) dequeue(limit, spins int, open *atomic.Bool) ([]winrio.Result, error) {
	results := ring.results[:limit]
	for i := 0; i < spins; i++ {
		if !open.Load() {
			return nil, net.ErrClosed
		}
		if n := winrio.DequeueCompletion(ring.cq, results); n != 0 {
			return ring.completed(results[:n], limit), nil
		}
		if i+1 < spins {
			procyield(1)
		}
	}
	if err := winrio.Notify(ring.cq); err != nil {
		return nil, err
	}
	var bytes uint32
	var key uintptr
	var overlapped *windows.Overlapped
	ring.counters.waits.Add(1)
	if err := windows.GetQueuedCompletionStatus(ring.iocp, &bytes, &key, &overlapped, windows.INFINITE); err != nil {
		return nil, err
	}
	if !open.Load() {
		return nil, net.ErrClosed
	}
	n := winrio.DequeueCompletion(ring.cq, results)
	if n == 0 {
		return nil, io.ErrNoProgress
	}
	return ring.completed(results[:n], limit), nil
}

// A receiver belongs to one Open, even if the same bind is reopened.
type winRingReceiver struct{ bind *WinRingBind }

func (r *winRingReceiver) receiveIPv4(bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
	return r.receive(&r.bind.v4, bufs, sizes, eps)
}

func (r *winRingReceiver) receiveIPv6(bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
	return r.receive(&r.bind.v6, bufs, sizes, eps)
}

func (r *winRingReceiver) receive(af *afWinRingBind, bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
	bind := r.bind
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if bind.receiver != r || !bind.isOpen.Load() {
		return 0, net.ErrClosed
	}
	limit := min(bind.BatchSize(), len(bufs), len(sizes), len(eps))
	if limit == 0 {
		return 0, io.ErrShortBuffer
	}
	rx := &af.rx
	rx.mu.Lock()
	defer rx.mu.Unlock()
	if !bind.isOpen.Load() {
		return 0, net.ErrClosed
	}
	if af.receiveErr != nil {
		err := af.receiveErr
		af.receiveErr = nil
		return 0, err
	}
	if rx.slots.available > 0 {
		if err := af.fillReceiveQueue(); err != nil {
			return 0, err
		}
	}
	for {
		results, err := rx.dequeue(limit, receiveSpins, &bind.isOpen)
		if err != nil {
			if err != net.ErrClosed {
				rx.counters.dequeueErrors.Add(1)
			}
			return 0, err
		}
		// Keep addresses independent of the registered slots and each other,
		// with one allocation for the actual number of completions.
		addrs := make([]WinRingEndpoint, len(results))
		n := 0
		for _, result := range results {
			id := uint16(result.RequestContext)
			switch windows.Errno(result.Status) {
			case 0:
				packet := &rx.packets[id]
				addrs[n] = packet.addr
				sizes[n] = copy(bufs[n], packet.data[:result.BytesTransferred])
				eps[n] = &addrs[n]
				n++
			case windows.WSAEMSGSIZE: // Ignore oversized datagrams.
				rx.counters.completionErrors.Add(1)
				rx.counters.oversized.Add(1)
			default:
				rx.counters.completionErrors.Add(1)
				if err == nil {
					err = windows.Errno(result.Status)
				}
			}
			// Only return the slot after copying both address and payload.
			rx.slots.release(id)
		}
		rx.updateOccupancy()
		if refillErr := af.fillReceiveQueue(); err == nil {
			err = refillErr
		}
		if n > 0 {
			// The device discards a whole batch on error.
			af.receiveErr = err
			return n, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

func (af *afWinRingBind) send(bufs [][]byte, ep *WinRingEndpoint) error {
	// The caller holds tx.mu, so the free slots cannot change. Prepare
	// packets before taking the request queue lock shared with RX refills.
	for i, buf := range bufs {
		id := af.tx.slots.peek(i)
		packet := &af.tx.packets[id]
		packet.addr = *ep
		copy(packet.data[:], buf)
	}
	defer af.tx.updateOccupancy()
	af.mu.Lock()
	defer af.mu.Unlock()
	for i, buf := range bufs {
		id := af.tx.slots.take()
		data, address := af.tx.buffers(id, len(buf))
		var flags uint32
		if i+1 < len(bufs) {
			flags = winrio.MsgDefer
		}
		if err := winrio.SendEx(af.rq, &data, 1, nil, &address, nil, nil, flags, uintptr(id)); err != nil {
			af.tx.slots.release(id)
			af.tx.counters.submitErrors.Add(1)
			if i > 0 {
				// Commit earlier accepted requests even if the last send failed.
				if commitErr := winrio.SendEx(af.rq, nil, 0, nil, nil, nil, nil, winrio.MsgCommitOnly, 0); commitErr != nil {
					af.tx.counters.submitErrors.Add(1)
					return errors.Join(err, commitErr)
				}
			}
			return err
		}
	}
	return nil
}

func (bind *WinRingBind) Send(bufs [][]byte, endpoint Endpoint) error {
	ep, ok := endpoint.(*WinRingEndpoint)
	if !ok || ep == nil {
		return ErrWrongEndpointType
	}
	var af *afWinRingBind
	switch ep.family {
	case windows.AF_INET:
		af = &bind.v4
	case windows.AF_INET6:
		af = &bind.v6
	default:
		return ErrWrongEndpointType
	}
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if !bind.isOpen.Load() {
		return net.ErrClosed
	}
	if af.blackhole.Load() {
		return nil
	}
	for _, buf := range bufs {
		if len(buf) > bytesPerPacket {
			af.tx.counters.oversized.Add(1)
			return io.ErrShortBuffer
		}
	}
	tx := &af.tx
	tx.mu.Lock()
	defer tx.mu.Unlock()
	for len(bufs) > 0 {
		if !bind.isOpen.Load() {
			return net.ErrClosed
		}
		if tx.slots.available == 0 {
			results, err := tx.dequeue(maxRIOBatch, 1, &bind.isOpen)
			if err != nil {
				if err != net.ErrClosed {
					tx.counters.dequeueErrors.Add(1)
				}
				return err
			}
			for _, result := range results {
				if result.Status != 0 {
					tx.counters.completionErrors.Add(1)
				}
				tx.slots.release(uint16(result.RequestContext))
			}
			tx.updateOccupancy()
		}
		// Commit even a partial batch before waiting for more free slots.
		n := min(len(bufs), bind.BatchSize(), tx.slots.available)
		if err := af.send(bufs[:n], ep); err != nil {
			return err
		}
		bufs = bufs[n:]
	}
	return nil
}

func (s *StdNetBind) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sysconn, err := s.ipv4.SyscallConn()
	if err != nil {
		return err
	}
	err2 := sysconn.Control(func(fd uintptr) {
		err = bindSocketToInterface4(windows.Handle(fd), interfaceIndex)
	})
	if err2 != nil {
		return err2
	}
	if err != nil {
		return err
	}
	s.blackhole4 = blackhole
	return nil
}

func (s *StdNetBind) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sysconn, err := s.ipv6.SyscallConn()
	if err != nil {
		return err
	}
	err2 := sysconn.Control(func(fd uintptr) {
		err = bindSocketToInterface6(windows.Handle(fd), interfaceIndex)
	})
	if err2 != nil {
		return err2
	}
	if err != nil {
		return err
	}
	s.blackhole6 = blackhole
	return nil
}

func (bind *WinRingBind) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if !bind.isOpen.Load() {
		return net.ErrClosed
	}
	err := bindSocketToInterface4(bind.v4.sock, interfaceIndex)
	if err != nil {
		return err
	}
	bind.v4.blackhole.Store(blackhole)
	return nil
}

func (bind *WinRingBind) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if !bind.isOpen.Load() {
		return net.ErrClosed
	}
	err := bindSocketToInterface6(bind.v6.sock, interfaceIndex)
	if err != nil {
		return err
	}
	bind.v6.blackhole.Store(blackhole)
	return nil
}

func bindSocketToInterface4(handle windows.Handle, interfaceIndex uint32) error {
	const IP_UNICAST_IF = 31
	/* MSDN says for IPv4 this needs to be in net byte order, so that it's like an IP address with leading zeros. */
	var bytes [4]byte
	binary.BigEndian.PutUint32(bytes[:], interfaceIndex)
	interfaceIndex = *(*uint32)(unsafe.Pointer(&bytes[0]))
	err := windows.SetsockoptInt(handle, windows.IPPROTO_IP, IP_UNICAST_IF, int(interfaceIndex))
	if err != nil {
		return err
	}
	return nil
}

func bindSocketToInterface6(handle windows.Handle, interfaceIndex uint32) error {
	const IPV6_UNICAST_IF = 31
	return windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, IPV6_UNICAST_IF, int(interfaceIndex))
}
