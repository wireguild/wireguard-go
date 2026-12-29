/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var (
	_ Bind = (*StdNetBind)(nil)
)

const batchUDP = runtime.GOOS == "linux" || runtime.GOOS == "android"

// StdNetBind implements Bind for all platforms. While Windows has its own Bind
// (see bind_windows.go), it may fall back to StdNetBind.
// TODO: Remove usage of ipv{4,6}.PacketConn when net.UDPConn has comparable
// methods for sending and receiving multiple datagrams per-syscall. See the
// proposal in https://github.com/golang/go/issues/45886#issuecomment-1218301564.
type StdNetBind struct {
	trafficClass  TrafficClassConfig // immutable
	mu            sync.Mutex         // protects all fields except as specified
	ipv4          *net.UDPConn
	ipv6          *net.UDPConn
	ipv4PC        *ipv4.PacketConn // will be nil on non-Linux
	ipv6PC        *ipv6.PacketConn // will be nil on non-Linux
	ipv4TxOffload bool
	ipv4RxOffload bool
	ipv6TxOffload bool
	ipv6RxOffload bool

	// these two fields are not guarded by mu
	udpAddrPool sync.Pool
	msgsPool    sync.Pool

	blackhole4 bool
	blackhole6 bool
}

func NewStdNetBind() Bind {
	return newStdNetBind(DefaultTrafficClassConfig())
}

func newStdNetBind(config TrafficClassConfig) *StdNetBind {
	controlSize := stickyControlSize + gsoControlSize
	if config.mask() != 0 {
		controlSize += trafficClassControlSize
	}
	return &StdNetBind{
		trafficClass: config,
		udpAddrPool: sync.Pool{
			New: func() any {
				return &net.UDPAddr{
					IP: make([]byte, 16),
				}
			},
		},

		msgsPool: sync.Pool{
			New: func() any {
				// ipv6.Message and ipv4.Message are interchangeable as they are
				// both aliases for x/net/internal/socket.Message.
				msgs := make([]ipv6.Message, IdealBatchSize)
				buffers := make(net.Buffers, len(msgs))
				control := make([]byte, len(msgs)*controlSize)
				for i := range msgs {
					// Limit capacity so GSO and control appends cannot overwrite the next message.
					msgs[i].Buffers = buffers[i : i+1 : i+1]
					start := i * controlSize
					msgs[i].OOB = control[start : start : start+controlSize]
				}
				return &msgs
			},
		},
	}
}

type StdNetEndpoint struct {
	// AddrPort is the endpoint destination.
	netip.AddrPort
	// src is the current sticky source address and interface index, if
	// supported. Typically this is a PKTINFO structure from/for control
	// messages, see unix.PKTINFO for an example.
	src stickySource
	ecn byte
}

var (
	_ Bind     = (*StdNetBind)(nil)
	_ Endpoint = &StdNetEndpoint{}
)

func (*StdNetBind) ParseEndpoint(s string) (Endpoint, error) {
	e, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &StdNetEndpoint{
		AddrPort: e,
	}, nil
}

func (e *StdNetEndpoint) ClearSrc() {
	e.src = stickySource{}
}

func (e *StdNetEndpoint) DstIP() netip.Addr {
	return e.AddrPort.Addr()
}

// See control_default,linux, etc for implementations of SrcIP and SrcIfidx.

func (e *StdNetEndpoint) DstToBytes() []byte {
	b, _ := e.AddrPort.MarshalBinary()
	return b
}

func (e *StdNetEndpoint) DstToString() string {
	return e.AddrPort.String()
}

func listenNet(lc *net.ListenConfig, network string, port int) (*net.UDPConn, int, error) {
	conn, err := lc.ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}

	// Retrieve port.
	laddr := conn.LocalAddr()
	uaddr, err := net.ResolveUDPAddr(
		laddr.Network(),
		laddr.String(),
	)
	if err != nil {
		return nil, 0, err
	}
	return conn.(*net.UDPConn), uaddr.Port, nil
}

func (s *StdNetBind) Open(uport uint16) ([]ReceiveFunc, uint16, error) {
	return s.open(uport, false)
}

// OpenWithSharedEndpoints is like Open, but segments from the same GRO
// datagram may share a read-only endpoint. Copy it before calling ClearSrc.
func (s *StdNetBind) OpenWithSharedEndpoints(uport uint16) ([]ReceiveFunc, uint16, error) {
	return s.open(uport, true)
}

func (s *StdNetBind) open(uport uint16, shared bool) ([]ReceiveFunc, uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var err error
	var tries int

	if s.ipv4 != nil || s.ipv6 != nil {
		return nil, 0, ErrBindAlreadyOpen
	}

	// Attempt to open ipv4 and ipv6 listeners on the same port.
	// If uport is 0, we can retry on failure.
	lc := listenConfig()
	if s.trafficClass.ECN {
		lc = listenConfig(enableReceiveTrafficClass)
	}
again:
	port := int(uport)
	var v4conn, v6conn *net.UDPConn
	var v4pc *ipv4.PacketConn
	var v6pc *ipv6.PacketConn

	v4conn, port, err = listenNet(lc, "udp4", port)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, 0, err
	}

	// Listen on the same port as we're using for ipv4.
	v6conn, port, err = listenNet(lc, "udp6", port)
	if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && tries < 100 {
		v4conn.Close()
		tries++
		goto again
	}
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		v4conn.Close()
		return nil, 0, err
	}
	var fns []ReceiveFunc
	if v4conn != nil {
		s.ipv4TxOffload, s.ipv4RxOffload = supportsUDPOffload(v4conn)
		if batchUDP {
			v4pc = ipv4.NewPacketConn(v4conn)
			s.ipv4PC = v4pc
		}
		fns = append(fns, s.makeReceiveIPv4(v4pc, v4conn, s.ipv4RxOffload, shared))
		s.ipv4 = v4conn
	}
	if v6conn != nil {
		s.ipv6TxOffload, s.ipv6RxOffload = supportsUDPOffload(v6conn)
		if batchUDP {
			v6pc = ipv6.NewPacketConn(v6conn)
			s.ipv6PC = v6pc
		}
		fns = append(fns, s.makeReceiveIPv6(v6pc, v6conn, s.ipv6RxOffload, shared))
		s.ipv6 = v6conn
	}
	if len(fns) == 0 {
		return nil, 0, syscall.EAFNOSUPPORT
	}

	return fns, uint16(port), nil
}

func (s *StdNetBind) putMessages(msgs *[]ipv6.Message, used int) {
	resetMessages((*msgs)[:used])
	s.msgsPool.Put(msgs)
}

func resetMessages(msgs []ipv6.Message) {
	for i := range msgs {
		m := &msgs[i]
		m.Buffers[0] = nil
		m.OOB = m.OOB[:0]
		m.Addr = nil
		m.N, m.NN, m.Flags = 0, 0, 0
	}
}

func (s *StdNetBind) getMessages() *[]ipv6.Message {
	return s.msgsPool.Get().(*[]ipv6.Message)
}

var (
	// If compilation fails here these are no longer the same underlying type.
	_ ipv6.Message = ipv4.Message{}
)

type batchReader interface {
	ReadBatch([]ipv6.Message, int) (int, error)
}

type batchWriter interface {
	WriteBatch([]ipv6.Message, int) (int, error)
}

func (s *StdNetBind) receiveIP(
	br batchReader,
	conn *net.UDPConn,
	rxOffload, shared bool,
	bufs [][]byte,
	sizes []int,
	eps []Endpoint,
) (n int, err error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	// Single-datagram platforms need neither ancillary data nor batch descriptors.
	if !batchUDP {
		size, _, _, addr, err := conn.ReadMsgUDPAddrPort(bufs[0], nil)
		if err != nil {
			return 0, err
		}
		sizes[0] = size
		if size != 0 {
			eps[0] = &StdNetEndpoint{AddrPort: addr}
		}
		return 1, nil
	}
	msgs := s.getMessages()
	batch := (*msgs)[:len(bufs)]
	// With GRO only the tail descriptors are passed to the kernel.
	readAt := 0
	if rxOffload {
		readAt = max(0, len(batch)-IdealBatchSize/udpSegmentMaxDatagrams)
	}
	for i := readAt; i < len(batch); i++ {
		m := &batch[i]
		m.Buffers[0] = bufs[i]
		m.OOB = m.OOB[:cap(m.OOB)]
	}
	// The first segment always belongs in bufs[0]. Receive it in place,
	// keeping later datagrams at the end until their segments are consumed.
	if readAt > 0 && len(bufs[0]) >= len(bufs[readAt]) {
		batch[readAt].Buffers[0] = bufs[0]
	}
	// Only the kernel read slots reference caller buffers.
	defer func() {
		resetMessages(batch[readAt:])
		s.msgsPool.Put(msgs)
	}()
	numMsgs, err := br.ReadBatch(batch[readAt:], 0)
	if err != nil {
		return 0, err
	}
	if rxOffload {
		return s.splitCoalescedMessages(batch[readAt:readAt+numMsgs], bufs, sizes, eps, readAt, shared, getGSOSize)
	}
	// Endpoints can outlive the batch through roaming. Allocate in small
	// groups so retaining a single endpoint cannot pin an entire batch.
	var endpoints []StdNetEndpoint
	for i := 0; i < numMsgs; i++ {
		msg := &(*msgs)[i]
		sizes[i] = msg.N
		if sizes[i] == 0 {
			continue
		}
		if len(endpoints) == 0 {
			endpoints = make([]StdNetEndpoint, min(8, numMsgs-i))
		}
		ep := &endpoints[0]
		endpoints = endpoints[1:]
		s.readEndpoint(ep, msg)
		eps[i] = ep
	}
	return numMsgs, nil
}

func (s *StdNetBind) makeReceiver(pc batchReader, conn *net.UDPConn, rxOffload, shared bool) ReceiveFunc {
	if rxOffload {
		if reader := newGROReader(conn); reader != nil {
			// The socket owns the address storage until receiveIP has copied it.
			var mu sync.Mutex
			return func(bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
				mu.Lock()
				defer mu.Unlock()
				return s.receiveIP(reader, conn, true, shared, bufs, sizes, eps)
			}
		}
	}
	return func(bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
		return s.receiveIP(pc, conn, rxOffload, shared, bufs, sizes, eps)
	}
}

func (s *StdNetBind) makeReceiveIPv4(pc *ipv4.PacketConn, conn *net.UDPConn, rxOffload, shared bool) ReceiveFunc {
	recv := s.makeReceiver(pc, conn, rxOffload, shared)
	return func(bufs [][]byte, sizes []int, eps []Endpoint) (n int, err error) {
		return recv(bufs, sizes, eps)
	}
}

func (s *StdNetBind) makeReceiveIPv6(pc *ipv6.PacketConn, conn *net.UDPConn, rxOffload, shared bool) ReceiveFunc {
	recv := s.makeReceiver(pc, conn, rxOffload, shared)
	return func(bufs [][]byte, sizes []int, eps []Endpoint) (n int, err error) {
		return recv(bufs, sizes, eps)
	}
}

// TODO: When all Binds handle IdealBatchSize, remove this dynamic function and
// rename the IdealBatchSize constant to BatchSize.
func (s *StdNetBind) BatchSize() int {
	if batchUDP {
		return IdealBatchSize
	}
	return 1
}

func (s *StdNetBind) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var err1, err2 error
	if s.ipv4 != nil {
		err1 = s.ipv4.Close()
		s.ipv4 = nil
		s.ipv4PC = nil
	}
	if s.ipv6 != nil {
		err2 = s.ipv6.Close()
		s.ipv6 = nil
		s.ipv6PC = nil
	}
	s.blackhole4 = false
	s.blackhole6 = false
	s.ipv4TxOffload = false
	s.ipv4RxOffload = false
	s.ipv6TxOffload = false
	s.ipv6RxOffload = false
	if err1 != nil {
		return err1
	}
	return err2
}

type ErrUDPGSODisabled struct {
	onLaddr  string
	RetryErr error
}

func (e ErrUDPGSODisabled) Error() string {
	return fmt.Sprintf("disabled UDP GSO on %s, NIC(s) may not support checksum offload", e.onLaddr)
}

func (e ErrUDPGSODisabled) Unwrap() error {
	return e.RetryErr
}

func (s *StdNetBind) Send(bufs [][]byte, endpoint Endpoint) error {
	return s.SendWithTrafficClass(bufs, endpoint, nil)
}

// SendWithTrafficClass sends one outer traffic class per datagram.
// Pass nil for unmarked traffic. Only configured bits are propagated.
func (s *StdNetBind) SendWithTrafficClass(bufs [][]byte, endpoint Endpoint, classes []byte) error {
	if classes != nil && len(classes) != len(bufs) {
		return errors.New("expected one traffic class per datagram")
	}
	mask := s.TrafficClassMask()
	s.mu.Lock()
	blackhole := s.blackhole4
	conn := s.ipv4
	offload := s.ipv4TxOffload
	br := batchWriter(s.ipv4PC)
	is6 := false
	if endpoint.DstIP().Is6() {
		blackhole = s.blackhole6
		conn = s.ipv6
		br = s.ipv6PC
		is6 = true
		offload = s.ipv6TxOffload
	}
	s.mu.Unlock()

	if blackhole {
		return nil
	}
	if conn == nil {
		return syscall.EAFNOSUPPORT
	}

	if !batchUDP {
		addr := endpoint.(*StdNetEndpoint).AddrPort
		for _, buf := range bufs {
			if _, err := conn.WriteToUDPAddrPort(buf, addr); err != nil {
				return err
			}
		}
		return nil
	}

	msgs := s.getMessages()
	var used int
	ua := s.udpAddrPool.Get().(*net.UDPAddr)
	defer s.udpAddrPool.Put(ua)
	// The pooled address may have been used with the other address family.
	addr := endpoint.(*StdNetEndpoint).AddrPort
	ua.IP = append(ua.IP[:0], addr.Addr().AsSlice()...)
	ua.Zone = addr.Addr().Zone()
	ua.Port = int(addr.Port())
	var (
		retried bool
		err     error
	)
retry:
	if offload {
		used = coalesceMessages(ua, endpoint.(*StdNetEndpoint), bufs, *msgs, setGSOSize, classes, mask)
		err = sendBatch(br, (*msgs)[:used])
		if used < len(bufs) {
			resetGSOVectors((*msgs)[:used])
		}
		if err != nil && offload && errShouldDisableUDPGSO(err) {
			offload = false
			s.mu.Lock()
			if is6 {
				s.ipv6TxOffload = false
			} else {
				s.ipv4TxOffload = false
			}
			s.mu.Unlock()
			retried = true
			goto retry
		}
	} else {
		// A GSO retry needs a separate message for every datagram.
		used = len(bufs)
		for i := range bufs {
			(*msgs)[i].Addr = ua
			(*msgs)[i].Buffers[0] = bufs[i]
			setSrcControl(&(*msgs)[i].OOB, endpoint.(*StdNetEndpoint))
			if classes != nil {
				setTrafficClass(&(*msgs)[i].OOB, is6, classes[i]&mask)
			}
		}
		err = sendBatch(br, (*msgs)[:used])
	}
	s.putMessages(msgs, used)
	if retried {
		return ErrUDPGSODisabled{onLaddr: conn.LocalAddr().String(), RetryErr: err}
	}
	return err
}

func sendBatch(pc batchWriter, msgs []ipv6.Message) error {
	for len(msgs) > 0 {
		n, err := pc.WriteBatch(msgs, 0)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		msgs = msgs[n:]
	}
	return nil
}

const (
	// Exceeding these values results in EMSGSIZE. They account for layer3 and
	// layer4 headers. IPv6 does not need to account for itself as the payload
	// length field is self excluding.
	maxIPv4PayloadLen = 1<<16 - 1 - 20 - 8
	maxIPv6PayloadLen = 1<<16 - 1 - 8

	// This is a hard limit imposed by the kernel.
	udpSegmentMaxDatagrams = 64
)

// Drop extra references before a non-GSO retry or returning the messages to the pool.
func resetGSOVectors(msgs []ipv6.Message) {
	for i := range msgs {
		clear(msgs[i].Buffers[1:])
		msgs[i].Buffers = msgs[i].Buffers[:1]
	}
}

type setGSOFunc func(control *[]byte, gsoSize uint16)

func coalesceMessages(addr *net.UDPAddr, ep *StdNetEndpoint, bufs [][]byte, msgs []ipv6.Message, setGSO setGSOFunc, classes []byte, mask byte) int {
	is6 := ep.DstIP().Is6()
	maxPayloadLen := maxIPv4PayloadLen
	if is6 {
		maxPayloadLen = maxIPv6PayloadLen
	}
	n := 0
	for start := 0; start < len(bufs); {
		size := len(bufs[start])
		total := size
		end := start + 1
		for end < len(bufs) && end-start < udpSegmentMaxDatagrams {
			length := len(bufs[end])
			if length == 0 || length > size || total+length > maxPayloadLen ||
				(classes != nil && classes[end]&mask != classes[start]&mask) {
				break
			}
			total += length
			end++
			if length < size {
				break // Only the last segment may be short.
			}
		}
		msg := &msgs[n]
		msg.Addr = addr
		setSrcControl(&msg.OOB, ep)
		if classes != nil {
			setTrafficClass(&msg.OOB, is6, classes[start]&mask)
		}
		// sendmmsg gathers the original datagrams into one UDP_SEGMENT message.
		msg.Buffers[0] = bufs[start]
		if end-start > 1 {
			msg.Buffers = append(msg.Buffers, bufs[start+1:end]...)
			setGSO(&msg.OOB, uint16(size))
		}
		n++
		start = end
	}
	return n
}

type getGSOFunc func(control []byte) (int, error)

func (s *StdNetBind) readEndpoint(ep *StdNetEndpoint, msg *ipv6.Message) {
	ep.AddrPort = msg.Addr.(*net.UDPAddr).AddrPort()
	control := msg.OOB[:msg.NN]
	getSrcFromControl(control, ep)
	if s.trafficClass.ECN {
		ep.ecn = getTrafficClass(control) & 3
	}
}

// A GRO datagram has one address, packet info and traffic class. Decode these
// once. Ordinary Open callers still get independent mutable endpoints.
func (s *StdNetBind) splitCoalescedMessages(msgs []ipv6.Message, bufs [][]byte, sizes []int, eps []Endpoint, firstMsgAt int, shared bool, getGSO getGSOFunc) (int, error) {
	n := 0
	var endpoints []StdNetEndpoint
	for i := range msgs {
		msg := &msgs[i]
		if msg.N == 0 {
			return n, nil
		}
		size, err := getGSO(msg.OOB[:msg.NN])
		if err != nil {
			return n, err
		}
		if size == 0 || size > msg.N {
			size = msg.N
		}
		var ep StdNetEndpoint
		s.readEndpoint(&ep, msg)
		var common *StdNetEndpoint
		if shared && size < msg.N {
			common = new(StdNetEndpoint)
			*common = ep
		}
		payload := msg.Buffers[0][:msg.N]
		for len(payload) > 0 {
			if n > firstMsgAt+i {
				return n, errors.New("splitting coalesced packet resulted in overflow")
			}
			if common != nil {
				eps[n] = common
			} else {
				if len(endpoints) == 0 {
					// Include one slot for each unread datagram.
					remaining := (len(payload)+size-1)/size + len(msgs) - i - 1
					endpoints = make([]StdNetEndpoint, min(8, remaining))
				}
				endpoints[0] = ep
				eps[n] = &endpoints[0]
				endpoints = endpoints[1:]
			}
			end := min(size, len(payload))
			sizes[n] = copy(bufs[n], payload[:end])
			payload = payload[end:]
			n++
		}
	}
	return n, nil
}
