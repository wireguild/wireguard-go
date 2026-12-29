/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

/* Outbound flow
 *
 * 1. TUN queue
 * 2. Routing (sequential)
 * 3. Nonce assignment (sequential)
 * 4. Encryption (parallel)
 * 5. Transmission (sequential)
 *
 * The functions in this file occur (roughly) in the order in
 * which the packets are processed.
 *
 * Locking, Producers and Consumers
 *
 * The order of packets (per peer) must be maintained,
 * but encryption of packets happen out-of-order:
 *
 * The sequential consumers will attempt to take the lock,
 * workers release lock when they have completed work (encryption) on the packet.
 *
 * If the element is inserted into the "encryption queue",
 * the content is preceded by enough "junk" to contain the transport header
 * (to allow the construction of transport messages in-place)
 */

type QueueOutboundElement struct {
	trafficClass byte
	buffer       *[MaxMessageSize]byte
	mtu          *mtuBuffer
	packet       []byte   // slice of buffer, mtu or small
	nonce        uint64   // nonce for encryption
	keypair      *Keypair // keypair for encryption
	small        [96]byte
}

type QueueOutboundElementsContainer struct {
	sync.Mutex
	elems []*QueueOutboundElement
}

func (device *Device) NewOutboundElement() *QueueOutboundElement {
	elem := device.GetOutboundElement()
	elem.buffer = device.GetMessageBuffer()
	return elem
}

// nextTUNElement keeps the full read buffer at the TUN when the queued
// packet fits in smaller storage, including worst-case padding and the tag.
func (device *Device) nextTUNElement(elem *QueueOutboundElement) *QueueOutboundElement {
	need := len(elem.packet) + MessageTransportSize + PaddingMultiple - 1
	dst := elem.small[:]
	if need > len(dst) {
		if MaxMessageSize <= len(mtuBuffer{}) || need > len(mtuBuffer{}) {
			return device.NewOutboundElement()
		}
		elem.mtu = device.pool.mtuBuffers.Get().(*mtuBuffer)
		dst = elem.mtu[:]
	}
	dst = dst[MessageTransportHeaderSize : MessageTransportHeaderSize+len(elem.packet)]
	copy(dst, elem.packet)
	elem.packet = dst
	next := device.GetOutboundElement()
	next.buffer, elem.buffer = elem.buffer, nil
	return next
}

// clearPointers clears elem fields that contain pointers.
// This makes the garbage collector's life easier and
// avoids accidentally keeping other objects around unnecessarily.
// It also reduces the possible collateral damage from use-after-free bugs.
func (elem *QueueOutboundElement) clearPointers() {
	elem.buffer = nil
	elem.mtu = nil
	elem.packet = nil
	elem.keypair = nil
}

/* Queues a keepalive if no packets are queued for peer
 */
func (peer *Peer) SendKeepalive() {
	if len(peer.queue.staged) == 0 && peer.isRunning.Load() {
		elem := peer.device.GetOutboundElement()
		elemsContainer := peer.device.GetOutboundElementsContainer()
		elemsContainer.elems = append(elemsContainer.elems, elem)
		select {
		case peer.queue.staged <- elemsContainer:
			peer.device.log.Verbosef("%v - Sending keepalive packet", peer)
		default:
			peer.device.releaseOutboundElement(elem)
			peer.device.PutOutboundElementsContainer(elemsContainer)
		}
	}
	peer.SendStagedPackets()
}

func (peer *Peer) SendHandshakeInitiation(isRetry bool) error {
	if !isRetry {
		peer.timers.handshakeAttempts.Store(0)
	}

	peer.handshake.mutex.RLock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.RUnlock()
		return nil
	}
	peer.handshake.mutex.RUnlock()

	peer.handshake.mutex.Lock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.Unlock()
		return nil
	}
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake initiation", peer)

	msg, err := peer.device.CreateMessageInitiation(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create initiation message: %v", peer, err)
		return err
	}

	packet := make([]byte, MessageInitiationSize)
	_ = msg.marshal(packet)
	peer.cookieGenerator.AddMacs(packet)

	peer.timersAnyAuthenticatedPacketTraversal()
	peer.timersAnyAuthenticatedPacketSent()

	err = peer.SendBuffers([][]byte{packet})
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake initiation: %v", peer, err)
	}
	peer.timersHandshakeInitiated()

	return err
}

func (peer *Peer) SendHandshakeResponse() error {
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake response", peer)

	response, err := peer.device.CreateMessageResponse(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create response message: %v", peer, err)
		return err
	}

	packet := make([]byte, MessageResponseSize)
	_ = response.marshal(packet)
	peer.cookieGenerator.AddMacs(packet)

	err = peer.BeginSymmetricSession()
	if err != nil {
		peer.device.log.Errorf("%v - Failed to derive keypair: %v", peer, err)
		return err
	}

	peer.timersSessionDerived()
	peer.timersAnyAuthenticatedPacketTraversal()
	peer.timersAnyAuthenticatedPacketSent()

	// TODO: allocation could be avoided
	err = peer.SendBuffers([][]byte{packet})
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake response: %v", peer, err)
	}
	return err
}

func (device *Device) SendHandshakeCookie(initiatingElem *QueueHandshakeElement) error {
	device.log.Verbosef("Sending cookie response for denied handshake message for %v", initiatingElem.endpoint.DstToString())

	sender := binary.LittleEndian.Uint32(initiatingElem.packet[4:8])
	reply, err := device.cookieChecker.CreateReply(initiatingElem.packet, sender, initiatingElem.endpoint.DstToBytes())
	if err != nil {
		device.log.Errorf("Failed to create cookie reply: %v", err)
		return err
	}

	packet := make([]byte, MessageCookieReplySize)
	_ = reply.marshal(packet)
	// TODO: allocation could be avoided
	device.net.bind.Send([][]byte{packet}, initiatingElem.endpoint)

	return nil
}

func (peer *Peer) keepKeyFreshSending() {
	keypair := peer.keypairs.Current()
	if keypair == nil {
		return
	}
	nonce := keypair.sendNonce.Load()
	if nonce > RekeyAfterMessages || (keypair.isInitiator && time.Since(keypair.created) > RekeyAfterTime) {
		peer.SendHandshakeInitiation(false)
	}
}

func (device *Device) RoutineReadFromTUN() {
	defer func() {
		device.log.Verbosef("Routine: TUN reader - stopped")
		device.state.stopping.Done()
		device.queue.encryption.wg.Done()
	}()

	device.log.Verbosef("Routine: TUN reader - started")

	var (
		batchSize   = device.tun.device.BatchSize()
		readErr     error
		elems       = make([]*QueueOutboundElement, batchSize)
		bufs        = make([][]byte, batchSize)
		elemsByPeer peerBatches[QueueOutboundElementsContainer]
		count       = 0
		sizes       = make([]int, batchSize)
		offset      = MessageTransportHeaderSize
	)

	for i := range elems {
		elems[i] = device.NewOutboundElement()
		bufs[i] = elems[i].buffer[:]
	}

	defer func() {
		for _, elem := range elems {
			if elem != nil {
				device.releaseOutboundElement(elem)
			}
		}
	}()

	for {
		// read packets
		count, readErr = device.tun.device.Read(bufs, sizes, offset)
		for i := 0; i < count; i++ {
			if sizes[i] < 1 {
				continue
			}

			elem := elems[i]
			elem.packet = bufs[i][offset : offset+sizes[i]]

			// lookup peer
			var peer *Peer
			switch elem.packet[0] >> 4 {
			case 4:
				if len(elem.packet) < ipv4.HeaderLen {
					continue
				}
				dst := elem.packet[IPv4offsetDst : IPv4offsetDst+net.IPv4len]
				peer = device.allowedips.Lookup(dst)

			case 6:
				if len(elem.packet) < ipv6.HeaderLen {
					continue
				}
				dst := elem.packet[IPv6offsetDst : IPv6offsetDst+net.IPv6len]
				peer = device.allowedips.Lookup(dst)

			default:
				device.log.Verbosef("Received packet with unknown IP version")
			}

			if peer == nil {
				continue
			}
			if device.trafficBind != nil {
				elem.trafficClass = innerTrafficClass(elem.packet)
			}
			slot := elemsByPeer.slot(peer)
			if slot.container == nil {
				slot.container = device.GetOutboundElementsContainer()
			}
			slot.container.elems = append(slot.container.elems, elem)
			elems[i] = device.nextTUNElement(elem)
			bufs[i] = elems[i].buffer[:]
		}

		for _, group := range elemsByPeer.groups {
			peer, elemsForPeer := group.peer, group.container
			if peer.isRunning.Load() {
				peer.sendOrStage(elemsForPeer)
			} else {
				for _, elem := range elemsForPeer.elems {
					device.releaseOutboundElement(elem)
				}
				device.PutOutboundElementsContainer(elemsForPeer)
			}
		}
		elemsByPeer.reset()

		if readErr != nil {
			if errors.Is(readErr, tun.ErrTooManySegments) {
				// TODO: record stat for this
				// This will happen if MSS is surprisingly small (< 576)
				// coincident with reasonably high throughput.
				device.log.Verbosef("Dropped some packets from multi-segment read: %v", readErr)
				continue
			}
			if !device.isClosed() {
				if !errors.Is(readErr, os.ErrClosed) {
					device.log.Errorf("Failed to read packet from TUN device: %v", readErr)
				}
				go device.Close()
			}
			return
		}
	}
}

func (peer *Peer) StagePackets(elems *QueueOutboundElementsContainer) {
	for {
		select {
		case peer.queue.staged <- elems:
			return
		default:
		}
		select {
		case tooOld := <-peer.queue.staged:
			for _, elem := range tooOld.elems {
				peer.device.releaseOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(tooOld)
		default:
		}
	}
}

// reserveNonces claims a contiguous range without crossing the rejection
// limit, even if another sender or ExpireCurrentKeypairs races with us.
func (kp *Keypair) reserveNonces(size int) (first uint64, count int) {
	for {
		first = kp.sendNonce.Load()
		if first >= RejectAfterMessages {
			return first, 0
		}
		n := min(uint64(size), RejectAfterMessages-first)
		if kp.sendNonce.CompareAndSwap(first, first+n) {
			return first, int(n)
		}
	}
}

func (peer *Peer) SendStagedPackets() {
	peer.sendOrStage(nil)
}

// The single TUN reader can submit its batch directly when no older work
// is staged. All producers use the same nonce reservation and queue order.
func (peer *Peer) sendOrStage(direct *QueueOutboundElementsContainer) {
	if direct != nil && (len(peer.queue.staged) != 0 || !peer.device.isUp()) {
		peer.StagePackets(direct)
		direct = nil
	}
top:
	if direct == nil && (len(peer.queue.staged) == 0 || !peer.device.isUp()) {
		return
	}
	keypair := peer.keypairs.Current()
	if keypair == nil || keypair.sendNonce.Load() >= RejectAfterMessages || time.Since(keypair.created) >= RejectAfterTime {
		if direct != nil {
			// Publish before rechecking in case a new key arrived concurrently.
			peer.StagePackets(direct)
			direct = nil
			goto top
		}
		peer.SendHandshakeInitiation(false)
		return
	}
	for {
		elemsContainer := direct
		direct = nil
		if elemsContainer == nil {
			select {
			case elemsContainer = <-peer.queue.staged:
			default:
				return
			}
		}
		var elemsContainerOOO *QueueOutboundElementsContainer
		first, count := keypair.reserveNonces(len(elemsContainer.elems))
		for i, elem := range elemsContainer.elems[:count] {
			elem.nonce = first + uint64(i)
			elem.keypair = keypair
		}
		elemsContainer.Lock()
		if count < len(elemsContainer.elems) {
			elemsContainerOOO = peer.device.GetOutboundElementsContainer()
			tail := elemsContainer.elems[count:]
			elemsContainerOOO.elems = append(elemsContainerOOO.elems, tail...)
			clear(tail)
			elemsContainer.elems = elemsContainer.elems[:count]
			peer.StagePackets(elemsContainerOOO) // XXX: Out of order, but we can't front-load go chans
		}

		if len(elemsContainer.elems) == 0 {
			peer.device.PutOutboundElementsContainer(elemsContainer)
			goto top
		}

		// add to parallel and sequential queue
		if peer.isRunning.Load() {
			peer.queue.outbound.c <- elemsContainer
			peer.device.queue.encryption.c <- elemsContainer
		} else {
			for _, elem := range elemsContainer.elems {
				peer.device.releaseOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(elemsContainer)
		}

		if elemsContainerOOO != nil {
			goto top
		}
	}
}

func (peer *Peer) FlushStagedPackets() {
	for {
		select {
		case elemsContainer := <-peer.queue.staged:
			for _, elem := range elemsContainer.elems {
				peer.device.releaseOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(elemsContainer)
		default:
			return
		}
	}
}

func calculatePaddingSize(packetSize, mtu int) int {
	lastUnit := packetSize
	if mtu == 0 {
		return ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1)) - lastUnit
	}
	if lastUnit > mtu {
		lastUnit %= mtu
	}
	paddedSize := min(((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1)), mtu)
	return paddedSize - lastUnit
}

/* Encrypts the elements in the queue
 * and marks them for sequential consumption (by releasing the mutex)
 *
 * Obs. One instance per core
 */
func (device *Device) RoutineEncryption(id int) {
	var paddingZeros [PaddingMultiple]byte
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: encryption worker %d - stopped", id)
	device.log.Verbosef("Routine: encryption worker %d - started", id)

	for elemsContainer := range device.queue.encryption.c {
		for _, elem := range elemsContainer.elems {
			// populate header fields
			header := elem.small[:MessageTransportHeaderSize]
			if elem.buffer != nil {
				header = elem.buffer[:MessageTransportHeaderSize]
			} else if elem.mtu != nil {
				header = elem.mtu[:MessageTransportHeaderSize]
			}

			fieldType := header[0:4]
			fieldReceiver := header[4:8]
			fieldNonce := header[8:16]

			binary.LittleEndian.PutUint32(fieldType, MessageTransportType)
			binary.LittleEndian.PutUint32(fieldReceiver, elem.keypair.remoteIndex)
			binary.LittleEndian.PutUint64(fieldNonce, elem.nonce)

			// pad content to multiple of 16
			paddingSize := calculatePaddingSize(len(elem.packet), int(device.tun.mtu.Load()))
			elem.packet = append(elem.packet, paddingZeros[:paddingSize]...)

			// encrypt content and release to consumer

			binary.LittleEndian.PutUint64(nonce[4:], elem.nonce)
			elem.packet = elem.keypair.send.Seal(
				header,
				nonce[:],
				elem.packet,
				nil,
			)
		}
		elemsContainer.Unlock()
	}
}

func (peer *Peer) RoutineSequentialSender(maxBatchSize int) {
	device := peer.device
	defer func() {
		defer device.log.Verbosef("%v - Routine: sequential sender - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential sender - started", peer)

	bufs := make([][]byte, 0, maxBatchSize)
	var classes []byte
	if device.trafficBind != nil {
		classes = make([]byte, 0, maxBatchSize)
	}

	// Do not wait for additional packets or exceed the bind's send limit.
	canPair := device.net.bind.BatchSize() >= 2
	var pending *QueueOutboundElementsContainer
	var stop bool
	for !stop {
		elemsContainer := pending
		pending = nil
		if elemsContainer == nil {
			elemsContainer = <-peer.queue.outbound.c
		}
		bufs = bufs[:0]
		classes = classes[:0]
		if elemsContainer == nil {
			return
		}
		if !peer.isRunning.Load() {
			// peer has been stopped; return re-usable elems to the shared pool.
			// This is an optimization only. It is possible for the peer to be stopped
			// immediately after this check, in which case, elem will get processed.
			// The timers and SendBuffers code are resilient to a few stragglers.
			// TODO: rework peer shutdown order to ensure
			// that we never accidentally keep timers alive longer than necessary.
			elemsContainer.Lock()
			for _, elem := range elemsContainer.elems {
				device.releaseOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
			continue
		}
		dataSent := false
		mask := byte(0xff)
		if classes != nil && !peer.SendsECN() {
			mask = 0xfc
		}
		elemsContainer.Lock()
		if canPair && len(elemsContainer.elems) == 1 {
			pending, stop = device.pairReady(elemsContainer, peer.queue.outbound.c)
		}
		for _, elem := range elemsContainer.elems {
			if len(elem.packet) != MessageKeepaliveSize {
				dataSent = true
			}
			bufs = append(bufs, elem.packet)
			if classes != nil {
				classes = append(classes, elem.trafficClass&mask)
			}
		}

		peer.timersAnyAuthenticatedPacketTraversal()
		peer.timersAnyAuthenticatedPacketSent()

		err := peer.sendBuffers(bufs, classes)
		if dataSent {
			peer.timersDataSent()
		}
		for _, elem := range elemsContainer.elems {
			device.releaseOutboundElement(elem)
		}
		device.PutOutboundElementsContainer(elemsContainer)
		if err != nil {
			if errGSO, ok := errors.AsType[conn.ErrUDPGSODisabled](err); ok {
				device.log.Verbosef(err.Error())
				err = errGSO.RetryErr
			}
		}
		if err != nil {
			device.log.Errorf("%v - Failed to send data packets: %v", peer, err)
			continue
		}

		peer.keepKeyFreshSending()
	}
}

// pairReady combines two single packets only when both are already encrypted.
// Keep a larger or unfinished batch at the front of the queue for the next send.
func (device *Device) pairReady(head *QueueOutboundElementsContainer, queue <-chan *QueueOutboundElementsContainer) (pending *QueueOutboundElementsContainer, stop bool) {
	select {
	case next := <-queue:
		if next == nil {
			return nil, true
		}
		if !next.TryLock() {
			return next, false
		}
		if len(next.elems) != 1 {
			next.Unlock()
			return next, false
		}
		head.elems = append(head.elems, next.elems[0])
		device.PutOutboundElementsContainer(next)
	default:
	}
	return nil, false
}
