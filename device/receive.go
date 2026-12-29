/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type QueueHandshakeElement struct {
	msgType  uint32
	packet   []byte
	endpoint conn.Endpoint
	buffer   *[MaxMessageSize]byte
}

type mediumBuffer [8192]byte

type QueueInboundElement struct {
	mtu      *mtuBuffer
	medium   *mediumBuffer
	buffer   *[MaxMessageSize]byte
	packet   []byte
	counter  uint64
	keypair  *Keypair
	endpoint conn.Endpoint
	small    [256]byte
}

type QueueInboundElementsContainer struct {
	sync.Mutex
	elems []*QueueInboundElement
}

// clearPointers clears elem fields that contain pointers.
// This makes the garbage collector's life easier and
// avoids accidentally keeping other objects around unnecessarily.
// It also reduces the possible collateral damage from use-after-free bugs.
func (elem *QueueInboundElement) clearPointers() {
	elem.buffer = nil
	elem.mtu = nil
	elem.medium = nil
	elem.packet = nil
	elem.keypair = nil
	elem.endpoint = nil
}

/* Called when a new authenticated message has been received
 *
 * NOTE: Not thread safe, but called by sequential receiver!
 */
func (peer *Peer) keepKeyFreshReceiving() {
	if peer.timers.sentLastMinuteHandshake.Load() {
		return
	}
	keypair := peer.keypairs.Current()
	if keypair != nil && keypair.isInitiator && time.Since(keypair.created) > (RejectAfterTime-KeepaliveTimeout-RekeyTimeout) {
		peer.timers.sentLastMinuteHandshake.Store(true)
		peer.SendHandshakeInitiation(false)
	}
}

/* Receives incoming datagrams for the device
 *
 * Every time the bind is updated a new routine is started for
 * IPv4 and IPv6 (separately)
 */
func (device *Device) RoutineReceiveIncoming(maxBatchSize int, recv conn.ReceiveFunc) {
	recvName := recv.PrettyName()
	defer func() {
		device.log.Verbosef("Routine: receive incoming %s - stopped", recvName)
		device.queue.decryption.wg.Done()
		device.queue.handshake.wg.Done()
		device.net.stopping.Done()
	}()

	device.log.Verbosef("Routine: receive incoming %s - started", recvName)

	var groups peerBatches[QueueInboundElementsContainer]
	depth := 0
	if b, ok := device.net.bind.(interface{ ReceiveBatchQueue() int }); ok {
		depth = b.ReceiveBatchQueue()
	}
	device.readBatches(maxBatchSize, depth, recv, func(batch *receiveBatch) {
		device.processIncoming(batch, &groups)
	})
}

type receiveBatch struct {
	buffers   []*[MaxMessageSize]byte
	bufs      [][]byte
	sizes     []int
	endpoints []conn.Endpoint
	count     int
}

func (device *Device) newReceiveBatch(size int) *receiveBatch {
	b := &receiveBatch{
		buffers:   make([]*[MaxMessageSize]byte, size),
		bufs:      make([][]byte, size),
		sizes:     make([]int, size),
		endpoints: make([]conn.Endpoint, size),
	}
	for i := range b.buffers {
		b.buffers[i] = device.GetMessageBuffer()
		b.bufs[i] = b.buffers[i][:]
	}
	return b
}

func (device *Device) releaseReceiveBatch(b *receiveBatch) {
	for _, buf := range b.buffers {
		device.PutMessageBuffer(buf)
	}
}

// receiveRing has one producer. The worker and the reader take turns
// draining it, so only one goroutine accesses peer state at a time.
// Publishing tail transfers a batch to the consumer. Advancing head
// returns its buffers to the reader after processing.
type receiveRing struct {
	slots      []*receiveBatch
	head, tail atomic.Uint64
	consumer   chan struct{}
	wake       chan struct{}
}

func (q *receiveRing) drain(process func(*receiveBatch)) {
	q.consumer <- struct{}{}
	defer func() { <-q.consumer }()
	// Bound the work to the batches available at entry.
	end := q.tail.Load()
	for i := q.head.Load(); i != end; i++ {
		process(q.slots[i%uint64(len(q.slots))])
		q.head.Store(i + 1)
	}
}

// readBatches keeps one reader and one ordered consumer per receive function.
// At most depth batches are pending or being processed, plus the active read.
// If the consumer falls behind, drain in order and process inline until idle.
func (device *Device) readBatches(size, depth int, recv conn.ReceiveFunc, process func(*receiveBatch)) {
	b := device.newReceiveBatch(size)
	var q *receiveRing
	if depth > 0 {
		q = &receiveRing{
			slots:    make([]*receiveBatch, depth),
			wake:     make(chan struct{}, 1),
			consumer: make(chan struct{}, 1),
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range q.wake {
				q.drain(process)
			}
		}()
		defer func() {
			close(q.wake)
			<-done
			for _, batch := range q.slots {
				if batch != nil {
					device.releaseReceiveBatch(batch)
				}
			}
		}()
	}
	defer func() { device.releaseReceiveBatch(b) }()
	deathSpiral := 0

	var inline bool
	for {
		var start time.Time
		// Full reads suggest a backlog even after a scheduling pause.
		// Start timing only after a short read. A single-slot bind cannot
		// distinguish a short batch, so it always uses the idle timer.
		if inline && (size == 1 || b.count < size) {
			start = time.Now()
		}
		count, err := recv(b.bufs, b.sizes, b.endpoints)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			device.log.Verbosef("Failed to receive %s packet: %v", recv.PrettyName(), err)
			if neterr, ok := err.(net.Error); ok && !neterr.Temporary() {
				return
			}
			if deathSpiral < 10 {
				deathSpiral++
				time.Sleep(time.Second / 3)
				continue
			}
			return
		}
		deathSpiral = 0

		b.count = count
		if depth == 0 || inline {
			// Resume read-ahead on the next burst, after an idle receive.
			if !start.IsZero() && (size == 1 || count < size) && time.Since(start) >= 5*time.Millisecond {
				inline = false
			}
			process(b)
			continue
		}
		tail := q.tail.Load()
		pending := tail - q.head.Load()
		if pending == 0 && count < size {
			// No earlier batch owns the peer state. Avoid waking a worker
			// for sparse traffic.
			process(b)
			continue
		}
		if pending == uint64(depth) {
			// If the worker has not run yet, drain its backlog ourselves.
			q.drain(process)
			process(b)
			inline = true
			continue
		}
		idx := tail % uint64(depth)
		b, q.slots[idx] = q.slots[idx], b
		q.tail.Store(tail + 1)
		// A queued notification covers every batch published before it is read.
		select {
		case q.wake <- struct{}{}:
		default:
		}
		if b == nil {
			b = device.newReceiveBatch(size)
		}
	}
}

func (device *Device) processIncoming(batch *receiveBatch, elemsByPeer *peerBatches[QueueInboundElementsContainer]) {
	bufsArrs, bufs, sizes, endpoints, count := batch.buffers, batch.bufs, batch.sizes, batch.endpoints, batch.count
	// handle each packet in the batch
	for i := 0; i < count; i++ {
		size := sizes[i]
		if size < MinMessageSize {
			continue
		}

		// check size of packet

		packet := bufsArrs[i][:size]
		msgType := binary.LittleEndian.Uint32(packet[:4])

		switch msgType {

		// check if transport

		case MessageTransportType:

			// check size

			if len(packet) < MessageTransportSize {
				continue
			}

			// Admit consecutive transport packets with the same receiver as
			// one unit. Inspect the entire run before checking its key age.
			first := i
			header := binary.LittleEndian.Uint64(packet)
			for i+1 < count && sizes[i+1] >= MessageTransportSize &&
				binary.LittleEndian.Uint64(bufsArrs[i+1][:8]) == header {
				i++
			}
			value := device.indexTable.Lookup(binary.LittleEndian.Uint32(packet[MessageTransportOffsetReceiver:]))
			keypair := value.keypair
			if keypair == nil || time.Since(keypair.created) > RejectAfterTime {
				continue
			}
			slot := elemsByPeer.slot(value.peer)
			if slot.container == nil {
				slot.container = device.GetInboundElementsContainer()
				slot.container.Lock()
			}
			for j := first; j <= i; j++ {
				elem := device.GetInboundElement()
				size := sizes[j]
				packet := bufsArrs[j][:size]
				// A large batch would otherwise pin one full GRO buffer per
				// packet while it waits for decryption and the TUN writer.
				switch {
				case size <= len(elem.small):
					elem.packet = elem.small[:size]
					copy(elem.packet, packet)
				case MaxMessageSize > len(mtuBuffer{}) && size <= len(mtuBuffer{}):
					elem.mtu = device.pool.mtuBuffers.Get().(*mtuBuffer)
					elem.packet = elem.mtu[:size]
					copy(elem.packet, packet)
				case MaxMessageSize > len(mediumBuffer{}) && size <= len(mediumBuffer{}):
					elem.medium = device.pool.mediumBuffers.Get().(*mediumBuffer)
					elem.packet = elem.medium[:size]
					copy(elem.packet, packet)
				default:
					elem.packet = packet
					elem.buffer = bufsArrs[j]
					bufsArrs[j] = device.GetMessageBuffer()
					bufs[j] = bufsArrs[j][:]
				}
				elem.keypair = keypair
				elem.endpoint = endpoints[j]
				elem.counter = 0
				slot.container.elems = append(slot.container.elems, elem)
			}
			continue

		// otherwise it is a fixed size & handshake related packet

		case MessageInitiationType:
			if len(packet) != MessageInitiationSize {
				continue
			}

		case MessageResponseType:
			if len(packet) != MessageResponseSize {
				continue
			}

		case MessageCookieReplyType:
			if len(packet) != MessageCookieReplySize {
				continue
			}

		default:
			device.log.Verbosef("Received message with unknown type")
			continue
		}

		select {
		case device.queue.handshake.c <- QueueHandshakeElement{
			msgType:  msgType,
			buffer:   bufsArrs[i],
			packet:   packet,
			endpoint: endpoints[i],
		}:
			bufsArrs[i] = device.GetMessageBuffer()
			bufs[i] = bufsArrs[i][:]
		default:
		}
	}
	for _, group := range elemsByPeer.groups {
		peer, elemsContainer := group.peer, group.container
		if peer.isRunning.Load() {
			peer.queue.inbound.c <- elemsContainer
			device.queue.decryption.c <- elemsContainer
		} else {
			for _, elem := range elemsContainer.elems {
				device.releaseInboundElement(elem)
			}
			device.PutInboundElementsContainer(elemsContainer)
		}
	}
	elemsByPeer.reset()
}

func (device *Device) RoutineDecryption(id int) {
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: decryption worker %d - stopped", id)
	device.log.Verbosef("Routine: decryption worker %d - started", id)

	for elemsContainer := range device.queue.decryption.c {
		for _, elem := range elemsContainer.elems {
			// split message into fields
			counter := elem.packet[MessageTransportOffsetCounter:MessageTransportOffsetContent]
			content := elem.packet[MessageTransportOffsetContent:]

			// decrypt and release to consumer
			var err error
			elem.counter = binary.LittleEndian.Uint64(counter)
			// copy counter to nonce
			binary.LittleEndian.PutUint64(nonce[0x4:0xc], elem.counter)
			elem.packet, err = elem.keypair.receive.Open(
				content[:0],
				nonce[:],
				content,
				nil,
			)
			if err != nil {
				elem.packet = nil
			}
		}
		elemsContainer.Unlock()
	}
}

/* Handles incoming packets related to handshake
 */
func (device *Device) RoutineHandshake(id int) {
	defer func() {
		device.log.Verbosef("Routine: handshake worker %d - stopped", id)
		device.queue.encryption.wg.Done()
	}()
	device.log.Verbosef("Routine: handshake worker %d - started", id)

	for elem := range device.queue.handshake.c {

		// handle cookie fields and ratelimiting

		switch elem.msgType {

		case MessageCookieReplyType:

			// unmarshal packet

			var reply MessageCookieReply
			err := reply.unmarshal(elem.packet)
			if err != nil {
				device.log.Verbosef("Failed to decode cookie reply")
				goto skip
			}

			// lookup peer from index

			entry := device.indexTable.Lookup(reply.Receiver)

			if entry.peer == nil {
				goto skip
			}

			// consume reply

			if peer := entry.peer; peer.isRunning.Load() {
				device.log.Verbosef("Receiving cookie response from %s", elem.endpoint.DstToString())
				if !peer.cookieGenerator.ConsumeReply(&reply) {
					device.log.Verbosef("Could not decrypt invalid cookie response")
				}
			}

			goto skip

		case MessageInitiationType, MessageResponseType:

			// check mac fields and maybe ratelimit

			if !device.cookieChecker.CheckMAC1(elem.packet) {
				device.log.Verbosef("Received packet with invalid mac1")
				goto skip
			}

			// endpoints destination address is the source of the datagram

			if device.IsUnderLoad() {

				// verify MAC2 field

				if !device.cookieChecker.CheckMAC2(elem.packet, elem.endpoint.DstToBytes()) {
					device.SendHandshakeCookie(&elem)
					goto skip
				}

				// check ratelimiter

				if !device.rate.limiter.Allow(elem.endpoint.DstIP()) {
					goto skip
				}
			}

		default:
			device.log.Errorf("Invalid packet ended up in the handshake queue")
			goto skip
		}

		// handle handshake initiation/response content

		switch elem.msgType {
		case MessageInitiationType:

			// unmarshal

			var msg MessageInitiation
			err := msg.unmarshal(elem.packet)
			if err != nil {
				device.log.Errorf("Failed to decode initiation message")
				goto skip
			}

			// consume initiation

			peer := device.ConsumeMessageInitiation(&msg)
			if peer == nil {
				device.log.Verbosef("Received invalid initiation message from %s", elem.endpoint.DstToString())
				goto skip
			}

			// update timers

			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()

			// update endpoint
			peer.SetEndpointFromPacket(elem.endpoint)

			device.log.Verbosef("%v - Received handshake initiation", peer)
			peer.rxBytes.Add(uint64(len(elem.packet)))

			peer.SendHandshakeResponse()

		case MessageResponseType:

			// unmarshal

			var msg MessageResponse
			err := msg.unmarshal(elem.packet)
			if err != nil {
				device.log.Errorf("Failed to decode response message")
				goto skip
			}

			// consume response

			peer := device.ConsumeMessageResponse(&msg)
			if peer == nil {
				device.log.Verbosef("Received invalid response message from %s", elem.endpoint.DstToString())
				goto skip
			}

			// update endpoint
			peer.SetEndpointFromPacket(elem.endpoint)

			device.log.Verbosef("%v - Received handshake response", peer)
			peer.rxBytes.Add(uint64(len(elem.packet)))

			// update timers

			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()

			// derive keypair

			err = peer.BeginSymmetricSession()

			if err != nil {
				device.log.Errorf("%v - Failed to derive keypair: %v", peer, err)
				goto skip
			}

			peer.timersSessionDerived()
			peer.timersHandshakeComplete()
			peer.SendKeepalive()
		}
	skip:
		device.PutMessageBuffer(elem.buffer)
	}
}

// The TUN grows only the heads of packets that actually coalesce.
func (elem *QueueInboundElement) tunBuffer() []byte {
	n := MessageTransportOffsetContent + len(elem.packet)
	switch {
	case elem.buffer != nil:
		return elem.buffer[:n]
	case elem.medium != nil:
		return elem.medium[:n]
	case elem.mtu != nil:
		return elem.mtu[:n]
	default:
		return elem.small[:n]
	}
}

func (peer *Peer) RoutineSequentialReceiver(maxBatchSize int) {
	device := peer.device
	defer func() {
		device.log.Verbosef("%v - Routine: sequential receiver - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential receiver - started", peer)

	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.inbound.c {
		if elemsContainer == nil {
			return
		}
		elemsContainer.Lock()
		validTailPacket := -1
		dataPacketReceived := false
		rxBytesLen := uint64(0)
		for i, elem := range elemsContainer.elems {
			if elem.packet == nil {
				// decryption failed
				continue
			}

			if !elem.keypair.replayFilter.ValidateCounter(elem.counter, RejectAfterMessages) {
				continue
			}

			validTailPacket = i
			if peer.ReceivedWithKeypair(elem.keypair) {
				peer.SetEndpointFromPacket(elem.endpoint)
				peer.timersHandshakeComplete()
				peer.SendStagedPackets()
			}
			rxBytesLen += uint64(len(elem.packet) + MinMessageSize)

			if len(elem.packet) == 0 {
				device.log.Verbosef("%v - Receiving keepalive packet", peer)
				continue
			}
			dataPacketReceived = true

			switch elem.packet[0] >> 4 {
			case 4:
				if len(elem.packet) < ipv4.HeaderLen {
					continue
				}
				field := elem.packet[IPv4offsetTotalLength : IPv4offsetTotalLength+2]
				length := binary.BigEndian.Uint16(field)
				if int(length) > len(elem.packet) || int(length) < ipv4.HeaderLen {
					continue
				}
				elem.packet = elem.packet[:length]
				src := elem.packet[IPv4offsetSrc : IPv4offsetSrc+net.IPv4len]
				if device.allowedips.Lookup(src) != peer {
					device.log.Verbosef("IPv4 packet with disallowed source address from %v", peer)
					continue
				}

			case 6:
				if len(elem.packet) < ipv6.HeaderLen {
					continue
				}
				field := elem.packet[IPv6offsetPayloadLength : IPv6offsetPayloadLength+2]
				length := uint32(binary.BigEndian.Uint16(field))
				length += ipv6.HeaderLen
				if int(length) > len(elem.packet) {
					continue
				}
				elem.packet = elem.packet[:length]
				src := elem.packet[IPv6offsetSrc : IPv6offsetSrc+net.IPv6len]
				if device.allowedips.Lookup(src) != peer {
					device.log.Verbosef("IPv6 packet with disallowed source address from %v", peer)
					continue
				}

			default:
				device.log.Verbosef("Packet with invalid IP version from %v", peer)
				continue
			}

			if device.trafficBind != nil && device.trafficBind.TrafficClassMask()&3 != 0 {
				if ep, ok := elem.endpoint.(interface{ ReceivedECN() byte }); ok && !decapsulateECN(elem.packet, ep.ReceivedECN()) {
					continue
				}
			}
			bufs = append(bufs, elem.tunBuffer())
		}

		peer.rxBytes.Add(rxBytesLen)
		if validTailPacket >= 0 {
			peer.SetEndpointFromPacket(elemsContainer.elems[validTailPacket].endpoint)
			peer.keepKeyFreshReceiving()
			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()
		}
		if dataPacketReceived {
			peer.timersDataReceived()
		}
		if len(bufs) > 0 {
			_, err := device.tun.device.Write(bufs, MessageTransportOffsetContent)
			if err != nil && !device.isClosed() {
				device.log.Errorf("Failed to write packets to TUN device: %v", err)
			}
		}
		for _, elem := range elemsContainer.elems {
			device.releaseInboundElement(elem)
		}
		bufs = bufs[:0]
		device.PutInboundElementsContainer(elemsContainer)
	}
}
