//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"sync/atomic"
	"testing"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
)

// Each stage has its own worker. Keep their counters on separate cache lines
// and update once per batch. Only the diagnostic benchmark pays this cost.
type stageCounter struct {
	atomic.Uint64
	_ [56]byte
}

type stagePath struct {
	tunRead, bindSend, bindRecv, tunWrite stageCounter
	innerSize, outerSize                  int
	firstPort, endPort                    uint16
	portOffset                            int
}

func newStagePath(size int, port uint16, streams int, tx bool) *stagePath {
	inner := size + 20 + 8
	offset := 20 // server source port for Windows receive
	if tx {
		offset += 2 // server destination port for Windows send
	}
	return &stagePath{
		innerSize: inner, outerSize: inner + calculatePaddingSize(inner, 1420) + MessageTransportSize,
		firstPort: port, endPort: port + uint16(streams), portOffset: offset,
	}
}

func (p *stagePath) report(b *testing.B, prefix string) {
	read, send, recv, write := p.tunRead.Load(), p.bindSend.Load(), p.bindRecv.Load(), p.tunWrite.Load()
	b.ReportMetric(float64(read), prefix+"-tun-read")
	b.ReportMetric(float64(send), prefix+"-bind-send")
	b.ReportMetric(float64(recv), prefix+"-bind-recv")
	b.ReportMetric(float64(write), prefix+"-tun-write")
	if b.Failed() {
		b.Logf("%s: tun-read=%d bind-send=%d bind-recv=%d tun-write=%d", prefix, read, send, recv, write)
	}
}

// loadSockets uses IPv4 UDP without options. Ignore address setup, echo,
// socket warmups and traffic from previous streams.
func (p *stagePath) inner(packet []byte) bool {
	if len(packet) != p.innerSize || packet[0] != 0x45 || packet[9] != 17 {
		return false
	}
	port := binary.BigEndian.Uint16(packet[p.portOffset:])
	return port >= p.firstPort && port < p.endPort
}

// The outer header cannot identify UDP ports. Use the isolated pair's
// padded data size and type to exclude handshakes and keepalives.
func (p *stagePath) outer(packet []byte) bool {
	return len(packet) == p.outerSize && binary.LittleEndian.Uint32(packet) == MessageTransportType
}

type stageTun struct {
	tun.Device
	out, in *atomic.Pointer[stagePath]
}

func (t stageTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	if p := t.out.Load(); p != nil {
		var count uint64
		for i := range n {
			if sizes[i] == p.innerSize && p.inner(bufs[i][offset:offset+sizes[i]]) {
				count++
			}
		}
		p.tunRead.Add(count)
	}
	return n, err
}

func (t stageTun) Write(bufs [][]byte, offset int) (int, error) {
	n, err := t.Device.Write(bufs, offset)
	// Wintun includes full-ring drops among consumed packets.
	if p := t.in.Load(); p != nil {
		var count uint64
		for i := range n {
			if p.inner(bufs[i][offset:]) {
				count++
			}
		}
		p.tunWrite.Add(count)
	}
	return n, err
}

type stageBind struct {
	conn.Bind
	conn.BindSocketToInterface
	out, in *atomic.Pointer[stagePath]
}

func (s stageBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := s.Bind.Open(port)
	for i, receive := range fns {
		fns[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := receive(bufs, sizes, eps)
			if p := s.in.Load(); p != nil {
				var count uint64
				for i := range n {
					if sizes[i] == p.outerSize && p.outer(bufs[i][:sizes[i]]) {
						count++
					}
				}
				p.bindRecv.Add(count)
			}
			return n, err
		}
	}
	return fns, actual, err
}

func (s stageBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if err := s.Bind.Send(bufs, ep); err != nil {
		// Bind.Send cannot report how many packets succeeded on error.
		return err
	}
	if p := s.out.Load(); p != nil {
		var count uint64
		for _, packet := range bufs {
			if p.outer(packet) {
				count++
			}
		}
		p.bindSend.Add(count)
	}
	return nil
}

func TestWintunStageFilters(t *testing.T) {
	tx := newStagePath(64, 31000, 4, true)
	rx := newStagePath(64, 31000, 4, false)
	packet := make([]byte, 20+8+64)
	packet[0], packet[9] = 0x45, 17
	binary.BigEndian.PutUint16(packet[20:], 31004)
	binary.BigEndian.PutUint16(packet[22:], 31003)
	if !tx.inner(packet) || rx.inner(packet) || tx.inner(packet[:29]) {
		t.Fatal("incorrect filter for Windows send or socket warmup")
	}
	binary.BigEndian.PutUint16(packet[20:], 31000)
	binary.BigEndian.PutUint16(packet[22:], 30999)
	if tx.inner(packet) || !rx.inner(packet) {
		t.Fatal("incorrect filter for Windows receive")
	}
	packet[9] = 6
	if rx.inner(packet) {
		t.Fatal("TCP counted as UDP")
	}

	outer := make([]byte, 96+MessageTransportSize)
	binary.LittleEndian.PutUint32(outer, MessageTransportType)
	if !tx.outer(outer) || tx.outer(outer[:MessageKeepaliveSize]) || newStagePath(1300, 31000, 4, true).outer(outer) {
		t.Fatal("incorrect padded transport size filter")
	}
	outer[0] = MessageInitiationType
	if tx.outer(outer) {
		t.Fatal("non-transport traffic counted")
	}
}
