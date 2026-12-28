//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"runtime/metrics"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
)

// The runtime samples runnable goroutines process-wide. This is a lower
// bound on the worst sampled delay, not a per-flow or per-thread measure.
func schedulerSnapshot() *metrics.Float64Histogram {
	s := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
	metrics.Read(s)
	return s[0].Value.Float64Histogram()
}

func schedulerDelay(before, after *metrics.Float64Histogram) time.Duration {
	for i := len(after.Counts) - 1; i > 0; i-- {
		if after.Counts[i] > before.Counts[i] {
			return time.Duration(after.Buckets[i] * float64(time.Second))
		}
	}
	return 0
}

// Each stage has its own worker. Keep their counters on separate cache lines
// and update once per batch. Only the diagnostic benchmark pays this cost.
type stageCounter struct {
	atomic.Uint64
	_ [56]byte
}

type stagePath struct {
	piggyback                             bool
	tunRead, bindSend, bindRecv, tunWrite stageCounter
	innerSize, outerSize                  int
	firstPort, endPort                    uint16
	portOffset                            int
	firstRead, firstWrite                 []atomic.Pointer[stageArrival]
}

type stageArrival struct {
	id uint64
	at time.Time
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
		firstWrite: make([]atomic.Pointer[stageArrival], streams),
		firstRead:  make([]atomic.Pointer[stageArrival], streams),
	}
}

func (p *stagePath) markFirst(records []atomic.Pointer[stageArrival], packet []byte) {
	if len(packet) < 36 {
		return
	}
	first := &records[binary.BigEndian.Uint16(packet[p.portOffset:])-p.firstPort]
	if first.Load() == nil {
		first.CompareAndSwap(nil, &stageArrival{binary.LittleEndian.Uint64(packet[28:]), time.Now()})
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

// The optional two-counter trailer adds exactly one WireGuard padding
// block for both tested payload sizes, which remain below the tunnel MTU.
const feedbackTrailer = 16

func (p *stagePath) matchesSize(n, base int) bool {
	return n == base || (p.piggyback && n == base+feedbackTrailer)
}

// loadSockets uses IPv4 UDP without options. Ignore address setup, echo,
// socket warmups and traffic from previous streams.
func (p *stagePath) inner(packet []byte) bool {
	if !p.matchesSize(len(packet), p.innerSize) || packet[0] != 0x45 || packet[9] != 17 {
		return false
	}
	port := binary.BigEndian.Uint16(packet[p.portOffset:])
	return port >= p.firstPort && port < p.endPort
}

// The outer header cannot identify UDP ports. Use the isolated pair's
// padded data size and type to exclude handshakes and keepalives.
func (p *stagePath) outer(packet []byte) bool {
	return p.matchesSize(len(packet), p.outerSize) && binary.LittleEndian.Uint32(packet) == MessageTransportType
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
			if p.inner(bufs[i][offset : offset+sizes[i]]) {
				count++
				p.markFirst(p.firstRead, bufs[i][offset:offset+sizes[i]])
			}
		}
		p.tunRead.Add(count)
	}
	return n, err
}

func (t stageTun) Write(bufs [][]byte, offset int) (int, error) {
	p := t.in.Load()
	var count uint64
	if p != nil {
		for _, buf := range bufs {
			if p.inner(buf[offset:]) {
				count++
				p.markFirst(p.firstWrite, buf[offset:])
			}
		}
	}
	n, err := t.Device.Write(bufs, offset)
	// Wintun includes full-ring drops among consumed packets.
	if p != nil {
		for _, buf := range bufs[n:] {
			if p.inner(buf[offset:]) {
				count--
			}
		}
		p.tunWrite.Add(count)
	}
	return n, err
}

func TestWintunFirstArrival(t *testing.T) {
	p := newStagePath(64, 31000, 4, true)
	packet := make([]byte, p.innerSize)
	for _, id := range []uint64{41, 5} {
		binary.BigEndian.PutUint16(packet[22:], 31002)
		binary.LittleEndian.PutUint64(packet[28:], id)
		p.markFirst(p.firstRead, packet)
	}
	if got := p.firstRead[2].Load(); got == nil || got.id != 41 || got.at.IsZero() {
		t.Fatalf("first read was overwritten: %v", got)
	}
	if p.firstWrite[2].Load() != nil || p.firstRead[0].Load() != nil {
		t.Fatal("unrelated flow or stage was marked")
	}
}

func TestWintunSchedulerDelay(t *testing.T) {
	before := &metrics.Float64Histogram{Buckets: []float64{-1, 0, 0.25, 0.5, 1}, Counts: []uint64{0, 0, 1, 3}}
	after := &metrics.Float64Histogram{Buckets: before.Buckets, Counts: []uint64{0, 3, 2, 3}}
	if d := schedulerDelay(before, after); d != 250*time.Millisecond {
		t.Fatalf("delay=%v", d)
	}
	if d := schedulerDelay(after, after); d != 0 {
		t.Fatalf("no new samples: delay=%v", d)
	}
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
					if p.outer(bufs[i][:sizes[i]]) {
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

func TestPiggybackStageSizes(t *testing.T) {
	for _, size := range []int{64, 1300} {
		p := newStagePath(size, 31000, 1, true)
		trailer := newStagePath(size+feedbackTrailer, 31000, 1, true)
		standalone := newStagePath(24, 31000, 1, true)
		if p.matchesSize(trailer.outerSize, p.outerSize) {
			t.Fatal("unexpected trailer in ordinary profile")
		}
		p.piggyback = true
		for _, path := range []*stagePath{p, trailer, standalone} {
			want := path != standalone
			if p.matchesSize(path.innerSize, p.innerSize) != want || p.matchesSize(path.outerSize, p.outerSize) != want {
				t.Fatalf("incorrect stage counts for %d-byte payload with inner length %d", size, path.innerSize)
			}
		}
	}
}

func (s stageBind) ReceiveBatchQueue() int {
	if b, ok := s.Bind.(interface{ ReceiveBatchQueue() int }); ok {
		return b.ReceiveBatchQueue()
	}
	return 0
}
