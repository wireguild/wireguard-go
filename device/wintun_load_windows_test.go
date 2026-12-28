//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
	"github.com/wireguild/wireguard-go/udpflow"
	"golang.org/x/sys/windows"
)

// Use only APIs available on the pre-batching baseline.
func BenchmarkWintunLoad(b *testing.B) {
	// Fresh ports isolate late UDP packets and avoid TCP TIME_WAIT conflicts.
	port := uint16(31000)
	for _, network := range []string{"udp", "tcp"} {
		sizes := []int{64, 1300}
		if network == "tcp" {
			sizes = []int{32 << 10}
		}
		for _, direction := range []string{"send", "receive", "duplex"} {
			for _, streams := range []int{1, 4} {
				for _, size := range sizes {
					name := fmt.Sprintf("%s/%s/streams=%d/bytes=%d", network, direction, streams, size)
					b.Run(name, func(b *testing.B) {
						// A terminal read failure closes the adapter. Keep it
						// from invalidating subsequent UDP and TCP cases.
						p := newWintunPair(b, defaultWintun(b), conn.NewDefaultBind())
						probe := p.echo(b, false)
						verifyEcho(b, probe)
						if network == "udp" {
							p.stressProbe = probe
						}
						runWintunCase(b, p, &port, network, direction, streams, size, 0)
					})
				}
			}
		}
	}
}

// BenchmarkWintunUDP controls the offered aggregate payload rate. A target
// above the capacity of the senders will show up as a lower offered-Mbit/s.
func BenchmarkWintunUDP(b *testing.B) {
	port := uint16(31000)
	for _, streams := range []int{1, 4} {
		for _, size := range []int{64, 1300} {
			for _, mbps := range []int{10, 50, 100, 250, 500, 1000} {
				name := fmt.Sprintf("duplex/streams=%d/bytes=%d/mbps=%d", streams, size, mbps)
				b.Run(name, func(b *testing.B) {
					p := newWintunPair(b, defaultWintun(b), conn.NewDefaultBind())
					verifyEcho(b, p.echo(b, false))
					runWintunDuplex(b, p, &port, streams, size, mbps)
				})
			}
		}
	}
}

func runWintunDuplex(b *testing.B, p wintunPair, port *uint16, streams, size, mbps int) {
	runWintunCase(b, p, port, "udp", "duplex", streams, size, mbps)
}

func runWintunCase(b *testing.B, p wintunPair, port *uint16, network, direction string, streams, size, mbps int) {
	runWithSchedule(b, p, port, network, direction, streams, size, mbps, defaultLoadSchedule(network, mbps))
}

type loadSchedule struct {
	cooperative      bool
	piggyback        bool
	slow             bool
	adaptive         bool
	windowsBuffer    int
	txBurst, rxBurst uint64
	wait             func(context.Context) error
}

// All eight senders share the process with both tunnel endpoints. Windows
// UDP writes can complete synchronously for seconds without blocking. Give
// readers a turn even when the pacer grants hundreds of packets at once.
func defaultLoadSchedule(network string, _ int) loadSchedule {
	if network == "udp" {
		return loadSchedule{txBurst: 8, rxBurst: 8}
	}
	return loadSchedule{}
}

func runWithSchedule(b *testing.B, p wintunPair, port *uint16, network, direction string, streams, size, mbps int, schedule loadSchedule) {
	if observeLoad != nil {
		defer observeLoad(b, p)()
	}
	var flows []*loadFlow
	for i := range streams {
		client, server := loadSockets(b, p, network, *port)
		if schedule.windowsBuffer > 0 {
			checkWindows(b, client.(*net.UDPConn).SetReadBuffer(schedule.windowsBuffer))
		}
		(*port)++
		if direction != "receive" {
			f := &loadFlow{src: client, dst: server, tx: true, yieldEvery: schedule.txBurst}
			if schedule.cooperative {
				f.burst = new(udpflow.Burst)
			}
			if remote, ok := p.remote.tun.device.(stageTun); ok {
				path := remote.in.Load()
				f.firstWrite = &path.firstWrite[i]
				f.firstTun = &path.firstRead[i]
			}
			flows = append(flows, f)
		}
		if direction != "send" {
			flows = append(flows, &loadFlow{src: server, dst: client, backoff: schedule.wait, yieldEvery: schedule.rxBurst})
		}
	}
	for _, f := range flows {
		f.slow = schedule.slow
	}
	if schedule.adaptive {
		if network != "udp" || direction != "duplex" || size <= 24 {
			b.Fatal("adaptive load requires duplex UDP and payloads above 24 bytes")
		}
		for i := 0; i < len(flows); i += 2 {
			tx, rx := udpflow.NewSender(), udpflow.NewSender()
			flows[i].control = &loadControl{sender: tx, opposite: rx}
			flows[i+1].control = &loadControl{sender: rx, opposite: tx}
			if schedule.piggyback {
				a, b := flows[i].control, flows[i+1].control
				a.outgoing, b.outgoing = udpflow.NewPiggyback(), udpflow.NewPiggyback()
				a.incoming, b.incoming = b.outgoing, a.outgoing
			}
		}
	}
	// Arm the diagnostic peer only after the socket warmups. Its link
	// notification counts all outbound packets, including unrelated traffic.
	if remote, ok := p.remote.tun.device.(stageTun); ok {
		defer observeAdapter(b, p.local.tun.device.(stageTun).Device)()
		probe := remote.Device.(interface{ ObserveOutbound() func() (uint64, int) })
		finish := probe.ObserveOutbound()
		defer func() {
			admitted, queued := finish()
			b.ReportMetric(float64(admitted), "rx-admitted")
			b.ReportMetric(float64(queued), "rx-queued")
			if b.Failed() {
				b.Logf("gVisor outbound: admitted=%d queued=%d", admitted, queued)
			}
		}()
	}
	if network == "udp" {
		defer observeUDPReceiver(b, p)()
	}
	runWintunLoad(b, flows, size, network == "tcp", mbps)
}

// Sample after warm-up and after the drain. These counters also include
// unrelated interface traffic and can lag the test's per-flow counts.
func observeAdapter(b *testing.B, nic tun.Device) func() {
	luid := nic.(interface{ LUID() uint64 }).LUID()
	before := windows.MibIfRow2{InterfaceLuid: luid}
	checkWindows(b, windows.GetIfEntry2Ex(0, &before))
	return func() {
		after := windows.MibIfRow2{InterfaceLuid: luid}
		if err := windows.GetIfEntry2Ex(0, &after); err != nil {
			b.Errorf("Wintun counters: %v", err)
			return
		}
		for key, value := range map[string]uint64{
			"tx-if-discards": after.OutDiscards - before.OutDiscards,
			"tx-if-errors":   after.OutErrors - before.OutErrors,
			"tx-if-unicast":  after.OutUcastPkts - before.OutUcastPkts,
		} {
			b.ReportMetric(float64(value), key)
			if b.Failed() {
				b.Logf("%s=%d", key, value)
			}
		}
	}
}

func observeUDPReceiver(b *testing.B, p wintunPair) func() {
	before := p.stack.UDPReceiveErrors()
	return func() {
		errors := p.stack.UDPReceiveErrors() - before
		b.ReportMetric(float64(errors), "gvisor-udp-rejected")
		if b.Failed() {
			b.Logf("gvisor-udp-rejected=%d", errors)
		}
	}
}

func loadSockets(b testing.TB, p wintunPair, network string, port uint16) (net.Conn, net.Conn) {
	b.Helper()
	local := net.ParseIP("192.0.2.1")
	addr := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), port)
	var client, server net.Conn
	var err error
	if network == "udp" {
		client, err = net.DialUDP("udp4", &net.UDPAddr{IP: local}, net.UDPAddrFromAddrPort(addr))
		checkWindows(b, err)
		b.Cleanup(func() { client.Close() })
		from := client.LocalAddr().(*net.UDPAddr).AddrPort()
		server, err = p.stack.DialUDPAddrPort(addr, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
		checkWindows(b, err)
	} else {
		listener, err := p.stack.ListenTCPAddrPort(addr)
		checkWindows(b, err)
		defer listener.Close()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: local}, Timeout: 10 * time.Second}
		client, err = d.Dial("tcp4", addr.String())
		checkWindows(b, err)
		b.Cleanup(func() { client.Close() })
		timer := time.AfterFunc(10*time.Second, listener.Shutdown)
		defer timer.Stop()
		server, err = listener.Accept()
		checkWindows(b, err)
	}
	b.Cleanup(func() { server.Close() })

	// Establish Windows firewall state for inbound UDP and warm up both paths.
	for _, c := range []net.Conn{client, server} {
		checkWindows(b, c.SetDeadline(time.Now().Add(10*time.Second)))
	}
	for _, pair := range [][2]net.Conn{{client, server}, {server, client}} {
		_, err := pair[0].Write([]byte{1})
		checkWindows(b, err)
		var buf [1]byte
		_, err = io.ReadFull(pair[1], buf[:])
		checkWindows(b, err)
		if buf[0] != 1 {
			b.Fatal("invalid warmup byte")
		}
	}
	checkWindows(b, client.SetDeadline(time.Time{}))
	checkWindows(b, server.SetDeadline(time.Time{}))
	return client, server
}

// Optional diagnostics for branches exposing native queue counters.
var observeLoad func(*testing.B, wintunPair) func()

type loadFlow struct {
	burst                    *udpflow.Burst
	lateDelays               []time.Duration
	delays                   []time.Duration
	slow                     bool
	control                  *loadControl
	yieldEvery               uint64
	firstWrite               *atomic.Pointer[stageArrival]
	firstTun                 *atomic.Pointer[stageArrival]
	firstSend                time.Time
	backoff                  func(context.Context) error
	src, dst                 net.Conn
	tx                       bool // relative to the Windows host
	issued                   atomic.Uint64
	firstRead, firstDelivery time.Time
	firstID                  uint64
	measured, delivered      uint64 // receiver only, read after drain
}

func (f *loadFlow) send(ctx context.Context, stop *atomic.Bool, packet []byte, tcp bool, epoch time.Time, pace udpPacer) error {
	var credit int64
	var original [8]byte
	if len(packet) >= 24 {
		copy(original[:], packet[16:24])
	}
	if f.control != nil && f.control.incoming != nil {
		packet = slices.Grow(packet, feedbackTrailer)
	}
	for !stop.Load() {
		if pace.mbps != 0 {
			if credit == 0 {
				var wait time.Duration
				credit, wait = pace.grant(time.Since(epoch))
				time.Sleep(wait)
				continue
			}
			credit--
		}
		if f.backoff != nil {
			if err := f.backoff(ctx); err != nil {
				if stop.Load() {
					break
				}
				return err
			}
		}
		var id uint64
		if f.control != nil {
			var err error
			id, err = f.control.sender.Next(ctx)
			if err != nil {
				if stop.Load() {
					break
				}
				return err
			}
			f.issued.Store(id)
		} else {
			id = f.issued.Add(1)
		}
		binary.LittleEndian.PutUint64(packet, id)
		binary.LittleEndian.PutUint64(packet[8:], ^id)
		if id == 1 {
			f.firstSend = time.Now()
		}
		// Sample one in 64 datagrams with the Windows high-resolution clock.
		sampled := !tcp && len(packet) >= 24 && id%64 == 0
		if sampled {
			binary.LittleEndian.PutUint64(packet[16:], uint64(udpTimestamp()))
		}
		data := packet
		if c := f.control; c != nil && c.incoming != nil {
			if high, count, ok := c.incoming.Take(); ok {
				data = binary.LittleEndian.AppendUint64(data, high)
				data = binary.LittleEndian.AppendUint64(data, count)
				c.attached++
			}
		}
		n, err := f.src.Write(data)
		if sampled {
			copy(packet[16:24], original[:])
		}
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		if f.burst != nil {
			f.burst.AfterWrite(n)
		} else if f.yieldEvery != 0 && id%f.yieldEvery == 0 {
			runtime.Gosched()
		}
	}
	if tcp {
		return f.src.(interface{ CloseWrite() error }).CloseWrite()
	}
	// Include late arrivals in delivery accounting only. Allow loss without
	// ever making the sender wait for a missing datagram.
	return f.dst.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
}

func (f *loadFlow) receive(stop *atomic.Bool, want []byte, tcp bool, ready *sync.WaitGroup) error {
	buf := make([]byte, len(want)+feedbackTrailer+1)
	var seen []uint64
	f.firstRead = time.Now()
	ready.Done()
	for {
		var n int
		var err error
		if tcp {
			n, err = io.ReadFull(f.dst, buf[:len(want)])
		} else {
			n, err = f.dst.Read(buf)
		}
		if err != nil {
			if tcp && err == io.EOF && stop.Load() {
				return nil
			}
			if e, ok := err.(net.Error); !tcp && ok && e.Timeout() && stop.Load() {
				return nil
			}
			return err
		}
		if f.control != nil && n == 24 && binary.LittleEndian.Uint64(buf) == reportMagic {
			f.control.opposite.Feedback(binary.LittleEndian.Uint64(buf[8:]), binary.LittleEndian.Uint64(buf[16:]))
			continue
		}
		trailer := f.control != nil && f.control.outgoing != nil && n == len(want)+feedbackTrailer
		if trailer {
			n -= feedbackTrailer
		}
		start := 16
		if !tcp && n >= 24 && binary.LittleEndian.Uint64(buf)%64 == 0 {
			start = 24
		}
		if n != len(want) || !bytes.Equal(buf[start:n], want[start:]) {
			return fmt.Errorf("invalid payload of %d bytes", n)
		}
		id := binary.LittleEndian.Uint64(buf)
		if id == 0 || id > f.issued.Load() || binary.LittleEndian.Uint64(buf[8:]) != ^id {
			return fmt.Errorf("invalid sequence %d", id)
		}
		if tcp {
			if id != f.delivered+1 {
				return fmt.Errorf("TCP sequence %d after %d", id, f.delivered)
			}
		} else {
			// A bit per sequence number permits reordering but rejects duplicates.
			for uint64(len(seen)) <= id/64 {
				seen = append(seen, 0)
			}
			mask := uint64(1) << (id % 64)
			if seen[id/64]&mask != 0 {
				return fmt.Errorf("duplicate UDP sequence %d", id)
			}
			seen[id/64] |= mask
		}
		if trailer {
			f.control.opposite.Feedback(binary.LittleEndian.Uint64(buf[n:]), binary.LittleEndian.Uint64(buf[n+8:]))
		}
		if f.delivered == 0 {
			f.firstID = id
			f.firstDelivery = time.Now()
		}
		f.delivered++
		duringRun := !stop.Load()
		if start == 24 {
			delay := udpTimestamp() - int64(binary.LittleEndian.Uint64(buf[16:]))
			if delay < 0 {
				return fmt.Errorf("host clock moved backwards")
			}
			if duringRun {
				f.delays = append(f.delays, time.Duration(delay))
			} else {
				f.lateDelays = append(f.lateDelays, time.Duration(delay))
			}
		}
		if duringRun {
			f.measured++
			// Pause application consumption, including feedback, on both ends.
			if f.slow && f.measured%1024 == 0 {
				time.Sleep(50 * time.Millisecond)
			}
			if f.control != nil {
				if err := f.reportDelivery(id); err != nil {
					return err
				}
			}
		}
	}
}

func runWintunLoad(b *testing.B, flows []*loadFlow, size int, tcp bool, mbps int) {
	var stopProfile func()
	if dir := os.Getenv("WINTUN_CPU_DIR"); !tcp && dir != "" {
		file, err := os.CreateTemp(dir, fmt.Sprintf("udp-%d-%d-*.pprof", size, mbps))
		checkWindows(b, err)
		if err := pprof.StartCPUProfile(file); err != nil {
			file.Close()
			b.Fatal(err)
		}
		b.Logf("CPU profile %s", file.Name())
		stopProfile = sync.OnceFunc(func() {
			pprof.StopCPUProfile()
			if err := file.Close(); err != nil {
				b.Error(err)
			}
		})
		defer stopProfile()
	}
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()
	var stop atomic.Bool
	var epoch time.Time
	var ready sync.WaitGroup
	ready.Add(len(flows))
	start := make(chan struct{})
	workers := 2 * len(flows)
	done := make(chan error, 3*len(flows))
	for i, f := range flows {
		if f.control != nil && f.control.outgoing != nil {
			workers++
			go func() { done <- f.runReports(ctx) }()
		}
		want := bytes.Repeat([]byte{byte(i + 1)}, size)
		packet := bytes.Clone(want)
		pace := newUDPPacer(mbps, size, len(flows), i)
		go func() { done <- f.receive(&stop, want, tcp, &ready) }()
		go func() { <-start; done <- f.send(ctx, &stop, packet, tcp, epoch, pace) }()
	}

	// Let all readers reach their first read before any sender can flood the tunnel.
	ready.Wait()
	sched := schedulerSnapshot()

	// Each benchmark iteration is a time slice. Workers run continuously
	// across iterations, with no synchronization between streams or packets.
	b.ReportAllocs()
	cpu := processTime(b)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	first := true
	for b.Loop() {
		if first {
			epoch = time.Now()
			close(start)
			first = false
		}
		select {
		case err := <-done:
			stop.Store(true)
			b.Fatalf("load worker stopped early: %v", err)
		case <-tick.C:
		}
	}
	stop.Store(true)
	cancel()
	cpu = processTime(b) - cpu
	delay := schedulerDelay(sched, schedulerSnapshot())
	if stopProfile != nil {
		stopProfile()
	}
	b.ReportMetric(float64(delay.Microseconds()), "sched-max-lower-us")
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	for range workers {
		select {
		case err := <-done:
			checkWindows(b, err)
		case <-timeout.C:
			b.Fatal("load workers did not drain within 10s")
		}
	}

	if flows[0].control != nil {
		observeFeedback(b, flows)
	}
	reportUDPDelays(flows, b.ReportMetric)
	var sent, delivered, tx, rx, txSent, txDelivered uint64
	var latest, delayed time.Duration
	var missed, matched int
	failed := false
	for i, f := range flows {
		n := f.issued.Load()
		if f.measured == 0 || (tcp && n != f.delivered) {
			failed = true
			missed++
		}
		if f.delivered > 0 {
			latest = max(latest, f.firstDelivery.Sub(epoch))
			if f.firstWrite != nil {
				if r, w := f.firstTun.Load(), f.firstWrite.Load(); r != nil && w != nil {
					b.Logf("flow %d tx first send=%v TUN=%d@%v inject=%d@%v delivered=%d@%v", i, f.firstSend.Sub(epoch), r.id, r.at.Sub(epoch), w.id, w.at.Sub(epoch), f.firstID, f.firstDelivery.Sub(epoch))
				}
				if first := f.firstWrite.Load(); first != nil && first.id == f.firstID {
					matched++
					delayed = max(delayed, f.firstDelivery.Sub(first.at))
				}
			}
		}
		sent += n
		delivered += f.delivered
		if f.tx {
			tx += f.measured
			txSent += n
			txDelivered += f.delivered
		} else {
			rx += f.measured
		}
	}
	if !tcp {
		b.ReportMetric(float64(latest.Microseconds()), "last-first-us")
		b.ReportMetric(float64(missed), "starved")
		if matched > 0 {
			b.ReportMetric(float64(matched), "tx-matched")
			b.ReportMetric(float64(delayed.Microseconds()), "tx-first-wait-us")
		}
		if failed {
			b.Logf("starved=%d last-first=%v tx-matched=%d tx-first-wait=%v sent=%d delivered=%d tx-sent=%d tx-delivered=%d rx-sent=%d rx-delivered=%d", missed, latest, matched, delayed, sent, delivered, txSent, txDelivered, sent-txSent, delivered-txDelivered)
		}
	}
	if failed {
		for i, f := range flows {
			direction := "rx"
			if f.tx {
				direction = "tx"
			}
			first := "none"
			if f.delivered > 0 {
				first = fmt.Sprintf("id %d at %v", f.firstID, f.firstDelivery.Sub(epoch))
			}
			b.Logf("flow %d %s: sent %d, received %d during load, %d including drain, reader ready at %v, first delivery %s", i, direction, f.issued.Load(), f.measured, f.delivered, f.firstRead.Sub(epoch), first)
		}
		b.Errorf("zero delivery during %v load or incomplete TCP drain (max sampled runnable delay >= %v)", b.Elapsed(), delay)
	}
	rate := float64(size) * 8 / 1e6 / b.Elapsed().Seconds()
	b.ReportMetric(float64(tx+rx)*rate, "Mbit/s")
	if tx+rx > 0 {
		b.ReportMetric(float64(cpu.Nanoseconds())/float64(tx+rx), "cpu-ns/packet")
	}
	b.ReportMetric(float64(tx)*rate, "tx-Mbit/s")
	b.ReportMetric(float64(rx)*rate, "rx-Mbit/s")
	if !tcp {
		if mbps != 0 {
			b.ReportMetric(float64(mbps), "target-Mbit/s")
		}
		b.ReportMetric(float64(sent)*rate, "offered-Mbit/s")
		b.ReportMetric(float64(sent), "sent")
		b.ReportMetric(float64(delivered), "delivered")
		b.ReportMetric(float64(txSent), "tx-sent")
		b.ReportMetric(float64(sent-txSent), "rx-sent")
		b.ReportMetric(float64(txDelivered), "tx-delivered")
		b.ReportMetric(float64(delivered-txDelivered), "rx-delivered")
		b.ReportMetric(float64(delivered-tx-rx), "late")
		b.ReportMetric(float64(sent-delivered), "missing")
		b.ReportMetric(100*float64(sent-delivered)/float64(sent), "loss-%")
	}
	b.ReportMetric(float64(processWorkingSet(b))/(1<<20), "working-set-MiB")
	b.ReportMetric(100*cpu.Seconds()/b.Elapsed().Seconds(), "process-CPU-%")
}

// The Windows sender has its own Go scheduler. The receiving application
// stays on the isolated gVisor peer. Each case is a single fixed-duration run.
func BenchmarkWintunPPS(b *testing.B) {
	port := uint16(32100)
	for _, size := range []int{64, 1300} {
		for _, pps := range []int{10000, 25000, 50000, 75000, 100000, 150000, 200000} {
			b.Run(fmt.Sprintf("bytes=%d/pps=%d", size, pps), func(b *testing.B) {
				p := newWintunPair(b, defaultWintun(b), conn.NewDefaultBind())
				verifyEcho(b, p.echo(b, false))
				port++
				measureWintunPPS(b, p, p.local.tun.device, port, size, pps)
			})
		}
	}
}

func measureWintunPPS(b *testing.B, p wintunPair, nic tun.Device, port uint16, size, pps int) {
	c, err := p.stack.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), port))
	checkWindows(b, err)
	defer c.Close()
	if observeLoad != nil {
		defer observeLoad(b, p)()
	}
	if b.N != 1 {
		b.Fatal("PPS trials require -benchtime=1x")
	}
	defer observeAdapter(b, nic)()
	defer observeUDPReceiver(b, p)()
	t := measureUDP(b, c, size, pps, 3000, false)
	b.ReportMetric(float64(t.sent), "tx-sent")
	b.ReportMetric(float64(t.sent-t.received-t.late), "missing")
	b.ReportMetric(float64(t.sent)/t.seconds, "offered-pps")
	b.ReportMetric(float64(t.received)/t.seconds, "delivered-pps")
	b.ReportMetric(float64(t.received*size*8)/1e6/t.seconds, "Mbit/s")
	b.ReportMetric(float64(t.received+t.late), "tx-delivered")
	b.ReportMetric(float64(t.late), "late")
	b.ReportMetric(100*float64(t.sent-t.received-t.late)/float64(t.sent), "loss-%")
	b.ReportMetric(t.p99, "p99-us")
}

// Report both the timed interval and all delivered samples. Under overload
// the slowest packets can arrive during the drain and skew the timed p99.
func reportUDPDelays(flows []*loadFlow, report func(float64, string)) {
	var tx, rx, late []time.Duration
	for _, f := range flows {
		if f.tx {
			tx = append(tx, f.delays...)
		} else {
			rx = append(rx, f.delays...)
		}
		late = append(late, f.lateDelays...)
	}
	percentile := func(values []time.Duration, p int, name string) {
		if len(values) > 0 {
			report(float64(values[(len(values)-1)*p/100])/1000, name)
		}
	}
	slices.Sort(tx)
	slices.Sort(rx)
	percentile(tx, 99, "tx-udp-p99-us")
	percentile(rx, 99, "rx-udp-p99-us")
	all := append(tx, rx...)
	if len(all) > 0 {
		slices.Sort(all)
		percentile(all, 50, "udp-p50-us")
		percentile(all, 99, "udp-p99-us")
		report(float64(len(all)), "udp-samples")
	}
	if len(late) > 0 {
		all = append(all, late...)
		slices.Sort(all)
	}
	percentile(all, 99, "udp-drained-p99-us")
}

func TestUDPDelayAccounting(t *testing.T) {
	tx := make([]time.Duration, 100)
	for i := range tx {
		tx[i] = time.Duration(100-i) * time.Microsecond
	}
	metrics := map[string]float64{}
	reportUDPDelays([]*loadFlow{{tx: true, delays: tx}, {delays: []time.Duration{200 * time.Microsecond}, lateDelays: []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}}}, func(v float64, k string) { metrics[k] = v })
	for k, want := range map[string]float64{"tx-udp-p99-us": 99, "rx-udp-p99-us": 200, "udp-p50-us": 51, "udp-p99-us": 100, "udp-samples": 101, "udp-drained-p99-us": 1000} {
		if got := metrics[k]; got != want {
			t.Errorf("%s=%v, want %v", k, got, want)
		}
	}
}
