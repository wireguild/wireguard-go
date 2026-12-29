/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/conn/bindtest"
	"github.com/wireguild/wireguard-go/tun"
	"github.com/wireguild/wireguard-go/tun/tuntest"
)

// uapiCfg returns a string that contains cfg formatted use with IpcSet.
// cfg is a series of alternating key/value strings.
// uapiCfg exists because editors and humans like to insert
// whitespace into configs, which can cause failures, some of which are silent.
// For example, a leading blank newline causes the remainder
// of the config to be silently ignored.
func uapiCfg(cfg ...string) string {
	if len(cfg)%2 != 0 {
		panic("odd number of args to uapiReader")
	}
	buf := new(bytes.Buffer)
	for i, s := range cfg {
		buf.WriteString(s)
		sep := byte('\n')
		if i%2 == 0 {
			sep = '='
		}
		buf.WriteByte(sep)
	}
	return buf.String()
}

// genConfigs generates a pair of configs that connect to each other.
// The configs use distinct, probably-usable ports.
func genConfigs(tb testing.TB) (cfgs, endpointCfgs [2]string) {
	var key1, key2 NoisePrivateKey
	_, err := rand.Read(key1[:])
	if err != nil {
		tb.Errorf("unable to generate private key random bytes: %v", err)
	}
	_, err = rand.Read(key2[:])
	if err != nil {
		tb.Errorf("unable to generate private key random bytes: %v", err)
	}
	pub1, pub2 := key1.publicKey(), key2.publicKey()

	cfgs[0] = uapiCfg(
		"private_key", hex.EncodeToString(key1[:]),
		"listen_port", "0",
		"replace_peers", "true",
		"public_key", hex.EncodeToString(pub2[:]),
		"protocol_version", "1",
		"replace_allowed_ips", "true",
		"allowed_ip", "1.0.0.2/32",
	)
	endpointCfgs[0] = uapiCfg(
		"public_key", hex.EncodeToString(pub2[:]),
		"endpoint", "127.0.0.1:%d",
	)
	cfgs[1] = uapiCfg(
		"private_key", hex.EncodeToString(key2[:]),
		"listen_port", "0",
		"replace_peers", "true",
		"public_key", hex.EncodeToString(pub1[:]),
		"protocol_version", "1",
		"replace_allowed_ips", "true",
		"allowed_ip", "1.0.0.1/32",
	)
	endpointCfgs[1] = uapiCfg(
		"public_key", hex.EncodeToString(pub1[:]),
		"endpoint", "127.0.0.1:%d",
	)
	return
}

// A testPair is a pair of testPeers.
type testPair [2]testPeer

// A testPeer is a peer used for testing.
type testPeer struct {
	tun *tuntest.ChannelTUN
	dev *Device
	ip  netip.Addr
}

type SendDirection bool

const (
	Ping SendDirection = true
	Pong SendDirection = false
)

func (d SendDirection) String() string {
	if d == Ping {
		return "ping"
	}
	return "pong"
}

func (pair *testPair) Send(tb testing.TB, ping SendDirection, done chan struct{}) {
	tb.Helper()
	p0, p1 := pair[0], pair[1]
	if !ping {
		// pong is the new ping
		p0, p1 = p1, p0
	}
	msg := tuntest.Ping(p0.ip, p1.ip)
	p1.tun.Outbound <- msg
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	var err error
	select {
	case msgRecv := <-p0.tun.Inbound:
		if !bytes.Equal(msg, msgRecv) {
			err = fmt.Errorf("%s did not transit correctly", ping)
		}
	case <-timer.C:
		err = fmt.Errorf("%s did not transit", ping)
	case <-done:
	}
	if err != nil {
		// The error may have occurred because the test is done.
		select {
		case <-done:
			return
		default:
		}
		// Real error.
		tb.Error(err)
	}
}

// genTestPair creates a testPair.
func genTestPair(tb testing.TB, realSocket bool) (pair testPair) {
	if realSocket {
		return genTestPairWithBinds(tb, [2]conn.Bind{conn.NewDefaultBind(), conn.NewDefaultBind()})
	}
	return genTestPairWithBinds(tb, bindtest.NewChannelBinds())
}

func genTestPairWithBinds(tb testing.TB, binds [2]conn.Bind) (pair testPair) {
	cfg, endpointCfg := genConfigs(tb)
	// Bring up a ChannelTun for each config.
	for i := range pair {
		p := &pair[i]
		p.tun = tuntest.NewChannelTUN()
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		level := LogLevelVerbose
		if _, ok := tb.(*testing.B); ok && !testing.Verbose() {
			level = LogLevelError
		}
		p.dev = NewDevice(p.tun.TUN(), binds[i], NewLogger(level, fmt.Sprintf("dev%d: ", i)))
		if err := p.dev.IpcSet(cfg[i]); err != nil {
			tb.Errorf("failed to configure device %d: %v", i, err)
			p.dev.Close()
			continue
		}
		if err := p.dev.Up(); err != nil {
			tb.Errorf("failed to bring up device %d: %v", i, err)
			p.dev.Close()
			continue
		}
		endpointCfg[i^1] = fmt.Sprintf(endpointCfg[i^1], p.dev.ListenPort())
	}
	for i := range pair {
		p := &pair[i]
		if err := p.dev.IpcSet(endpointCfg[i]); err != nil {
			tb.Errorf("failed to configure device endpoint %d: %v", i, err)
			p.dev.Close()
			continue
		}
		// The device is ready. Close it when the test completes.
		tb.Cleanup(p.dev.Close)
	}
	return
}

type portTestBind struct {
	conn.Bind
	port    uint16
	openErr error
}

func (b *portTestBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.openErr != nil {
		return nil, 0, b.openErr
	}
	if b.port != 0 {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if port == 0 {
		port = 50000
	}
	b.port = port
	return nil, port, nil
}

func (b *portTestBind) Close() error {
	b.port = 0
	return nil
}

func TestListenPort(t *testing.T) {
	tun := tuntest.NewChannelTUN().TUN()
	<-tun.Events() // Bring the device up explicitly below.
	bind := &portTestBind{Bind: bindtest.NewChannelBinds()[0]}
	dev := NewDevice(tun, bind, NewLogger(LogLevelSilent, ""))
	defer dev.Close()

	check := func(want, bound uint16) {
		t.Helper()
		if got := dev.ListenPort(); got != want || bind.port != bound {
			t.Fatalf("ListenPort = %d, bound = %d, want %d, %d", got, bind.port, want, bound)
		}
		cfg, err := dev.IpcGet()
		if err != nil || cfg != fmt.Sprintf("listen_port=%d\n", want) {
			t.Fatalf("IpcGet = %q, %v, want listen_port=%d", cfg, err, want)
		}
	}
	if err := dev.SetListenPort(51820); err != nil {
		t.Fatal(err)
	}
	check(51820, 0)
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	check(51820, 51820)
	if err := dev.SetListenPort(0); err != nil {
		t.Fatal(err)
	}
	check(50000, 50000)
	if err := dev.IpcSet("listen_port=51821\n"); err != nil {
		t.Fatal(err)
	}
	check(51821, 51821)

	bind.openErr = fmt.Errorf("port unavailable")
	if err := dev.SetListenPort(51822); err != bind.openErr {
		t.Fatalf("SetListenPort error = %v, want %v", err, bind.openErr)
	}
	if got := dev.ListenPort(); got != 0 || bind.port != 0 {
		t.Fatalf("after failed open, ListenPort = %d, bound = %d, want both zero", got, bind.port)
	}
}

func TestListenPortConcurrent(t *testing.T) {
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], NewLogger(LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 50 {
			if err := dev.SetListenPort(0); err != nil {
				t.Error(err)
			}
		}
	})
	for range 50 {
		if err := dev.IpcSet("listen_port=0\n"); err != nil {
			t.Error(err)
		}
		if dev.ListenPort() == 0 {
			t.Error("observed an unbound port during rebind")
		}
	}
	wg.Wait()
}

func TestTwoDevicePing(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true)
	t.Run("ping 1.0.0.1", func(t *testing.T) {
		pair.Send(t, Ping, nil)
	})
	t.Run("ping 1.0.0.2", func(t *testing.T) {
		pair.Send(t, Pong, nil)
	})
}

func TestUpDown(t *testing.T) {
	goroutineLeakCheck(t)
	const itrials = 50
	const otrials = 10

	for n := 0; n < otrials; n++ {
		pair := genTestPair(t, false)
		for i := range pair {
			for k := range pair[i].dev.peers.keyMap {
				pair[i].dev.IpcSet(fmt.Sprintf("public_key=%s\npersistent_keepalive_interval=1\n", hex.EncodeToString(k[:])))
			}
		}
		var wg sync.WaitGroup
		wg.Add(len(pair))
		for i := range pair {
			go func(d *Device) {
				defer wg.Done()
				for i := 0; i < itrials; i++ {
					if err := d.Up(); err != nil {
						t.Errorf("failed up bring up device: %v", err)
					}
					time.Sleep(time.Duration(rand.Intn(int(time.Nanosecond * (0x10000 - 1)))))
					if err := d.Down(); err != nil {
						t.Errorf("failed to bring down device: %v", err)
					}
					time.Sleep(time.Duration(rand.Intn(int(time.Nanosecond * (0x10000 - 1)))))
				}
			}(pair[i].dev)
		}
		wg.Wait()
		for i := range pair {
			pair[i].dev.Up()
			pair[i].dev.Close()
		}
	}
}

// TestConcurrencySafety does other things concurrently with tunnel use.
// It is intended to be used with the race detector to catch data races.
func TestConcurrencySafety(t *testing.T) {
	pair := genTestPair(t, true)
	done := make(chan struct{})

	const warmupIters = 10
	var warmup sync.WaitGroup
	warmup.Add(warmupIters)
	go func() {
		// Send data continuously back and forth until we're done.
		// Note that we may continue to attempt to send data
		// even after done is closed.
		i := warmupIters
		for ping := Ping; ; ping = !ping {
			pair.Send(t, ping, done)
			select {
			case <-done:
				return
			default:
			}
			if i > 0 {
				warmup.Done()
				i--
			}
		}
	}()
	warmup.Wait()

	applyCfg := func(cfg string) {
		err := pair[0].dev.IpcSet(cfg)
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("peerStats", func(t *testing.T) {
		pk := pair[1].dev.staticIdentity.publicKey
		var prev PeerStats
		for range 1000 {
			stats, ok := pair[0].dev.PeerStats(pk)
			if !ok || stats.RxBytes < prev.RxBytes || stats.TxBytes < prev.TxBytes {
				t.Fatalf("peer counters disappeared or decreased: %+v then (%+v, %v)", prev, stats, ok)
			}
			prev = stats
		}
	})

	// Change persistent_keepalive_interval concurrently with tunnel use.
	t.Run("persistentKeepaliveInterval", func(t *testing.T) {
		var pub NoisePublicKey
		for key := range pair[0].dev.peers.keyMap {
			pub = key
			break
		}
		cfg := uapiCfg(
			"public_key", hex.EncodeToString(pub[:]),
			"persistent_keepalive_interval", "1",
		)
		for i := 0; i < 1000; i++ {
			applyCfg(cfg)
		}
	})

	// Change private keys concurrently with tunnel use.
	t.Run("privateKey", func(t *testing.T) {
		bad := uapiCfg("private_key", "7777777777777777777777777777777777777777777777777777777777777777")
		good := uapiCfg("private_key", hex.EncodeToString(pair[0].dev.staticIdentity.privateKey[:]))
		// Set iters to a large number like 1000 to flush out data races quickly.
		// Don't leave it large. That can cause logical races
		// in which the handshake is interleaved with key changes
		// such that the private key appears to be unchanging but
		// other state gets reset, which can cause handshake failures like
		// "Received packet with invalid mac1".
		const iters = 1
		for i := 0; i < iters; i++ {
			applyCfg(bad)
			applyCfg(good)
		}
	})

	// Perform bind updates and keepalive sends concurrently with tunnel use.
	t.Run("bindUpdate and keepalive", func(t *testing.T) {
		const iters = 10
		for i := 0; i < iters; i++ {
			for _, peer := range pair {
				peer.dev.BindUpdate()
				peer.dev.SendKeepalivesToPeersWithCurrentKeypair()
			}
		}
	})

	close(done)
}

func BenchmarkLatency(b *testing.B) {
	pair := genTestPair(b, true)

	// Establish a connection.
	pair.Send(b, Ping, nil)
	pair.Send(b, Pong, nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pair.Send(b, Ping, nil)
		pair.Send(b, Pong, nil)
	}
}

// BenchmarkThroughput drives the sender as fast as possible, including
// runs with loss. Compare delivered packets/s alongside packet-loss.
func BenchmarkThroughput(b *testing.B) {
	benchmarkPacketSizes(b, 0)
}

var losslessPPS = flag.Int("device.pps", 200000, "target packets/s for BenchmarkLosslessThroughput")

// BenchmarkLosslessThroughput checks delivery at a selected offered load.
// Sweep -device.pps with a fixed packet count (e.g. -benchtime=300000x).
// Backpressure may limit offered/s below the target even without loss.
func BenchmarkLosslessThroughput(b *testing.B) {
	if *losslessPPS <= 0 {
		b.Fatal("-device.pps must be positive")
	}
	benchmarkPacketSizes(b, *losslessPPS)
}

func benchmarkPacketSizes(b *testing.B, pps int) {
	for _, size := range []int{32, 512, tuntest.DefaultMTU} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			benchmarkThroughput(b, size, pps)
		})
	}
}

func benchmarkThroughput(b *testing.B, size, pps int) {
	pair := genTestPair(b, true)
	pair.Send(b, Ping, nil)
	pair.Send(b, Pong, nil)

	// The IPv4 and ICMP echo headers occupy 28 bytes.
	ping := tuntest.PingWithPayload(make([]byte, size-28), pair[0].ip, pair[1].ip)
	if len(ping) != size {
		b.Fatalf("packet size = %d, want %d", len(ping), size)
	}
	in := pair[0].tun.Inbound
	out := pair[1].tun.Outbound
	done := make(chan struct{})
	expired := make(chan struct{})
	var received int
	var last time.Time
	go func() {
		defer close(done)
		for received < b.N {
			select {
			case packet := <-in:
				if !bytes.Equal(packet, ping) {
					b.Error("unexpected packet")
					continue
				}
				received++
				last = time.Now()
			case <-expired:
				return
			}
		}
	}()

	port := pair[0].dev.ListenPort()
	before := benchmarkUDPStats(b, port)
	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	if pps == 0 {
		for range b.N {
			out <- ping
		}
	} else {
		// Pace small batches against absolute deadlines to avoid accumulating
		// sleep overhead. The measured rate includes sender backpressure.
		batch := min(64, max(1, pps/1000))
		for i := range b.N {
			if i%batch == 0 {
				time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(pps))))
			}
			out <- ping
		}
	}
	sent := time.Now()
	// Allow queued packets to arrive after the final send. Count only
	// packets still missing at the deadline as lost.
	timer := time.AfterFunc(time.Second, func() { close(expired) })
	<-done
	timer.Stop()
	b.StopTimer()
	deltas := benchmarkUDPStats(b, port).delta(before)
	for name, count := range deltas {
		b.ReportMetric(float64(count), name)
	}
	offered := float64(b.N) / sent.Sub(start).Seconds()
	if received == 0 || (pps > 0 && received != b.N) {
		b.Fatalf("lost %d/%d packets at %.0f offered/s, UDP counters %v", b.N-received, b.N, offered, deltas)
	}
	// Exclude idle time waiting for missing packets from delivery rate.
	if last.Before(sent) {
		last = sent
	}
	elapsed := last.Sub(start)
	b.ReportMetric(float64(elapsed)/float64(b.N), "ns/op")
	if pps > 0 {
		b.ReportMetric(float64(pps), "target/s")
	}
	b.ReportMetric(offered, "offered/s")
	b.ReportMetric(float64(received)/elapsed.Seconds(), "packets/s")
	b.ReportMetric(float64(b.N-received)/float64(b.N), "packet-loss")
}

func BenchmarkUAPIGet(b *testing.B) {
	pair := genTestPair(b, true)
	pair.Send(b, Ping, nil)
	pair.Send(b, Pong, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pair[0].dev.IpcGetOperation(io.Discard)
	}
}

func goroutineLeakCheck(t *testing.T) {
	goroutines := func() (int, []byte) {
		p := pprof.Lookup("goroutine")
		b := new(bytes.Buffer)
		p.WriteTo(b, 1)
		return p.Count(), b.Bytes()
	}

	startGoroutines, startStacks := goroutines()
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		// Give goroutines time to exit, if they need it.
		for i := 0; i < 10000; i++ {
			if runtime.NumGoroutine() <= startGoroutines {
				return
			}
			time.Sleep(1 * time.Millisecond)
		}
		endGoroutines, endStacks := goroutines()
		t.Logf("starting stacks:\n%s\n", startStacks)
		t.Logf("ending stacks:\n%s\n", endStacks)
		t.Fatalf("expected %d goroutines, got %d, leak?", startGoroutines, endGoroutines)
	})
}

type fakeBindSized struct {
	size int
}

func (b *fakeBindSized) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	return nil, 0, nil
}
func (b *fakeBindSized) Close() error                                  { return nil }
func (b *fakeBindSized) SetMark(mark uint32) error                     { return nil }
func (b *fakeBindSized) Send(bufs [][]byte, ep conn.Endpoint) error    { return nil }
func (b *fakeBindSized) ParseEndpoint(s string) (conn.Endpoint, error) { return nil, nil }
func (b *fakeBindSized) BatchSize() int                                { return b.size }

type fakeTUNDeviceSized struct {
	size int
}

func (t *fakeTUNDeviceSized) File() *os.File { return nil }
func (t *fakeTUNDeviceSized) Read(bufs [][]byte, sizes []int, offset int) (n int, err error) {
	return 0, nil
}
func (t *fakeTUNDeviceSized) Write(bufs [][]byte, offset int) (int, error) { return 0, nil }
func (t *fakeTUNDeviceSized) MTU() (int, error)                            { return 0, nil }
func (t *fakeTUNDeviceSized) Name() (string, error)                        { return "", nil }
func (t *fakeTUNDeviceSized) Events() <-chan tun.Event                     { return nil }
func (t *fakeTUNDeviceSized) Close() error                                 { return nil }
func (t *fakeTUNDeviceSized) BatchSize() int                               { return t.size }

func TestBatchSize(t *testing.T) {
	d := Device{}

	d.net.bind = &fakeBindSized{1}
	d.tun.device = &fakeTUNDeviceSized{1}
	if want, got := 1, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}

	d.net.bind = &fakeBindSized{1}
	d.tun.device = &fakeTUNDeviceSized{128}
	if want, got := 128, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}

	d.net.bind = &fakeBindSized{128}
	d.tun.device = &fakeTUNDeviceSized{1}
	if want, got := 128, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}

	d.net.bind = &fakeBindSized{128}
	d.tun.device = &fakeTUNDeviceSized{128}
	if want, got := 128, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}
}

func TestReceiveMixedPacketSizes(t *testing.T) {
	pair := genTestPair(t, true)
	pair.Send(t, Ping, nil)
	// A 224-byte inner packet fills the compact buffer including transport overhead.
	for _, size := range []int{49, 50, 224, 225, 32, 1420, 64} {
		packet := tuntest.PingWithPayload(bytes.Repeat([]byte{byte(size)}, size-28), pair[0].ip, pair[1].ip)
		pair[1].tun.Outbound <- packet
		select {
		case got := <-pair[0].tun.Inbound:
			if !bytes.Equal(packet, got) {
				t.Fatalf("packet of size %d changed", size)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("packet of size %d lost", size)
		}
	}
}
