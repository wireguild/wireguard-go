//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/tun"
	"github.com/wireguild/wireguard-go/tun/netstack"
	"golang.org/x/sys/windows"
)

// Keep this file usable with the pre-batching release for A/B runs.
type wintunPair struct {
	local, remote *Device
	stack         *netstack.Net
	stressProbe   *net.UDPConn // only unpaced UDP stress permits a verified session replacement
}

func checkWindows(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}

func defaultWintun(tb testing.TB) tun.Device {
	tb.Helper()
	nic, err := tun.CreateTUN(fmt.Sprintf("WGTest%d", os.Getpid()), 1420)
	checkWindows(tb, err)
	return nic
}

func newWintunPair(tb testing.TB, nic tun.Device, bind conn.Bind) wintunPair {
	tb.Helper()
	return newWintunPairWithRemote(tb, nic, bind, nil)
}

func newWintunPairWithRemote(tb testing.TB, nic tun.Device, bind conn.Bind, wrap func(tun.Device, conn.Bind) (tun.Device, conn.Bind)) wintunPair {
	tb.Helper()
	return newWintunStackPair(tb, nic, bind, wrap, netstack.CreateNetTUN)
}

type stackFactory func([]netip.Addr, []netip.Addr, int) (tun.Device, *netstack.Net, error)

func newWintunStackPair(tb testing.TB, nic tun.Device, bind conn.Bind, wrap func(tun.Device, conn.Bind) (tun.Device, conn.Bind), create stackFactory) wintunPair {
	tb.Helper()
	local := NewDevice(nic, bind, NewLogger(LogLevelError, "local: "))
	tb.Cleanup(local.Close)
	name, err := nic.Name()
	checkWindows(tb, err)
	// A /30 and a /126 route only the isolated test peers. The encrypted
	// outer sockets use loopback and never need a public endpoint.
	const setup = `
$ErrorActionPreference = 'Stop'
$alias = $env:WIREGUILD_TEST_ADAPTER
$deadline = (Get-Date).AddSeconds(10)
while (!(Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    if ((Get-Date) -ge $deadline) { throw "Interface not ready: $alias" }
    Start-Sleep -Milliseconds 100
}
New-NetIPAddress -InterfaceAlias $alias -IPAddress 192.0.2.1 -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
New-NetIPAddress -InterfaceAlias $alias -IPAddress 2001:db8:fe::1 -PrefixLength 126 -PolicyStore ActiveStore | Out-Null
foreach ($ip in '192.0.2.1', '2001:db8:fe::1') {
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-NetIPAddress -InterfaceAlias $alias -IPAddress $ip).AddressState -ne 'Preferred') {
        if ((Get-Date) -ge $deadline) { throw "Address not ready: $ip" }
        Start-Sleep -Milliseconds 100
    }
}`
	cmd := exec.CommandContext(tb.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", setup)
	cmd.Env = append(os.Environ(), "WIREGUILD_TEST_ADAPTER="+name)
	if out, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("configure Wintun: %v: %s", err, out)
	}
	dev, stack, err := create([]netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8:fe::2")}, nil, 1420)
	checkWindows(tb, err)
	remoteBind := conn.NewStdNetBind()
	if wrap != nil {
		dev, remoteBind = wrap(dev, remoteBind)
	}
	remote := NewDevice(dev, remoteBind, NewLogger(LogLevelError, "remote: "))
	tb.Cleanup(remote.Close)
	configs, endpoints := genConfigs(tb)
	pair := [2]*Device{local, remote}
	for i, d := range pair {
		other := 2 - i
		cfg := strings.Replace(configs[i], fmt.Sprintf("1.0.0.%d/32", other), fmt.Sprintf("192.0.2.%d/32", other), 1)
		checkWindows(tb, d.IpcSet(cfg+fmt.Sprintf("allowed_ip=2001:db8:fe::%d/128\n", other)))
		checkWindows(tb, d.Up())
	}
	for i, d := range pair {
		checkWindows(tb, d.IpcSet(fmt.Sprintf(endpoints[i], pair[i^1].ListenPort())))
	}
	return wintunPair{local: local, remote: remote, stack: stack}
}

func (p wintunPair) echo(tb testing.TB, v6 bool) *net.UDPConn {
	tb.Helper()
	client, _ := p.measuredEcho(tb, v6)
	return client
}

type echoCounters struct {
	read, written uint64
}

func (p wintunPair) measuredEcho(tb testing.TB, v6 bool) (*net.UDPConn, func() echoCounters) {
	tb.Helper()
	local, remote := "192.0.2.1", "192.0.2.2:30000"
	if v6 {
		local, remote = "2001:db8:fe::1", "[2001:db8:fe::2]:30000"
	}
	dst := netip.MustParseAddrPort(remote)
	server, err := p.stack.ListenUDPAddrPort(dst)
	checkWindows(tb, err)

	client, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(local)}, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		server.Close()
		tb.Fatal(err)
	}
	tb.Cleanup(func() { client.Close() })
	var counters echoCounters
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				if err == io.EOF {
					err = nil
				}
				done <- err
				return
			}
			counters.read++
			if _, err = server.WriteTo(buf[:n], from); err != nil {
				done <- err
				return
			}
			counters.written++
		}
	}()
	// Join the echo goroutine before reading its counters. A client can
	// receive a reply before WriteTo returns to the server.
	finish := sync.OnceValue(func() echoCounters {
		server.Close()
		if err := <-done; err != nil {
			tb.Error(err)
		}
		return counters
	})
	tb.Cleanup(func() { finish() })
	return client, finish
}

var echoWarmup = [...]int{32, 512, 1360}

func verifyEcho(tb testing.TB, c *net.UDPConn) {
	tb.Helper()
	checkWindows(tb, c.SetDeadline(time.Now().Add(10*time.Second)))
	for i, n := range echoWarmup {
		sent := bytes.Repeat([]byte{byte(i + 1)}, n)
		_, err := c.Write(sent)
		checkWindows(tb, err)
		got := make([]byte, n+1)
		size, err := c.Read(got)
		checkWindows(tb, err)
		if !bytes.Equal(got[:size], sent) {
			tb.Fatalf("UDP echo mismatch for %d bytes", n)
		}
	}
}

func TestWintunTunnel(t *testing.T) {
	p := newWintunPair(t, defaultWintun(t), conn.NewDefaultBind())
	verifyEcho(t, p.echo(t, false))
	verifyEcho(t, p.echo(t, true))
	stats, ok := p.local.PeerStats(p.remote.staticIdentity.publicKey)
	if !ok || stats.LastHandshake.IsZero() || stats.TxBytes < 3800 || stats.RxBytes < 3800 {
		t.Fatalf("missing tunnel traffic: %+v", stats)
	}
}

func processTime(tb testing.TB) time.Duration {
	var start, end, k, u windows.Filetime
	checkWindows(tb, windows.GetProcessTimes(windows.CurrentProcess(), &start, &end, &k, &u))
	ticks := func(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
	return time.Duration(ticks(k)+ticks(u)) * 100 * time.Nanosecond
}

// processWorkingSet reports the whole test process, including both peers.
func processWorkingSet(tb testing.TB) uintptr {
	// PROCESS_MEMORY_COUNTERS from psapi.h.
	var counters struct {
		size, pageFaults           uint32
		peakWorkingSet, workingSet uintptr
		quotasAndPagefile          [6]uintptr
	}
	counters.size = uint32(unsafe.Sizeof(counters))
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")
	if ok, _, err := proc.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&counters)), uintptr(counters.size)); ok == 0 {
		tb.Fatal(err)
	}
	return counters.workingSet
}

const echoBurst = 32

// Allocate only on a timeout. Keep exact sequence numbers so a duplicate
// cannot mask a missing response, even across bursts or during the drain.
type echoTimeouts struct {
	bursts, late uint64
	missing      map[uint64]struct{}
}

func (e *echoTimeouts) record(base uint64, seen uint32) {
	e.bursts++
	if e.missing == nil {
		e.missing = make(map[uint64]struct{})
	}
	for i := range echoBurst {
		if seen&(1<<i) == 0 {
			e.missing[base+uint64(i)] = struct{}{}
		}
	}
}

func (e *echoTimeouts) recover(id uint64) bool {
	if _, ok := e.missing[id]; !ok {
		return false
	}
	delete(e.missing, id)
	e.late++
	return true
}

func TestWintunEchoTracking(t *testing.T) {
	var e echoTimeouts
	e.record(0, ^uint32(1<<31|1))
	e.record(echoBurst, ^uint32(1))
	if e.bursts != 2 || len(e.missing) != 3 || e.recover(1) || e.recover(33) {
		t.Fatalf("incorrect timeout accounting: %+v", e)
	}
	if !e.recover(32) || !e.recover(0) || e.recover(0) || len(e.missing) != 1 || e.late != 2 {
		t.Fatalf("incorrect late reply accounting: %+v", e)
	}
	if !e.recover(31) || len(e.missing) != 0 || e.late != 3 {
		t.Fatalf("incorrect drain accounting: %+v", e)
	}
}

func benchmarkTunnel(b *testing.B, p wintunPair, size int) {
	c, finish := p.measuredEcho(b, false)
	verifyEcho(b, c)
	const deadline = 500 * time.Millisecond
	var timeouts echoTimeouts
	packet, reply := make([]byte, size), make([]byte, size+1)
	var sent [echoBurst]time.Time
	samples := make([]time.Duration, 1<<16)
	var received, total uint64
	b.ReportAllocs()
	cpu := processTime(b)
	for b.Loop() {
		if err := c.SetDeadline(time.Now().Add(deadline)); err != nil {
			b.Fatal(err)
		}
		base := total
		for i := range echoBurst {
			binary.LittleEndian.PutUint64(packet, total)
			sent[i] = time.Now()
			if _, err := c.Write(packet); err != nil {
				b.Fatal(err)
			}
			total++
		}
		var seen uint32
		for seen != 0xffffffff {
			n, err := c.Read(reply)
			if os.IsTimeout(err) {
				timeouts.record(base, seen)
				break
			}
			if err != nil || n != size {
				b.Fatalf("UDP read %d: %v", n, err)
			}
			id := binary.LittleEndian.Uint64(reply)
			if id < base {
				if !timeouts.recover(id) {
					b.Fatalf("duplicate echo sequence %d", id)
				}
				continue
			}
			if id >= total || seen&(1<<(id-base)) != 0 {
				b.Fatalf("invalid echo sequence %d", id)
			}
			seen |= 1 << (id - base)
			samples[received%uint64(len(samples))] = time.Since(sent[id-base])
			received++
		}
	}
	cpu = processTime(b) - cpu
	// b.Loop has stopped the timer. Give the final burst the same chance
	// to deliver late replies as earlier bursts, without inflating goodput.
	if len(timeouts.missing) > 0 {
		checkWindows(b, c.SetReadDeadline(time.Now().Add(deadline)))
		for len(timeouts.missing) > 0 {
			n, err := c.Read(reply)
			if os.IsTimeout(err) {
				break
			}
			if err != nil || n != size {
				b.Fatalf("UDP drain read %d: %v", n, err)
			}
			if id := binary.LittleEndian.Uint64(reply); !timeouts.recover(id) {
				b.Fatalf("invalid late echo sequence %d", id)
			}
		}
	}
	server := finish()
	server.read -= uint64(len(echoWarmup))
	server.written -= uint64(len(echoWarmup))
	b.ReportMetric(float64(total), "sent")
	b.ReportMetric(float64(server.read), "server-read")
	b.ReportMetric(float64(server.written), "server-written")
	b.ReportMetric(float64(received), "on-time")
	b.ReportMetric(float64(timeouts.bursts), "timeouts")
	b.ReportMetric(float64(timeouts.late), "late")
	b.ReportMetric(float64(len(timeouts.missing)), "missing")
	for id := range timeouts.missing {
		b.Logf("missing echo sequence %d", id)
	}
	if received == 0 {
		b.Fatalf("no on-time UDP replies: sent=%d server=%+v late=%d missing=%d", total, server, timeouts.late, len(timeouts.missing))
	}
	samples = samples[:min(received, uint64(len(samples)))]
	slices.Sort(samples)
	for _, q := range []int{50, 95, 99} {
		b.ReportMetric(float64(samples[(len(samples)-1)*q/100])/1000, fmt.Sprintf("p%d-us", q))
	}
	b.ReportMetric(float64(received)/b.Elapsed().Seconds(), "echoes/s")
	b.ReportMetric(float64(received)*float64(size)*8/1e6/b.Elapsed().Seconds(), "Mbit/s")
	b.ReportMetric(100*float64(len(timeouts.missing))/float64(total), "loss-%")
	b.ReportMetric(float64(processWorkingSet(b))/(1<<20), "working-set-MiB")
	b.ReportMetric(100*cpu.Seconds()/b.Elapsed().Seconds(), "process-CPU-%")
}

func BenchmarkWintunBaseline(b *testing.B) {
	p := newWintunPair(b, defaultWintun(b), conn.NewDefaultBind())
	for _, size := range []int{64, 1300} {
		b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) { benchmarkTunnel(b, p, size) })
	}
}
