//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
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
	local := NewDevice(nic, bind, NewLogger(LogLevelError, "local: "))
	tb.Cleanup(local.Close)
	name, err := nic.Name()
	checkWindows(tb, err)
	// A /30 and a /126 route only the isolated test peers. The encrypted
	// outer sockets use loopback and never need a public endpoint.
	const setup = `
$ErrorActionPreference = 'Stop'
$alias = $env:WIREGUILD_TEST_ADAPTER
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
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8:fe::2")}, nil, 1420)
	checkWindows(tb, err)
	remote := NewDevice(dev, conn.NewStdNetBind(), NewLogger(LogLevelError, "remote: "))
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
	return wintunPair{local, remote, stack}
}

func (p wintunPair) echo(tb testing.TB, v6 bool) *net.UDPConn {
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
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				done <- nil
				return
			}
			if _, err = server.WriteTo(buf[:n], from); err != nil {
				done <- err
				return
			}
		}
	}()
	tb.Cleanup(func() {
		server.Close()
		if err := <-done; err != nil {
			tb.Error(err)
		}
	})
	return client
}

func verifyEcho(tb testing.TB, c *net.UDPConn) {
	tb.Helper()
	checkWindows(tb, c.SetDeadline(time.Now().Add(10*time.Second)))
	for i, n := range []int{32, 512, 1360} {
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

func benchmarkTunnel(b *testing.B, p wintunPair, size int) {
	c := p.echo(b, false)
	verifyEcho(b, c)
	const burst = 32
	packet, reply := make([]byte, size), make([]byte, size+1)
	var sent [burst]time.Time
	samples := make([]time.Duration, 1<<16)
	var received, total uint64
	b.ReportAllocs()
	cpu := processTime(b)
	for b.Loop() {
		if err := c.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			b.Fatal(err)
		}
		base := total
		for i := range burst {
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
				break
			}
			if err != nil || n != size {
				b.Fatalf("UDP read %d: %v", n, err)
			}
			id := binary.LittleEndian.Uint64(reply)
			if id < base {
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
	if received == 0 {
		b.Fatal("no UDP replies")
	}
	samples = samples[:min(received, uint64(len(samples)))]
	slices.Sort(samples)
	for _, q := range []int{50, 95, 99} {
		b.ReportMetric(float64(samples[(len(samples)-1)*q/100])/1000, fmt.Sprintf("p%d-us", q))
	}
	b.ReportMetric(float64(received)/b.Elapsed().Seconds(), "echoes/s")
	b.ReportMetric(float64(received)*float64(size)*8/1e6/b.Elapsed().Seconds(), "Mbit/s")
	b.ReportMetric(100*float64(total-received)/float64(total), "loss-%")
	b.ReportMetric(float64(processWorkingSet(b))/(1<<20), "working-set-MiB")
	b.ReportMetric(100*cpu.Seconds()/b.Elapsed().Seconds(), "process-CPU-%")
}

func BenchmarkWintunBaseline(b *testing.B) {
	p := newWintunPair(b, defaultWintun(b), conn.NewDefaultBind())
	for _, size := range []int{64, 1300} {
		b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) { benchmarkTunnel(b, p, size) })
	}
}
