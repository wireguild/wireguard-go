//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// Run only as the sender subprocess. The wireguard test executable already
// sits next to the verified DLL. End-of-run counts travel over stdout so
// dropping the last UDP datagram cannot deadlock the receiver.
func TestProcessUDPSender(t *testing.T) {
	cfg := os.Getenv("WIREGUILD_UDP_SENDER")
	if cfg == "" {
		t.Skip("subprocess only")
	}
	var port, size, pps, ms int
	var loopback bool
	if _, err := fmt.Sscan(cfg, &port, &size, &pps, &ms, &loopback); err != nil || pps < 1 || pps > 250000 || ms < 1 || ms > 5000 || size < 16 || size > 1300 {
		t.Fatal("invalid UDP trial")
	}
	src, dst := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
	if loopback {
		src, dst = net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1)
	}
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: src}, &net.UDPAddr{IP: dst, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	packet := make([]byte, size)
	var sent int
	start := time.Now()
	for slot := 1; slot <= ms; slot++ {
		time.Sleep(time.Until(start.Add(time.Duration(slot) * time.Millisecond)))
		elapsed := int(time.Since(start).Milliseconds())
		// Cap catch-up to two slots even if this process was descheduled.
		if elapsed > ms+1 {
			break
		}
		end := min(elapsed, ms)
		for range end*pps/1000 - max(slot-1, end-2)*pps/1000 {
			binary.LittleEndian.PutUint64(packet, uint64(sent))
			binary.LittleEndian.PutUint64(packet[8:], uint64(time.Now().UnixNano()))
			if n, err := c.Write(packet); err != nil || n != size {
				t.Fatalf("write %d: %v", n, err)
			}
			sent++
		}
		slot = end
	}
	stop := time.Now()
	fmt.Println(sent, stop.UnixNano(), stop.Sub(start).Nanoseconds())
}

type udpTrial struct {
	sent, received, late int
	seconds, p99         float64
}

// Both processes share the Windows host clock. Only on-time deliveries
// contribute to throughput and latency. Track missing IDs after a 500 ms drain.
func measureUDP(tb testing.TB, c net.PacketConn, size, pps, ms int, loopback bool) udpTrial {
	tb.Helper()
	ctx, cancel := context.WithTimeout(tb.Context(), 15*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		tb.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestProcessUDPSender$")
	port := c.LocalAddr().(*net.UDPAddr).Port
	cmd.Env = append(os.Environ(), fmt.Sprintf("WIREGUILD_UDP_SENDER=%d %d %d %d %t", port, size, pps, ms, loopback))
	if err := c.SetReadDeadline(time.Now().Add(16 * time.Second)); err != nil {
		tb.Fatal(err)
	}
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		data, err := cmd.CombinedOutput()
		if e := c.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err == nil {
			err = e
		}
		done <- result{data, err}
	}()
	buf := make([]byte, size+1)
	seen := make([]bool, ms*pps/1000+1)
	var high int
	type record struct{ at, delay int64 }
	records := make([]record, 0, len(seen))
	for {
		n, _, err := c.ReadFrom(buf)
		now := time.Now().UnixNano()
		if os.IsTimeout(err) {
			break
		}
		if err != nil || n != size {
			tb.Fatalf("UDP read %d: %v", n, err)
		}
		id := binary.LittleEndian.Uint64(buf)
		if id >= uint64(len(seen)) || seen[id] {
			tb.Fatalf("invalid UDP sequence %d", id)
		}
		seen[id] = true
		high = max(high, int(id)+1)
		records = append(records, record{now, now - int64(binary.LittleEndian.Uint64(buf[8:]))})
	}
	child := <-done
	if child.err != nil {
		tb.Fatalf("sender: %v %s", child.err, child.out)
	}
	var trial udpTrial
	var stop, duration int64
	if _, err := fmt.Sscan(string(child.out), &trial.sent, &stop, &duration); err != nil || high > trial.sent || trial.sent == 0 || duration <= 0 {
		tb.Fatalf("invalid sender result %q", child.out)
	}
	trial.seconds = float64(duration) / 1e9
	delays := make([]int64, 0, len(records))
	for _, r := range records {
		switch {
		case r.delay < 0:
			tb.Fatal("host clock moved backwards")
		case r.at <= stop:
			delays = append(delays, r.delay)
		case r.at <= stop+int64(500*time.Millisecond):
			trial.late++
		}
	}
	trial.received = len(delays)
	if trial.received == 0 {
		tb.Fatalf("sent %d, no on-time UDP delivery, %d late", trial.sent, trial.late)
	}
	slices.Sort(delays)
	trial.p99 = float64(delays[(len(delays)-1)*99/100]) / 1000
	return trial
}

func TestWintunProcessSender(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	trial := measureUDP(t, c, 64, 1000, 300, true)
	if trial.sent > 300 || trial.received+trial.late > trial.sent || trial.p99 <= 0 {
		t.Fatalf("invalid trial %+v", trial)
	}
}
