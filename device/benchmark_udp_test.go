// SPDX-License-Identifier: MIT

package device

import (
	"fmt"
	"maps"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

type udpCounters map[string]uint64

func (after udpCounters) delta(before udpCounters) udpCounters {
	d := make(udpCounters)
	for name, n := range after {
		if old, ok := before[name]; ok && n >= old {
			d[name] = n - old
		}
	}
	return d
}

// Only the drop count belongs to this socket. Run in an isolated network
// namespace for meaningful SNMP deltas. GRO can combine multiple packets
// into one datagram, so these counts do not replace end-to-end packet loss.
func benchmarkUDPStats(b *testing.B, port uint16) udpCounters {
	if runtime.GOOS != "linux" {
		return nil
	}
	stats := make(udpCounters)
	snmp, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		b.Log(err)
	} else if !stats.parseSNMP(string(snmp)) {
		b.Log("UDP statistics unavailable in /proc/net/snmp")
	}
	sockets, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		b.Log(err)
	} else if !stats.parseSocket(string(sockets), port) {
		b.Logf("UDP drops unavailable for port %d", port)
	}
	return stats
}

func (stats udpCounters) parseSNMP(data string) bool {
	var header []string
	for line := range strings.SplitSeq(data, "\n") {
		if !strings.HasPrefix(line, "Udp:") {
			continue
		}
		fields := strings.Fields(line)
		if header == nil {
			header = fields
			continue
		}
		if len(header) != len(fields) {
			return false
		}
		found := false
		for i, name := range header {
			switch name {
			case "InDatagrams", "OutDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "InCsumErrors":
				if n, err := strconv.ParseUint(fields[i], 10, 64); err == nil {
					stats["udp-"+name] = n
					found = true
				}
			}
		}
		return found
	}
	return false
}

func (stats udpCounters) parseSocket(data string, port uint16) bool {
	// The IPv4 test pair binds to INADDR_ANY. Queue and timer fields are
	// colon-separated in each row, unlike the header.
	addr := fmt.Sprintf("00000000:%04X", port)
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 13 || f[1] != addr {
			continue
		}
		n, err := strconv.ParseUint(f[12], 10, 64)
		if err != nil {
			return false
		}
		stats["udp-socket-drops"] = n
		return true
	}
	return false
}

func TestBenchmarkUDPCounters(t *testing.T) {
	const snmp = `Ip: InReceives
Ip: 123
Udp: RcvbufErrors NoPorts InDatagrams InErrors OutDatagrams SndbufErrors InCsumErrors
Udp: 7 0 4294967299 8 100 2 1
UdpLite: InDatagrams
UdpLite: 99`
	const sockets = `sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops
1: 00000000:1234 00000000:0000 07 0:0 00:0 0 0 0 11 2 0000 17
2: 00000000:00AF 00000000:0000 07 0:0 00:0 0 0 0 12 2 0000 5`
	stats := make(udpCounters)
	if !stats.parseSNMP(snmp) || !stats.parseSocket(sockets, 175) {
		t.Fatal("missing counters")
	}
	before := udpCounters{"udp-RcvbufErrors": 4, "udp-InDatagrams": 4294967296, "udp-InErrors": 9, "udp-socket-drops": 1}
	want := udpCounters{"udp-RcvbufErrors": 3, "udp-InDatagrams": 3, "udp-socket-drops": 4}
	if got := stats.delta(before); !maps.Equal(got, want) {
		t.Fatalf("delta = %v, want %v", got, want)
	}
}

func TestBenchmarkUDPUnavailable(t *testing.T) {
	stats := make(udpCounters)
	if stats.parseSNMP("Udp: InErrors OutDatagrams\nUdp: 4") ||
		stats.parseSNMP("Udp: InErrors\nUdp: invalid") ||
		stats.parseSocket("1: 00000000:1234", 0x1234) ||
		stats.parseSocket("1: 00000000:1234 0 0 0 0 0 0 0 0 0 0 1", 0x1235) ||
		len(stats) != 0 {
		t.Fatalf("unexpected counters %v", stats)
	}
}
