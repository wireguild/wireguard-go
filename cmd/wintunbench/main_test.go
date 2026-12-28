// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFailedSiblingKeepsMeasurements(t *testing.T) {
	var out bytes.Buffer
	r := runner{dir: t.TempDir(), summary: &out}
	const good = "BenchmarkWintunLoad/udp/duplex/streams=4/bytes=1300-4 70 50000000 ns/op 17.47 Mbit/s 99.15 loss-%\r\n"
	const bad = "--- FAIL: BenchmarkWintunLoad/udp/duplex/streams=4/bytes=64\r\n"
	master := r.collect("load-0-master", []byte(bad+good), errors.New("exit status 1"), 2, 1)
	if len(r.failures) == 0 {
		t.Fatal("failed run must fail the job")
	}
	raw, err := os.ReadFile(filepath.Join(r.dir, "load-0-master.txt"))
	if err != nil || string(raw) != bad+good {
		t.Fatal("missing failure diagnostics", err)
	}
	branch := r.collect("load-0-branch", []byte(good+strings.Replace(good, "1300", "64", 1)), nil, 2, 1)
	r.compare("load", []round{{"master": master, "branch": branch}})
	for _, want := range []string{"bytes=64** (0/1 complete rounds)", "bytes=1300** (1/1 complete rounds)", "17.47 Mbit/s", "99.15 loss-%"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %s", want, out.String())
		}
	}
}

func TestPairedSummary(t *testing.T) {
	var out bytes.Buffer
	r := runner{summary: &out}
	var rounds []round
	for _, speed := range []string{"10", "20"} {
		rows, err := parse("BenchmarkWintunBaseline/bytes=64-4 123 34 ns/op 100 process-CPU-% 20000 echoes/s " + speed + " Mbit/s")
		if err != nil {
			t.Fatal(err)
		}
		rounds = append(rounds, round{"master": rows, "branch": {"BenchmarkWintunBaseline/bytes=64": {{"Mbit/s": 20, "CPU-us/echo": 55}}}})
	}
	r.compare("echo", rounds)
	if len(r.failures) != 0 || !strings.Contains(out.String(), "55 CPU-us/echo (+10.0% paired)") || !strings.Contains(out.String(), "20 Mbit/s (+50.0% paired)") {
		t.Fatal(out.String(), r.failures)
	}
}

func TestMissingBenchmarks(t *testing.T) {
	for _, input := range []string{"PASS", "BenchmarkWintunStages/a-4 3 1 missing 2", "BenchmarkWintunLoad/b-4 2 invalid Mbit/s"} {
		r := runner{dir: t.TempDir()}
		r.collect("missing", []byte(input), nil, 1, 1)
		if len(r.failures) == 0 {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestPPSRequiresCompleteLowLossRounds(t *testing.T) {
	var out bytes.Buffer
	r := runner{summary: &out}
	var rounds []round
	for _, loss := range []float64{0, 0.01} {
		rows := results{
			"BenchmarkWintunPPS/bytes=64/pps=10000": {{"delivered-pps": 9800, "loss-%": 0.009, "p99-us": 420}},
			"BenchmarkWintunPPS/bytes=64/pps=25000": {{"delivered-pps": 22000, "loss-%": loss, "p99-us": 990}},
			"BenchmarkWintunPPS/bytes=64/pps=50000": {{"delivered-pps": 35000, "p99-us": 600}},
		}
		rounds = append(rounds, round{"branch": rows})
	}
	r.reportPPS(rounds)
	if !strings.Contains(out.String(), "9800 delivered packets/s (target 10000)") || strings.Contains(out.String(), "22000 delivered") {
		t.Fatal(out.String())
	}
}

func TestWintunIngressSummary(t *testing.T) {
	var out bytes.Buffer
	r := runner{summary: &out}
	const line = "BenchmarkWintunPPS/bytes=64/pps=100000-4 1 270 ns/op 300000 tx-if-unicast 21 tx-if-discards 0 tx-if-errors"
	rows, err := parse(line)
	if err != nil {
		t.Fatal(err)
	}
	r.compare("ingress", []round{{"branch": rows}})
	for _, want := range []string{"21 tx-if-discards", "0 tx-if-errors"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %s", want, out.String())
		}
	}
}

func TestIngressGap(t *testing.T) {
	const prefix = "BenchmarkWintunStages/mbps=0/bytes=1300"
	for _, sample := range []struct {
		line string
		want float64
		ok   bool
	}{
		{"80 tx-sent 76 tx-tun-read 6 tx-if-discards", 5, true},
		{"80 tx-sent 80 tx-tun-read", 0, true},
		{"80 tx-sent", 0, false},
		{"0 tx-sent 0 tx-tun-read", 0, false},
	} {
		rows, err := parse(prefix + "-4 60 50000000 ns/op " + sample.line)
		if err != nil {
			t.Fatal(err)
		}
		if v, ok := rows[prefix][0]["tx-ingress-gap-%"]; v != sample.want || ok != sample.ok {
			t.Errorf("%s: gap %v, present %v", sample.line, v, ok)
		}
	}
}

func TestDuplexDirectionLoss(t *testing.T) {
	const prefix = "BenchmarkWintunDuplexRates/dualRIO/bytes=64-mbps=100"
	const line = prefix + "-4 60 50000000 ns/op 1234 cpu-ns/packet 100 tx-sent 99 tx-delivered 100 tx-bind-send 99 tx-bind-recv 48 rx-bind-send 48 rx-bind-recv 50 rx-sent 45 rx-delivered"
	rows, err := parse(line)
	if err != nil {
		t.Fatal(err)
	}
	m := rows[prefix][0]
	if tx, rx := m["tx-bind-gap-%"], m["rx-bind-gap-%"]; tx != 1 || rx != 0 {
		t.Fatalf("socket gaps %v", m)
	}
	if m["tx-loss-%"] != 1 || m["rx-loss-%"] != 10 || m["cpu-ns/packet"] != 1234 {
		t.Fatalf("metrics %v", m)
	}
	for _, invalid := range []string{strings.TrimSuffix(line, " 45 rx-delivered"), strings.Replace(line, "99 tx", "101 tx", 1), strings.Replace(line, "50 rx", "0 rx", 1)} {
		if _, err := parse(invalid); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestFeedbackPerThousand(t *testing.T) {
	const prefix = "BenchmarkWintunDuplexRates/adaptive/bytes=1300-mbps=0"
	rows, err := parse(prefix + "-4 60 50000000 ns/op 128 tx-sent 128 tx-delivered 64 rx-sent 63 rx-delivered 3 feedback-sent 2 feedback-reports")
	if err != nil {
		t.Fatal(err)
	}
	if got := rows[prefix][0]["feedback/1k"]; got != 15.625 {
		t.Fatalf("feedback per thousand sent: %v", got)
	}
}

func TestDuplexLatencySummary(t *testing.T) {
	const name = "BenchmarkWintunDuplexRates/pipelined-burst/bytes=1300-mbps=0"
	rows, err := parse(name + "-4 60 50000000 ns/op 123 udp-p99-us 135 tx-udp-p99-us 96 rx-udp-p99-us 160 udp-drained-p99-us 700 udp-samples 2 loss-% 100 tx-sent 100 tx-tun-read 100 tx-bind-send 96 tx-bind-recv 96 tx-tun-write 96 tx-delivered 100 rx-sent 100 rx-tun-read 100 rx-bind-send 100 rx-bind-recv 100 rx-tun-write 100 rx-delivered")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := runner{summary: &out}
	r.compare("duplex", []round{{"branch": rows}})
	if len(r.failures) != 0 {
		t.Fatal(r.failures)
	}
	for _, metric := range []string{"123 udp-p99-us", "135 tx-udp-p99-us", "96 rx-udp-p99-us", "160 udp-drained-p99-us", "700 udp-samples", "2 loss-%"} {
		if !strings.Contains(out.String(), metric) {
			t.Errorf("missing %q in %s", metric, out.String())
		}
	}
}

func TestDuplexQueueIncludesControlTraffic(t *testing.T) {
	const name = "BenchmarkWintunDuplexRates/adaptive/bytes=64-mbps=0"
	m := metrics{"rx-admitted": 103, "rx-queued": 2, "tx-tun-read-p99-us": 87, "tx-tun-read-samples": 12}
	for _, dir := range []string{"tx", "rx"} {
		for _, stage := range []string{"sent", "tun-read", "bind-send", "bind-recv", "tun-write", "delivered"} {
			m[dir+"-"+stage] = 100
		}
	}
	var out bytes.Buffer
	r := runner{summary: &out}
	r.compare("duplex", []round{{"branch": {name: {m}}}})
	if len(r.failures) != 0 || !strings.Contains(out.String(), "103 packets including control traffic, 2 still queued") {
		t.Fatal(out.String(), r.failures)
	}
	if !strings.Contains(out.String(), "87 tx-tun-read-p99-us") || !strings.Contains(out.String(), "12 tx-tun-read-samples") {
		t.Fatal(out.String())
	}
}

func TestFeedbackLossAfterDrain(t *testing.T) {
	for _, profile := range []string{"adaptive", "piggyback", "slow-adaptive", "slow-piggyback", "pipelined-piggyback", "dualRIO"} {
		t.Run(profile, func(t *testing.T) {
			r := runner{dir: t.TempDir()}
			name := "BenchmarkWintunDuplexRates/" + profile + "/bytes=64-mbps=0"
			good := name + "-4 60 50000000 ns/op 128 tx-sent 128 tx-delivered 64 rx-sent 64 rx-delivered 3 late\n"
			bad := strings.Replace(good, "64 rx-delivered", "63 rx-delivered", 1)
			rows := r.collect("duplex", []byte(good+bad), nil, 1, 2)
			if len(rows[name]) != 2 || rows[name][1]["rx-delivered"] != 63 {
				t.Fatal("lost sample metrics", rows)
			}
			if profile == "dualRIO" {
				if len(r.failures) != 0 {
					t.Fatal(r.failures)
				}
			} else if len(r.failures) != 1 || !strings.Contains(r.failures[0], "sample 2 lost 1 rx") {
				t.Fatal(r.failures)
			}
		})
	}
}

func TestStressRecovery(t *testing.T) {
	const name = "BenchmarkWintunLoad/udp/send/streams=4/bytes=1300"
	const batch = "BenchmarkWintunBatchLoad/batch=1/bytes=1300/mbps=0"
	const clean = "0 wintun-invalid 0 wintun-restarts"
	const recovered = "1 wintun-invalid 1 wintun-restarts 1 wintun-recovered"
	for _, tc := range []struct {
		desc, benchmark, original, repeat string
		runErr                            error
		wantRuns                          int
		wantFailure                       bool
	}{
		{"normal", name, clean, "", nil, 0, false},
		{"verified", name, recovered, clean, nil, 1, false},
		{"batch", batch, recovered, clean, nil, 1, false},
		{"no echo", name, "1 wintun-invalid 1 wintun-restarts", "", nil, 0, true},
		{"unrecovered", name, "1 wintun-invalid 0 wintun-restarts", "", nil, 0, true},
		{"twice", name, recovered, recovered, nil, 1, true},
		{"contradictory recovery", name, recovered, clean + " 1 wintun-recovered", nil, 1, true},
		{"partial output", name, recovered, clean + "\n" + name + "-4 1 32 ns/op incomplete", nil, 1, true},
		{"incomplete", name, recovered, "0 wintun-invalid", nil, 1, true},
		{"failed command", name, recovered, clean, errors.New("exit status 1"), 1, true},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			var summary bytes.Buffer
			r := runner{dir: t.TempDir(), summary: &summary}
			const label = "load-2-branch"
			original := tc.benchmark + "-4 60 50000000 ns/op 17 Mbit/s " + tc.original
			rows := r.collect(label, []byte(original), nil, 1, 1)
			calls := 0
			r.remeasureStress(label, rows, func(pattern string) ([]byte, error) {
				calls++
				if want := "^" + strings.ReplaceAll(tc.benchmark, "/", "$/^") + "$"; pattern != want {
					t.Fatalf("pattern %q, want %q", pattern, want)
				}
				return []byte(tc.benchmark + "-4 60 50000000 ns/op 45 Mbit/s " + tc.repeat), tc.runErr
			})
			if calls != tc.wantRuns || (len(r.failures) > 0) != tc.wantFailure {
				t.Fatalf("calls=%d failures=%v", calls, r.failures)
			}
			raw, err := os.ReadFile(filepath.Join(r.dir, label+".txt"))
			if err != nil || string(raw) != original {
				t.Fatal("original measurement lost", err)
			}
			if tc.wantFailure {
				if len(rows) != 0 {
					t.Fatal("invalid sample retained")
				}
				return
			}
			want := 17.0
			if calls == 1 {
				want = 45
				if !strings.Contains(summary.String(), tc.benchmark) {
					t.Fatal("missing recovery notice")
				}
			}
			if got := rows[tc.benchmark][0]["Mbit/s"]; got != want {
				t.Fatalf("got %g want %g", got, want)
			}
		})
	}
}
