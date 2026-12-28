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
