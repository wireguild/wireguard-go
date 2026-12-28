// SPDX-License-Identifier: MIT

// Command wintunbench runs the Windows test binaries from the repository root.
package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type metrics map[string]float64
type results map[string][]metrics
type round map[string]results
type runner struct {
	dir      string
	summary  io.Writer
	failures []string
}

var builds = map[string]string{"master": "before.exe", "bindings": "bindings-only.exe", "branch": "device.test.exe"}
var row = regexp.MustCompile(`^(BenchmarkWintun\S+)-\d+\s+\d+\s+(.+)$`)

func parse(output string) (results, error) {
	rows := results{}
	for line := range strings.SplitSeq(output, "\n") {
		match := row.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		f := strings.Fields(match[2])
		if len(f)%2 != 0 {
			return rows, fmt.Errorf("incomplete metrics for %s", match[1])
		}
		m := metrics{}
		for i := 0; i < len(f); i += 2 {
			v, err := strconv.ParseFloat(f[i], 64)
			if err != nil {
				return rows, err
			}
			m[f[i+1]] = v
		}
		if m["echoes/s"] > 0 {
			m["CPU-us/echo"] = 10000 * m["process-CPU-%"] / m["echoes/s"]
		}
		if read, ok := m["tx-tun-read"]; ok && m["tx-sent"] > 0 {
			m["tx-ingress-gap-%"] = 100 * (m["tx-sent"] - read) / m["tx-sent"]
		}
		if strings.HasPrefix(match[1], "BenchmarkWintunDuplexRates/") {
			for _, dir := range []string{"tx", "rx"} {
				sent := m[dir+"-sent"]
				got, ok := m[dir+"-delivered"]
				if !ok || sent <= 0 || got < 0 || got > sent {
					return rows, fmt.Errorf("invalid %s delivery counts for %s", dir, match[1])
				}
				m[dir+"-loss-%"] = 100 * (sent - got) / sent
				submitted, haveSend := m[dir+"-bind-send"]
				received, haveRecv := m[dir+"-bind-recv"]
				if haveSend && haveRecv && submitted > 0 {
					// Keep the signed gap. A partial failed send can leave more
					// received packets than the bind reported as submitted.
					m[dir+"-bind-gap-%"] = 100 * (submitted - received) / submitted
				}
			}
			if reports, ok := m["feedback-sent"]; ok {
				m["feedback/1k"] = 1000 * reports / (m["tx-sent"] + m["rx-sent"])
			}
		}
		rows[match[1]] = append(rows[match[1]], m)
	}
	return rows, nil
}

func (r *runner) fail(label string, err error) {
	msg := fmt.Sprintf("%s — %v", label, err)
	fmt.Println("::error::" + msg)
	r.failures = append(r.failures, msg)
}

func (r *runner) save(path string, data []byte) {
	if err := os.WriteFile(path, data, 0644); err != nil {
		r.fail(path, err)
	}
}

// A failed Go subbenchmark suppresses its own metrics, but successful
// siblings remain useful. Keep them and defer the job failure until the end.
func (r *runner) collect(label string, output []byte, runErr error, expected, count int) results {
	r.save(filepath.Join(r.dir, label+".txt"), output)
	if runErr != nil {
		r.fail(label, runErr)
	}
	rows, err := parse(string(output))
	if err != nil {
		r.fail(label, err)
	}
	if len(rows) != expected {
		r.fail(label, fmt.Errorf("got %d of %d cases", len(rows), expected))
	}
	for name, samples := range rows {
		if len(samples) != count {
			r.fail(label, fmt.Errorf("%s has %d of %d samples", name, len(samples), count))
		}
		// Grade the local feedback scenarios after the drain. Keep raw
		// saturation measurements and all failed sample metrics for diagnosis.
		parts := strings.Split(name, "/")
		if len(parts) < 2 || parts[0] != "BenchmarkWintunDuplexRates" {
			continue
		}
		switch strings.TrimPrefix(parts[1], "slow-") {
		case "adaptive", "piggyback", "pipelined-piggyback":
			for i, m := range samples {
				for _, dir := range []string{"tx", "rx"} {
					if lost := m[dir+"-sent"] - m[dir+"-delivered"]; lost != 0 {
						r.fail(label, fmt.Errorf("%s sample %d lost %g %s packets after drain", name, i+1, lost, dir))
					}
				}
			}
		}
	}
	return rows
}

func (r *runner) run(build, pattern, label string, seconds, expected, count int, profile bool) results {
	label += "-" + build
	fmt.Println("::group::" + label)
	defer fmt.Println("::endgroup::")
	path := filepath.Join(r.dir, label)
	exe, err := filepath.Abs(builds[build])
	if err != nil {
		r.fail(label, err)
		return nil
	}
	args := []string{"-test.run=^$", "-test.bench=" + pattern, "-test.benchmem", fmt.Sprintf("-test.benchtime=%ds", seconds), fmt.Sprintf("-test.count=%d", count), "-test.timeout=15m"}
	if seconds == 0 {
		args[3] = "-test.benchtime=1x"
	}
	if profile {
		args = append(args, "-test.cpuprofile="+path+".pprof")
	}
	out, err := exec.Command(exe, args...).CombinedOutput()
	os.Stdout.Write(out)
	rows := r.collect(label, out, err, expected, count)
	if build == "branch" && (strings.HasPrefix(label, "load-") || strings.HasPrefix(label, "batch-load-")) {
		r.remeasureStress(label, rows, func(pattern string) ([]byte, error) {
			retry := slices.Clone(args)
			retry[1] = "-test.bench=" + pattern
			return exec.Command(exe, retry...).CombinedOutput()
		})
	}
	if profile && err == nil {
		top, err := exec.Command("go", "tool", "pprof", "-top", "-nodecount=25", exe, path+".pprof").CombinedOutput()
		os.Stdout.Write(top)
		r.save(path+".top", top)
		if err != nil {
			r.fail(label, err)
		}
	}
	return rows
}

// Never mix a session replacement into throughput or latency comparisons.
// Only a successful post-load echo qualifies for one fresh measurement.
func (r *runner) remeasureStress(label string, rows results, run func(string) ([]byte, error)) {
	for name, samples := range rows {
		if len(samples) != 1 {
			continue
		}
		m := samples[0]
		if m["wintun-invalid"] == 0 && m["wintun-restarts"] == 0 {
			continue
		}
		delete(rows, name)
		if m["wintun-invalid"] != 1 || m["wintun-restarts"] != 1 || m["wintun-recovered"] != 1 {
			r.fail(label, fmt.Errorf("%s: unverified Wintun recovery", name))
			continue
		}
		parts := strings.Split(name, "/")
		for i, part := range parts {
			parts[i] = "^" + regexp.QuoteMeta(part) + "$"
		}
		retry := label + "-retry-" + strings.ReplaceAll(name, "/", "-")
		fmt.Printf("::warning::%s: %s recovered a Wintun session, repeating once\n", label, name)
		fmt.Fprintf(r.summary, "- %s: %s recovered a Wintun session. Original excluded, repeat in %s.txt.\n", label, name, retry)
		out, err := run(strings.Join(parts, "/"))
		os.Stdout.Write(out)
		before := len(r.failures)
		repeated := r.collect(retry, out, err, 1, 1)
		if len(r.failures) != before {
			// A parse failure can leave a valid-looking partial result.
			continue
		}
		if len(repeated[name]) != 1 {
			r.fail(retry, fmt.Errorf("missing valid repeat for %s", name))
			continue
		}
		clean := repeated[name][0]
		invalid, haveInvalid := clean["wintun-invalid"]
		restarts, haveRestarts := clean["wintun-restarts"]
		if !haveInvalid || !haveRestarts || invalid != 0 || restarts != 0 || clean["wintun-recovered"] != 0 {
			r.fail(retry, fmt.Errorf("%s: repeat requires a clean Wintun session", name))
			continue
		}
		rows[name] = repeated[name]
	}
}

func median(v []float64) float64 {
	v = slices.Clone(v)
	slices.Sort(v)
	return (v[len(v)/2] + v[(len(v)-1)/2]) / 2
}

func (r *runner) compare(title string, rounds []round) {
	fmt.Fprintf(r.summary, "### %s\n\n", title)
	var names []string
	for _, group := range rounds {
		for _, rows := range group {
			for name := range rows {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		var paired []round
		for _, group := range rounds {
			complete := true
			for _, rows := range group {
				if len(rows[name]) != 1 {
					complete = false
				}
			}
			if complete {
				paired = append(paired, group)
			}
		}
		fmt.Fprintf(r.summary, "**%s** (%d/%d complete rounds)\n\n", name, len(paired), len(rounds))
		if len(paired) != len(rounds) {
			r.fail(name, fmt.Errorf("incomplete comparison"))
		}
		if len(paired) == 0 {
			continue
		}
		for _, build := range []string{"master", "bindings", "branch"} {
			if _, ok := paired[0][build]; !ok {
				continue
			}
			var parts []string
			keys := []string{"offered-Mbit/s", "offered-pps", "delivered-pps", "Mbit/s", "process-CPU-%", "CPU-us/echo", "p99-us", "loss-%", "late", "ring-drops", "gvisor-drops", "wintun-drops", "wintun-empty", "wintun-invalid", "wintun-restarts", "rio-rx-failed", "rio-tx-failed"}
			keys = append(keys, "cpu-ns/packet", "udp-p50-us", "udp-p99-us", "tx-udp-p99-us", "rx-udp-p99-us", "udp-drained-p99-us", "udp-samples", "tx-loss-%", "rx-loss-%")
			keys = append(keys, "tx-ingress-gap-%", "tx-bind-gap-%", "rx-bind-gap-%", "remote-rx-failed", "remote-tx-failed")
			for _, stage := range []string{"tx-tun-read", "tx-tun-write", "rx-tun-read", "rx-tun-write"} {
				keys = append(keys, stage+"-p99-us", stage+"-samples")
			}
			if strings.HasPrefix(name, "BenchmarkWintunTransport/") {
				keys = append(keys, "local-rcvbuf", "local-sndbuf", "remote-rcvbuf", "remote-sndbuf", "tx-bind-send", "tx-bind-recv", "rx-bind-send", "rx-bind-recv")
			}
			if strings.HasPrefix(name, "BenchmarkWintunIngress/") {
				keys = append(keys, "tx-sent", "tx-tun-read", "tx-bind-send", "tx-bind-recv", "tx-tun-write", "tx-delivered")
			}
			keys = append(keys, "gvisor-rcvbuf", "gvisor-udp-rejected", "tx-if-unicast", "tx-if-discards", "tx-if-errors", "last-first-us", "tx-first-wait-us", "tx-matched", "starved", "sched-max-lower-us")
			keys = append(keys, "feedback-sent", "feedback-attached", "feedback-delay-us", "estimated-pps", "feedback-reports", "feedback/1k", "window-mean", "window-cuts", "window-waits", "window-stalls", "probes")
			for _, key := range keys {
				var values, changes []float64
				for _, group := range paired {
					v, ok := group[build][name][0][key]
					if !ok {
						continue
					}
					values = append(values, v)
					if base := group["master"][name]; build != "master" && len(base) == 1 && base[0][key] > 0 {
						changes = append(changes, 100*(v/base[0][key]-1))
					}
				}
				if len(values) != len(paired) {
					continue
				}
				part := fmt.Sprintf("%.4g %s", median(values), key)
				if strings.HasSuffix(key, "loss-%") {
					part += fmt.Sprintf(" (max %.4g%%)", slices.Max(values))
				} else if len(changes) == len(values) && key != "late" {
					part += fmt.Sprintf(" (%+.1f%% paired)", median(changes))
				}
				parts = append(parts, part)
			}
			fmt.Fprintf(r.summary, "- %s — %s\n", build, strings.Join(parts, ", "))
			if strings.HasPrefix(name, "BenchmarkWintunStages/") || strings.HasPrefix(name, "BenchmarkWintunDuplexRates/") {
				m := paired[0][build][name][0]
				fmt.Fprintf(r.summary, "  - gVisor outbound queue admitted %.0f packets including control traffic, %.0f still queued\n", m["rx-admitted"], m["rx-queued"])
				for _, dir := range []string{"tx", "rx"} {
					var path []string
					for _, stage := range []string{"sent", "tun-read", "bind-send", "bind-recv", "tun-write", "delivered"} {
						n, ok := m[dir+"-"+stage]
						if !ok {
							r.fail(name, fmt.Errorf("missing %s-%s", dir, stage))
							break
						}
						path = append(path, fmt.Sprintf("%.0f", n))
					}
					fmt.Fprintf(r.summary, "  - %s %s\n", dir, strings.Join(path, " → "))
				}
				if drops, ok := m["rx-ring-drops"]; ok {
					fmt.Fprintf(r.summary, "  - %.0f Wintun send ring drops\n", drops)
				}
			}
		}
		fmt.Fprintln(r.summary)
	}
}

func (r *runner) suite(title, label, pattern string, orders [][]string, seconds, expected int) {
	var rounds []round
	for i, order := range orders {
		group := round{}
		for _, build := range order {
			group[build] = r.run(build, pattern, fmt.Sprintf("%s-%d", label, i), seconds, expected, 1, false)
		}
		rounds = append(rounds, group)
	}
	r.compare(title, rounds)
	if label == "pps" {
		r.reportPPS(rounds)
	}
}

// Rank actual on-time throughput. A requested rate may exceed the capacity
// of the sender. Require loss below the limit in both independent rounds.
func (r *runner) reportPPS(rounds []round) {
	fmt.Fprint(r.summary, "### Highest measured delivery below 0.01% loss in every round\n\n")
	for _, build := range []string{"master", "branch"} {
		for _, size := range []int{64, 1300} {
			best, delay := 0.0, 0.0
			target := 0
			for name := range rounds[0][build] {
				var bytes, pps int
				if _, err := fmt.Sscanf(name, "BenchmarkWintunPPS/bytes=%d/pps=%d", &bytes, &pps); err != nil || bytes != size {
					continue
				}
				var rates, latencies []float64
				for _, group := range rounds {
					samples := group[build][name]
					if len(samples) != 1 {
						break
					}
					m := samples[0]
					loss, ok := m["loss-%"]
					if !ok || loss >= 0.01 || m["delivered-pps"] <= 0 || m["p99-us"] <= 0 {
						break
					}
					rates = append(rates, m["delivered-pps"])
					latencies = append(latencies, m["p99-us"])
				}
				if len(rates) == len(rounds) && median(rates) > best {
					best, delay, target = median(rates), median(latencies), pps
				}
			}
			if best == 0 {
				fmt.Fprintf(r.summary, "- %s, %d bytes — no qualifying trial\n", build, size)
				continue
			}
			fmt.Fprintf(r.summary, "- %s, %d bytes — %.0f delivered packets/s (target %d), %.2f Mbit/s, median p99 %.0f µs\n", build, size, best, target, best*float64(size)*8/1e6, delay)
		}
	}
	fmt.Fprintln(r.summary)
}

func (r *runner) replay() {
	rows := r.run("branch", "^BenchmarkWintunBatch$/^batch=16$/^ringMiB=8$/^spin=5µs$/^bytes=1300$", "replay", 8, 1, 6, false)
	for name, samples := range rows {
		if len(samples) != 6 {
			continue
		}
		var parts []string
		for _, key := range []string{"sent", "server-read", "server-written", "on-time", "timeouts", "late", "missing", "ring-drops"} {
			var sum float64
			for _, m := range samples {
				n, ok := m[key]
				if !ok {
					r.fail(name, fmt.Errorf("missing %s", key))
					return
				}
				sum += n
			}
			parts = append(parts, fmt.Sprintf("%.0f %s", sum, key))
		}
		fmt.Fprint(r.summary, "### UDP replay with batch 16 and 5 µs spin\n\n", strings.Join(parts, ", "), "\n\n")
	}
}

func main() {
	f, err := os.OpenFile(os.Getenv("GITHUB_STEP_SUMMARY"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatal(err)
	}
	r := runner{dir: "measurements", summary: io.MultiWriter(os.Stdout, f)}
	if err := os.MkdirAll(r.dir, 0755); err != nil {
		log.Fatal(err)
	}
	if os.Getenv("WINTUN_SUITE") == "transport" {
		fmt.Fprintf(r.summary, "UDP transport on %s.\n\n", os.Getenv("GITHUB_SHA"))
	} else {
		master, err := exec.Command("git", "-C", "baseline", "rev-parse", "HEAD").Output()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Fprintf(r.summary, "Comparing master %s, master with updated bindings and branch %s.\n\n", strings.TrimSpace(string(master)), os.Getenv("GITHUB_SHA"))
	}
	order := [][]string{{"master", "branch"}, {"branch", "master"}}
	switch os.Getenv("WINTUN_SUITE") {
	case "transport":
		r.suite("Duplex UDP with four streams per direction", "duplex", "^BenchmarkWintunDuplexRates$/^(default|windows8|combined|dualRIO|rxBurst|pipelined|pipelined-burst|pipelined-piggyback|adaptive|slow|slow-adaptive|piggyback|slow-piggyback|deepSocket)$", [][]string{{"branch"}}, 3, 90)
		r.suite("Windows UDP to Wintun, external sender", "ingress", "^BenchmarkWintunIngress$", [][]string{{"branch"}, {"branch"}}, 0, 14)
		r.suite("UDP socket buffers and bind types", "transport", "^BenchmarkWintunTransport$", [][]string{{"branch"}, {"branch"}}, 3, 20)
	case "controlled":
		r.suite("Separate Windows sender, one-way latency", "pps", "^BenchmarkWintunPPS$", order, 0, 14)
		r.suite("Paced duplex UDP", "paced", "^BenchmarkWintunUDP$", order, 3, 24)
		r.suite("Queue and batch controls", "queues", "^BenchmarkWintunQueues$", [][]string{{"branch"}, {"branch"}}, 3, 18)
	case "stress":
		fmt.Fprint(r.summary, "UDP senders yield every eight datagrams on both builds. Interface counters include background traffic. Scheduler delay is a process-wide sampled lower bound.\n\n")
		fmt.Fprint(r.summary, "Stage counts follow sent → TUN read → bind send → bind receive → TUN write → delivered. Counts include the drain.\n\n")
		r.suite("UDP path diagnostics", "stages", "^BenchmarkWintunStages$", order[:1], 3, 6)
		r.suite("Unpaced UDP and TCP", "load", "^BenchmarkWintunLoad$", slices.Repeat(order, 2), 3, 18)
		r.suite("Duplex UDP by batch size", "batch-load", "^BenchmarkWintunBatchLoad$", [][]string{{"branch"}, {"branch"}}, 3, 20)
	case "latency":
		// Cover all six execution orders to balance run order effects.
		echo := [][]string{{"master", "bindings", "branch"}, {"master", "branch", "bindings"}, {"bindings", "master", "branch"}, {"bindings", "branch", "master"}, {"branch", "master", "bindings"}, {"branch", "bindings", "master"}}
		r.suite("Default tunnel", "echo", "^BenchmarkWintunBaseline$", echo, 4, 2)
		for _, build := range echo[0] {
			r.run(build, "^BenchmarkWintunBaseline$/^bytes=1300$", "profile", 10, 1, 1, true)
		}
		r.replay()
		r.run("branch", "^BenchmarkWintunBatch$", "matrix", 4, 18, 5, false)
	default:
		log.Fatal("WINTUN_SUITE must be controlled, stress or latency")
	}
	if len(r.failures) > 0 {
		fmt.Fprint(r.summary, "### Failed or incomplete benchmarks\n\n- ", strings.Join(r.failures, "\n- "), "\n")
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	if len(r.failures) > 0 {
		os.Exit(1)
	}
}
