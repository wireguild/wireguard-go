// SPDX-License-Identifier: MIT

package tun

import (
	"maps"
	"testing"
)

// Find the first five cycles after warmup with stable Go thread count and
// at most one handle of jitter. A steadily leaking session fails calibration.
func handleBaseline(counts []uint32, threads []int) (uint32, int, bool) {
	for i := 10; i+5 <= min(30, len(counts), len(threads)); i++ {
		lo, hi := counts[i], counts[i]
		stable := true
		for j := i + 1; j < i+5; j++ {
			lo, hi = min(lo, counts[j]), max(hi, counts[j])
			stable = stable && threads[j] == threads[i]
		}
		if stable && hi-lo <= 1 {
			return lo, i, true
		}
	}
	return 0, 0, false
}

func TestWintunHandleBaseline(t *testing.T) {
	counts := []uint32{202, 202, 208, 208, 208, 208, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 210, 213, 210, 210}
	threads := make([]int, len(counts))
	if n, start, ok := handleBaseline(counts, threads); !ok || n != 210 || start != 10 {
		t.Fatalf("baseline %d at %d: %v", n, start, ok)
	}
	threads[11] = 1
	if _, start, ok := handleBaseline(counts, threads); !ok || start != 12 {
		t.Fatalf("thread transition at %d: %v", start, ok)
	}
	for i := range counts {
		counts[i] = uint32(i + 202)
	}
	if _, _, ok := handleBaseline(counts, threads); ok {
		t.Fatal("continuous growth was accepted")
	}
}

func inventoryTotal(snapshot map[string]int) int {
	var total int
	for _, count := range snapshot {
		total += count
	}
	return total
}

func inventoryDelta(before, after map[string]int) map[string]int {
	delta := make(map[string]int)
	maps.Copy(delta, after)
	for name, count := range before {
		delta[name] -= count
		if delta[name] == 0 {
			delete(delta, name)
		}
	}
	return delta
}

func TestWintunInventoryDelta(t *testing.T) {
	before := map[string]int{"File": 4, "Event": 5, "Thread": 2}
	after := map[string]int{"Event": 6, "Thread": 2, "Key": 3}
	delta := inventoryDelta(before, after)
	if inventoryTotal(before) != 11 || inventoryTotal(after) != 11 || len(delta) != 3 || delta["File"] != -4 || delta["Event"] != 1 || delta["Key"] != 3 {
		t.Fatalf("unexpected inventory comparison %v -> %v: %v", before, after, delta)
	}
}
