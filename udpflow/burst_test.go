// SPDX-License-Identifier: MIT

package udpflow

import "testing"

func TestBurstAfterWrite(t *testing.T) {
	var b Burst
	for i, n := range []int{1300, 1300, 600, 599, 1, 0, 64, 64, 64, 64, 64, 64, 64, 64, 1136} {
		want := i == 0 || i == 1 || i == 4 || i == 12 || i == 14
		if b.AfterWrite(n) != want {
			t.Fatalf("unexpected scheduling decision after packet %d (%d bytes)", i+1, n)
		}
	}
}
