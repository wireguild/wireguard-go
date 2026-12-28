// SPDX-License-Identifier: MIT

package udpflow

import "runtime"

// Burst lets a busy UDP writer share CPU with readers in the same process.
// Use one Burst per sending goroutine and call AfterWrite after each successful
// datagram. The zero value is ready to use. It neither limits the send rate
// nor detects congestion on the network.
type Burst struct {
	bytes, packets int
}

// AfterWrite yields after at least 1200 payload bytes or eight datagrams,
// whichever comes first. It returns true when it yielded.
func (b *Burst) AfterWrite(n int) bool {
	b.packets++
	b.bytes += n
	if b.bytes < 1200 && b.packets < 8 {
		return false
	}
	*b = Burst{}
	runtime.Gosched()
	return true
}
