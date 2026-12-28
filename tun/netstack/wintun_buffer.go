//go:build wintun_integration

// SPDX-License-Identifier: MIT

package netstack

// ConfigureReceiveBuffer varies the default across successive trials on
// the same tunnel. Existing sockets keep the value set when they opened.
func (n *Net) ConfigureReceiveBuffer(size int) (int, error) {
	return n.configureReceiveBuffer(size)
}

func (e *outboundEndpoint) observeOutbound() func() (uint64, int) {
	e.batches.Lock()
	e.observers++
	start := e.admitted.Load()
	e.batches.Unlock()
	return func() (uint64, int) {
		e.batches.Lock()
		defer e.batches.Unlock()
		e.observers--
		return e.admitted.Load() - start, len(e.queue)
	}
}
