// SPDX-License-Identifier: MIT

package device

import (
	"testing"

	"github.com/wireguild/wireguard-go/conn"
)

func TestRIOReceiveBatchReopen(t *testing.T) {
	goroutineLeakCheck(t)
	var binds [2]conn.Bind
	for i := range binds {
		b, err := conn.NewWinRingBindWithOptions(conn.WinRingOptions{BatchSize: 8, ReceiveBatchQueue: 16})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := b.(*conn.WinRingBind); !ok {
			t.Skip("Windows registered I/O unavailable")
		}
		binds[i] = b
	}
	pair := genTestPairWithBinds(t, binds)
	for range 4 {
		pair.Send(t, Ping, nil)
		pair.Send(t, Pong, nil)
		for _, p := range pair {
			if err := p.dev.BindUpdate(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
