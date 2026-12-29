// SPDX-License-Identifier: MIT

package bindtest

import (
	"net"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
)

func TestChannelBindReopen(t *testing.T) {
	b := NewChannelBinds()[0].(*ChannelBind)
	old, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	current, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	recv := func(fn conn.ReceiveFunc) (conn.Endpoint, error) {
		eps := make([]conn.Endpoint, 1)
		_, err := fn([][]byte{make([]byte, 1)}, make([]int, 1), eps)
		return eps[0], err
	}
	*b.rx4 <- []byte{1}
	if ep, err := recv(old[0]); err != net.ErrClosed {
		t.Errorf("old receiver got %v, %v", ep, err)
	}
	*b.rx4 <- []byte{2}
	if ep, err := recv(current[0]); err != nil || ep != b.target4 {
		t.Errorf("IPv4 source = %v, %v, want %v", ep, err, b.target4)
	}
}

func TestChannelBindCloseUnblocksSend(t *testing.T) {
	b := NewChannelBinds()[0].(*ChannelBind)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	for len(*b.tx4) < cap(*b.tx4) {
		*b.tx4 <- nil
	}
	done := make(chan error, 1)
	go func() { done <- b.Send([][]byte{{1}}, b.target4) }()
	time.Sleep(10 * time.Millisecond)
	b.Close()
	select {
	case err := <-done:
		if err != net.ErrClosed {
			t.Fatalf("Send: %v", err)
		}
	case <-time.After(time.Second):
		<-*b.tx4
		t.Fatal("Send blocked after Close")
	}
}
