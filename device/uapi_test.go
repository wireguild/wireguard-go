// SPDX-License-Identifier: MIT

package device

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/conn/bindtest"
	"github.com/wireguild/wireguard-go/tun/tuntest"
)

func newUAPITestDevice(t *testing.T) *Device {
	d := NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], NewLogger(LogLevelSilent, ""))
	t.Cleanup(d.Close)
	return d
}

func TestIpcPipelinedRequests(t *testing.T) {
	d := newUAPITestDevice(t)
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	go d.IpcHandle(server)
	if _, err := io.WriteString(client, "set=1\n\nget=1\n\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(client)
	for i := range 2 {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("response %d: %v", i+1, err)
			}
			if line == "errno=0\n" {
				break
			}
			if line == "\n" {
				t.Fatal("missing success status")
			}
		}
		if line, err := r.ReadString('\n'); err != nil || line != "\n" {
			t.Fatalf("response terminator %q, %v", line, err)
		}
	}
}

func TestIpcKeepalivePerPeer(t *testing.T) {
	d := newUAPITestDevice(t)
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	first, second := NoisePublicKey{9}, NoisePublicKey{10}
	if err := d.IpcSet(fmt.Sprintf("public_key=%x\npersistent_keepalive_interval=30\npublic_key=%x\n\n", first, second)); err != nil {
		t.Fatal(err)
	}
	if len(d.LookupPeer(first).queue.staged) != 1 {
		t.Error("missing initial keepalive")
	}
	if len(d.LookupPeer(second).queue.staged) != 0 {
		t.Error("keepalive staged for unrelated peer")
	}
}

type failingMarkBind struct {
	conn.Bind
	fail bool
	open bool
}

func (b *failingMarkBind) SetMark(uint32) error {
	if b.fail {
		return os.ErrPermission
	}
	return nil
}

func (b *failingMarkBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := b.Bind.Open(port)
	b.open = err == nil
	return fns, p, err
}

func (b *failingMarkBind) Close() error {
	b.open = false
	return b.Bind.Close()
}

func TestBindMarkFailure(t *testing.T) {
	b := &failingMarkBind{Bind: bindtest.NewChannelBinds()[0], fail: true}
	d := NewDevice(tuntest.NewChannelTUN().TUN(), b, NewLogger(LogLevelSilent, ""))
	defer d.Close()
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.BindSetMark(1); err != os.ErrPermission {
			t.Errorf("failed mark: %v", err)
		}
	}
	b.fail = false
	if err := d.BindSetMark(1); err != nil {
		t.Fatal(err)
	}
	b.fail = true
	if err := d.SetListenPort(0); err != os.ErrPermission {
		t.Fatal(err)
	}
	if d.ListenPort() != 0 || b.open {
		t.Error("failed rebind left port open")
	}
	b.fail = false
	if err := d.SetListenPort(0); err != nil || d.ListenPort() == 0 {
		t.Fatalf("recovery: %v", err)
	}
}

func TestConcurrentRoamingPolicy(t *testing.T) {
	d := newUAPITestDevice(t)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			d.DisableSomeRoamingForBrokenMobileSemantics()
		}
	})
	for i := 1; i <= 10; i++ {
		pk := NoisePublicKey{byte(i)}
		if err := d.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=127.0.0.1:1\n", pk)); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	p := d.LookupPeer(NoisePublicKey{10})
	p.SetEndpointFromPacket(bindtest.ChannelEndpoint(2))
	p.endpoint.Lock()
	defer p.endpoint.Unlock()
	if p.endpoint.val != bindtest.ChannelEndpoint(1) {
		t.Error("configured endpoint changed with roaming disabled")
	}
}

func TestIpcRequestAfterInvalidSet(t *testing.T) {
	d := newUAPITestDevice(t)
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	go d.IpcHandle(server)
	r := bufio.NewReader(client)
	for _, request := range []string{"set=1\nunknown=1\n\n", "get=1\n\n"} {
		if _, err := io.WriteString(client, request); err != nil {
			t.Fatal(err)
		}
		var status string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\n" {
				break
			}
			status = line
		}
		if !strings.HasPrefix(status, "errno=") || (status == "errno=0\n") != strings.HasPrefix(request, "get") {
			t.Fatalf("request %q returned %q", request, status)
		}
	}
}
