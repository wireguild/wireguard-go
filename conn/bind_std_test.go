package conn

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
)

func TestStdNetBindSingleDatagram(t *testing.T) {
	if batchUDP {
		t.Skip("platform uses batch I/O")
	}
	bind := NewStdNetBind().(*StdNetBind)
	_, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			addr := netip.AddrPortFrom(netip.MustParseAddr(host), port)
			socket := bind.ipv4
			if addr.Addr().Is6() {
				socket = bind.ipv6
			}
			if socket == nil {
				t.Skip("address family unavailable")
			}
			if err := socket.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			recv := bind.makeReceiver(nil, socket, false, false)
			bufs := [][]byte{make([]byte, 64)}
			sizes := []int{0}
			eps := make([]Endpoint, 1)
			for _, data := range [][]byte{{1, 2, 3}, {}, {4}} {
				if err := bind.Send([][]byte{data}, &StdNetEndpoint{AddrPort: addr}); err != nil {
					t.Fatal(err)
				}
				n, err := recv(bufs, sizes, eps)
				if err != nil || n != 1 || !bytes.Equal(bufs[0][:sizes[0]], data) {
					t.Fatalf("read %d datagrams, size %d, error %v", n, sizes[0], err)
				}
				if len(data) > 0 && (eps[0] == nil || eps[0].DstToString() != addr.String()) {
					t.Fatalf("unexpected sender %v, want %v", eps[0], addr)
				}
			}
		})
	}
}

func TestStdNetBindReceiveFuncAfterClose(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	fns, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	bind.Close()
	bufs := make([][]byte, 1)
	bufs[0] = make([]byte, 1)
	sizes := make([]int, 1)
	eps := make([]Endpoint, 1)
	for _, fn := range fns {
		// The ReceiveFuncs must not access conn-related fields on StdNetBind
		// unguarded. Close() nils the conn-related fields resulting in a panic
		// if they violate the mutex.
		fn(bufs, sizes, eps)
	}
}

func mockSetGSOSize(control *[]byte, gsoSize uint16) {
	*control = (*control)[:cap(*control)]
	binary.LittleEndian.PutUint16(*control, gsoSize)
}

func Test_coalesceMessages(t *testing.T) {
	cases := []struct {
		name     string
		buffs    [][]byte
		wantLens []int
		wantGSO  []int
	}{
		{
			name: "one message no coalesce",
			buffs: [][]byte{
				make([]byte, 1, 1),
			},
			wantLens: []int{1},
			wantGSO:  []int{0},
		},
		{
			name: "two messages equal len coalesce",
			buffs: [][]byte{
				make([]byte, 1, 2),
				make([]byte, 1, 1),
			},
			wantLens: []int{2},
			wantGSO:  []int{1},
		},
		{
			name: "two messages unequal len coalesce",
			buffs: [][]byte{
				make([]byte, 2, 3),
				make([]byte, 1, 1),
			},
			wantLens: []int{3},
			wantGSO:  []int{2},
		},
		{
			name: "three messages second unequal len coalesce",
			buffs: [][]byte{
				make([]byte, 2, 3),
				make([]byte, 1, 1),
				make([]byte, 2, 2),
			},
			wantLens: []int{3, 2},
			wantGSO:  []int{2, 0},
		},
		{
			name: "three messages limited cap coalesce",
			buffs: [][]byte{
				make([]byte, 2, 4),
				make([]byte, 2, 2),
				make([]byte, 2, 2),
			},
			wantLens: []int{6},
			wantGSO:  []int{2},
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			addr := &net.UDPAddr{
				IP:   net.ParseIP("127.0.0.1").To4(),
				Port: 1,
			}
			msgs := make([]ipv6.Message, len(tt.buffs))
			for i := range msgs {
				msgs[i].Buffers = make([][]byte, 1)
				msgs[i].OOB = make([]byte, 0, 2)
			}
			got := coalesceMessages(addr, &StdNetEndpoint{AddrPort: addr.AddrPort()}, tt.buffs, msgs, mockSetGSOSize, nil, 0)
			if got != len(tt.wantLens) {
				t.Fatalf("got len %d want: %d", got, len(tt.wantLens))
			}
			for i := range got {
				if msgs[i].Addr != addr {
					t.Errorf("msgs[%d].Addr != passed addr", i)
				}
				gotLen := 0
				for _, part := range msgs[i].Buffers {
					gotLen += len(part)
				}
				if gotLen != tt.wantLens[i] {
					t.Errorf("total length of msgs[%d].Buffers %d != %d", i, gotLen, tt.wantLens[i])
				}
				gotGSO, err := mockGetGSOSize(msgs[i].OOB)
				if err != nil {
					t.Fatalf("msgs[%d] getGSOSize err: %v", i, err)
				}
				if gotGSO != tt.wantGSO[i] {
					t.Errorf("msgs[%d] gsoSize %d != %d", i, gotGSO, tt.wantGSO[i])
				}
			}
		})
	}
}

func mockGetGSOSize(control []byte) (int, error) {
	if len(control) < 2 {
		return 0, nil
	}
	return int(binary.LittleEndian.Uint16(control)), nil
}

func Test_splitCoalescedMessages(t *testing.T) {
	newMsg := func(n, gso int) ipv6.Message {
		msg := ipv6.Message{
			Buffers: [][]byte{make([]byte, 1<<16-1)},
			N:       n,
			Addr:    &net.UDPAddr{},
			OOB:     make([]byte, 2),
		}
		binary.LittleEndian.PutUint16(msg.OOB, uint16(gso))
		if gso > 0 {
			msg.NN = 2
		}
		return msg
	}

	cases := []struct {
		name        string
		msgs        []ipv6.Message
		firstMsgAt  int
		wantNumEval int
		wantMsgLens []int
		wantErr     bool
	}{
		{
			name: "second last split last empty",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(3, 1),
				newMsg(0, 0),
			},
			firstMsgAt:  2,
			wantNumEval: 3,
			wantMsgLens: []int{1, 1, 1, 0},
			wantErr:     false,
		},
		{
			name: "second last no split last empty",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(0, 0),
			},
			firstMsgAt:  2,
			wantNumEval: 1,
			wantMsgLens: []int{1, 0, 0, 0},
			wantErr:     false,
		},
		{
			name: "second last no split last no split",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(1, 0),
			},
			firstMsgAt:  2,
			wantNumEval: 2,
			wantMsgLens: []int{1, 1, 0, 0},
			wantErr:     false,
		},
		{
			name: "second last no split last split",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(3, 1),
			},
			firstMsgAt:  2,
			wantNumEval: 4,
			wantMsgLens: []int{1, 1, 1, 1},
			wantErr:     false,
		},
		{
			name: "second last split last split",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(2, 1),
				newMsg(2, 1),
			},
			firstMsgAt:  2,
			wantNumEval: 4,
			wantMsgLens: []int{1, 1, 1, 1},
			wantErr:     false,
		},
		{
			name: "second last no split last split overflow",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(4, 1),
			},
			firstMsgAt:  2,
			wantNumEval: 4,
			wantMsgLens: []int{1, 1, 1, 1},
			wantErr:     true,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			sizes := make([]int, len(tt.msgs))
			got, err := new(StdNetBind).splitCoalescedMessages(tt.msgs[tt.firstMsgAt:], messageBuffers(tt.msgs), sizes, make([]Endpoint, len(tt.msgs)), tt.firstMsgAt, false, mockGetGSOSize)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err: %v", err)
			}
			if got != tt.wantNumEval {
				t.Fatalf("got to eval: %d want: %d", got, tt.wantNumEval)
			}
			for i, size := range sizes {
				if size != tt.wantMsgLens[i] {
					t.Fatalf("msg[%d].N: %d want: %d", i, size, tt.wantMsgLens[i])
				}
			}
		})
	}
}

func messageBuffers(msgs []ipv6.Message) [][]byte {
	bufs := make([][]byte, len(msgs))
	for i := range msgs {
		bufs[i] = msgs[i].Buffers[0]
	}
	return bufs
}

func TestGSOBufferOwnership(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 42}
	bufs := [][]byte{{1, 2}, {3, 4}, {5}}
	msgs := bind.getMessages()
	m := &(*msgs)[0]
	m.OOB = make([]byte, 0, 2)
	n := coalesceMessages(addr, &StdNetEndpoint{AddrPort: addr.AddrPort()}, bufs, *msgs, mockSetGSOSize, nil, 0)
	if n != 1 || len(m.Buffers) != len(bufs) {
		t.Fatal("expected one vector message")
	}
	parts := m.Buffers
	for i, part := range parts {
		if &part[0] != &bufs[i][0] || len(part) != len(bufs[i]) {
			t.Fatalf("segment %d copied or reordered", i)
		}
	}
	resetGSOVectors((*msgs)[:n])
	resetMessages((*msgs)[:n])
	for i, part := range parts {
		if part != nil || bufs[i] == nil {
			t.Fatalf("incorrect reset for segment %d", i)
		}
	}
	if len(m.Buffers) != 1 {
		t.Fatal("expected a single slot for retry")
	}
}

type shortBatchWriter struct {
	calls int
}

func (w *shortBatchWriter) WriteBatch(msgs []ipv6.Message, flags int) (int, error) {
	w.calls++
	switch w.calls {
	case 1:
		return 1, nil
	case 2:
		return 0, nil
	default:
		return len(msgs), nil
	}
}

func TestSendBatchNoProgress(t *testing.T) {
	w := new(shortBatchWriter)
	if err := sendBatch(w, make([]ipv6.Message, 2)); err != io.ErrNoProgress || w.calls != 2 {
		t.Fatalf("got %d writes and error %v", w.calls, err)
	}
}

func TestStdNetBindSingleFamilyPort(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			probe, err := net.ListenPacket(network, ":0")
			if err != nil {
				t.Skip(err)
			}
			port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
			probe.Close()
			old := controlFns
			defer func() { controlFns = old }()
			controlFns = []controlFn{func(family, address string, _ syscall.RawConn) error {
				if family != network {
					return syscall.EAFNOSUPPORT
				}
				if !strings.HasSuffix(address, ":"+strconv.Itoa(int(port))) {
					return fmt.Errorf("unexpected listen address %s", address)
				}
				return nil
			}}
			b := NewStdNetBind()
			defer b.Close()
			_, got, err := b.Open(port)
			if err != nil || got != port {
				t.Fatalf("Open(%d) returned %d, %v", port, got, err)
			}
		})
	}
}
