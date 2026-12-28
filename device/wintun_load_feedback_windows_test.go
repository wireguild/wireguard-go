//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/udpflow"
)

const reportMagic = 0x5747464545443031

type loadControl struct {
	sender, opposite   *udpflow.Sender
	outgoing, incoming *udpflow.Piggyback
	attached           uint64
	reports            uint64
	receiver           udpflow.Receiver
	packet             [24]byte
}

// Reports travel on the same pair of connected UDP sockets as the data.
// Only the reader of the reverse flow can advance the sender's window.
func (f *loadFlow) reportDelivery(id uint64) error {
	c := f.control
	through, delivered, due := c.receiver.Processed(id)
	if !due {
		return nil
	}
	if c.outgoing != nil {
		c.outgoing.Queue(through, delivered)
		return nil
	}
	return f.sendReport(through, delivered)
}

func (f *loadFlow) runReports(ctx context.Context) error {
	err := f.control.outgoing.Run(ctx, f.sendReport)
	if err == context.Canceled {
		return nil
	}
	return err
}

func (f *loadFlow) sendReport(through, delivered uint64) error {
	c := f.control
	binary.LittleEndian.PutUint64(c.packet[:], reportMagic)
	binary.LittleEndian.PutUint64(c.packet[8:], through)
	binary.LittleEndian.PutUint64(c.packet[16:], delivered)
	n, err := f.dst.Write(c.packet[:])
	if err == nil && n != len(c.packet) {
		return io.ErrShortWrite
	}
	c.reports++
	return err
}

func observeFeedback(b *testing.B, flows []*loadFlow) {
	var sent, reports, window, cuts, probes, waits, stalls uint64
	var attached uint64
	var delay, rate float64
	for _, f := range flows {
		stats := f.control.sender.Stats()
		if stats.Reports == 0 {
			b.Error("no receiver feedback for UDP stream")
		}
		sent += f.control.reports
		attached += f.control.attached
		delay += float64(stats.FeedbackDelay.Microseconds())
		rate += stats.PacketsPerSecond
		reports += stats.Reports
		window += stats.Window
		cuts += stats.Reductions
		probes += stats.Probes
		waits += stats.Waits
		stalls += stats.Stalls
	}
	if flows[0].control.outgoing != nil && attached == 0 {
		b.Error("no report attached to reverse traffic")
	}
	b.ReportMetric(float64(attached), "feedback-attached")
	b.ReportMetric(delay/float64(len(flows)), "feedback-delay-us")
	b.ReportMetric(rate, "estimated-pps")
	b.ReportMetric(float64(sent), "feedback-sent")
	b.ReportMetric(float64(reports), "feedback-reports")
	b.ReportMetric(float64(window)/float64(len(flows)), "window-mean")
	b.ReportMetric(float64(cuts), "window-cuts")
	b.ReportMetric(float64(probes), "probes")
	b.ReportMetric(float64(waits), "window-waits")
	b.ReportMetric(float64(stalls), "window-stalls")
}

// No reverse payload is available after warmup. Feedback must still cross
// the encrypted tunnel and return credit beyond the initial send window.
func TestWintunPiggybackIdleReverse(t *testing.T) {
	p := newWintunPair(t, defaultWintun(t), conn.NewDefaultBind())
	client, server := loadSockets(t, p, "udp", 32201)
	deadline := time.Now().Add(10 * time.Second)
	checkWindows(t, client.SetDeadline(deadline))
	checkWindows(t, server.SetDeadline(deadline))
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	f := loadFlow{dst: server, control: &loadControl{outgoing: udpflow.NewPiggyback()}}
	done := make(chan error, 1)
	go func() { done <- f.runReports(ctx) }()
	defer func() { cancel(); checkWindows(t, <-done) }()
	s := udpflow.NewSender()
	var data [64]byte
	var report [25]byte
	for i := uint64(1); i <= 256; i++ {
		id, err := s.Next(ctx)
		checkWindows(t, err)
		binary.LittleEndian.PutUint64(data[:], id)
		_, err = client.Write(data[:])
		checkWindows(t, err)
		n, err := server.Read(data[:])
		checkWindows(t, err)
		if n != len(data) || binary.LittleEndian.Uint64(data[:]) != i {
			t.Fatalf("invalid datagram %d", i)
		}
		checkWindows(t, f.reportDelivery(i))
		if i%64 != 0 {
			continue
		}
		for {
			n, err := client.Read(report[:])
			checkWindows(t, err)
			if n != 24 || binary.LittleEndian.Uint64(report[:]) != reportMagic {
				t.Fatal("invalid standalone report")
			}
			high, count := binary.LittleEndian.Uint64(report[8:]), binary.LittleEndian.Uint64(report[16:])
			if high != count || high > i {
				t.Fatalf("invalid feedback %d/%d", high, count)
			}
			s.Feedback(high, count)
			if high == i {
				break
			}
		}
	}
	if st := s.Stats(); st.Probes != 0 || st.Reports < 4 {
		t.Fatal(st)
	}
}
