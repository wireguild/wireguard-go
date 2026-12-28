//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"io"
	"testing"

	"github.com/wireguild/wireguard-go/udpflow"
)

const reportMagic = 0x5747464545443031

type loadControl struct {
	sender, opposite *udpflow.Sender
	reports          uint64
	receiver         udpflow.Receiver
	packet           [24]byte
}

// Reports travel on the same pair of connected UDP sockets as the data.
// Only the reader of the reverse flow can advance the sender's window.
func (f *loadFlow) reportDelivery(id uint64) error {
	c := f.control
	through, delivered, due := c.receiver.Processed(id)
	if !due {
		return nil
	}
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
	for _, f := range flows {
		stats := f.control.sender.Stats()
		if stats.Reports == 0 {
			b.Error("no receiver feedback for UDP stream")
		}
		sent += f.control.reports
		reports += stats.Reports
		window += stats.Window
		cuts += stats.Reductions
		probes += stats.Probes
		waits += stats.Waits
		stalls += stats.Stalls
	}
	b.ReportMetric(float64(sent), "feedback-sent")
	b.ReportMetric(float64(reports), "feedback-reports")
	b.ReportMetric(float64(window)/float64(len(flows)), "window-mean")
	b.ReportMetric(float64(cuts), "window-cuts")
	b.ReportMetric(float64(probes), "probes")
	b.ReportMetric(float64(waits), "window-waits")
	b.ReportMetric(float64(stalls), "window-stalls")
}
