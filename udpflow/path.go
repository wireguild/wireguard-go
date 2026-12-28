// SPDX-License-Identifier: MIT

package udpflow

import "time"

// Sample one packet at a time. Feedback delay includes receiver processing
// and report batching. Rate is measured over a full delivery window so
// adjacent reports in one burst cannot imply an unlimited delivery rate.
type pathSample struct {
	id, baseCount    uint64
	sentAt, baseTime time.Time
}

func (s *Sender) sampleSend(id uint64) {
	if s.sample.id == 0 {
		s.sample.id = id
		s.sample.sentAt = time.Now()
		if s.sample.baseTime.IsZero() {
			s.sample.baseTime = s.sample.sentAt
			s.sample.baseCount = s.delivered
		}
	}
}

func (s *Sender) sampleDelivery(through, delivered uint64, now time.Time) {
	p := &s.sample
	if p.id != 0 && through >= p.id {
		d := now.Sub(p.sentAt)
		if d > 0 {
			if s.stats.FeedbackDelay == 0 {
				s.stats.FeedbackDelay = d
			} else {
				s.stats.FeedbackDelay += (d - s.stats.FeedbackDelay) / 8
			}
		}
		p.id = 0
	}
	if delivered-p.baseCount < s.stats.Window || p.baseTime.IsZero() {
		return
	}
	if elapsed := now.Sub(p.baseTime); elapsed > 0 {
		rate := float64(delivered-p.baseCount) / elapsed.Seconds()
		if s.stats.PacketsPerSecond == 0 {
			s.stats.PacketsPerSecond = rate
		} else {
			s.stats.PacketsPerSecond += (rate - s.stats.PacketsPerSecond) / 4
		}
		p.baseTime, p.baseCount = now, delivered
	}
}

func (s *Sender) nextWindow() uint64 {
	w := s.stats.Window
	// Allow two feedback delays plus a full report interval. Limit
	// changes to a quarter per round even when the estimate is noisy.
	target := float64(maxWindow)
	if s.stats.PacketsPerSecond > 0 && s.stats.FeedbackDelay > 0 {
		target = min(target, 2*s.stats.PacketsPerSecond*s.stats.FeedbackDelay.Seconds()+minWindow)
	}
	return min(maxWindow, max(w-w/4, min(w+w/4, uint64(target))))
}
