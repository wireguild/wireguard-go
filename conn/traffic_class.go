// SPDX-License-Identifier: MIT

package conn

import (
	"errors"
	"runtime"
)

// DefaultTrafficClassConfig enables ECN on Linux and leaves DSCP copying off.
func DefaultTrafficClassConfig() TrafficClassConfig {
	return TrafficClassConfig{ECN: runtime.GOOS == "linux"}
}

// TrafficClassConfig selects traffic class handling for a bind.
// The explicit zero value disables both options.
type TrafficClassConfig struct {
	// CopyDSCP exposes the inner packet's six DSCP bits in the outer IP header.
	CopyDSCP bool
	// ECN enables RFC 6040 processing. For legacy peers that cannot
	// decapsulate ECN, use Peer.SetECNCompatibility(true).
	ECN bool
}

func (c TrafficClassConfig) mask() byte {
	var mask byte
	if c.CopyDSCP {
		mask |= 0xfc
	}
	if c.ECN {
		mask |= 3
	}
	return mask
}

// NewStdNetBindWithTrafficClass creates a bind for use with device.NewDevice.
// Nonzero options require Linux. Handshakes and keepalives remain unmarked.
func NewStdNetBindWithTrafficClass(config TrafficClassConfig) (Bind, error) {
	if config.mask() != 0 && runtime.GOOS != "linux" {
		return nil, errors.New("traffic class propagation requires Linux")
	}
	return newStdNetBind(config), nil
}

// TrafficClassMask returns the inner header bits to copy on transmission.
func (s *StdNetBind) TrafficClassMask() byte { return s.trafficClass.mask() }

// ReceivedECN returns the ECN field of the received datagram or zero when disabled.
func (e *StdNetEndpoint) ReceivedECN() byte { return e.ecn }
