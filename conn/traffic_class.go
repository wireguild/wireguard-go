// SPDX-License-Identifier: MIT

package conn

import (
	"errors"
	"runtime"
)

// TrafficClassConfig applies to every peer on a bind. Both options default to off.
type TrafficClassConfig struct {
	// CopyDSCP exposes the inner packet's six DSCP bits in the outer IP header.
	CopyDSCP bool
	// ECN enables RFC 6040 normal mode. Only enable this if all remote
	// tunnel endpoints support ECN decapsulation. There is no negotiation.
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
