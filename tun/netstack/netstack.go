/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/wireguild/wireguard-go/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type netTun struct {
	*Net
	closed    atomic.Bool
	closeOnce sync.Once
	events    chan tun.Event
	mtu       int
	batchSize int
}

// Net exposes sockets and name resolution on a userspace IP stack.
type Net struct {
	stack        *stack.Stack
	ep           *outboundEndpoint
	dnsServers   []netip.Addr
	hasV4, hasV6 bool
}

// CreateNetTUN creates a TUN device and its network stack. Close the device to release both.
func CreateNetTUN(localAddresses, dnsServers []netip.Addr, mtu int) (device tun.Device, network *Net, err error) {
	return CreateNetTUNWithOptions(localAddresses, dnsServers, mtu, Options{})
}

// Options configures the TUN link and socket buffering.
type Options struct {
	// OutboundQueueSize limits queued packets to 1..65536 (zero selects 1024).
	// Larger queues absorb longer bursts at the cost of memory and latency.
	OutboundQueueSize int
	// BatchSize limits packets per TUN read to 1..128 (zero selects 1).
	// Reads wait only for the first packet.
	BatchSize int
	// ReceiveBufferSize sets the per-socket receive buffer in bytes for
	// non-TCP sockets, including UDP. Zero keeps the gVisor default.
	ReceiveBufferSize int
}

// CreateNetTUNWithOptions is like CreateNetTUN with configurable link buffering.
func CreateNetTUNWithOptions(localAddresses, dnsServers []netip.Addr, mtu int, options Options) (device tun.Device, network *Net, err error) {
	if options.OutboundQueueSize < 0 || options.OutboundQueueSize > 65536 {
		return nil, nil, fmt.Errorf("invalid outbound queue size %d", options.OutboundQueueSize)
	}
	if options.BatchSize < 0 || options.BatchSize > 128 {
		return nil, nil, fmt.Errorf("invalid batch size %d", options.BatchSize)
	}
	if options.OutboundQueueSize == 0 {
		options.OutboundQueueSize = 1024
	}
	if options.BatchSize == 0 {
		options.BatchSize = 1
	}
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true,
	}
	dev := &netTun{
		Net: &Net{
			stack:      stack.New(opts),
			dnsServers: slices.Clone(dnsServers),
			ep: &outboundEndpoint{
				Endpoint: channel.New(0, uint32(mtu), ""),
				queue:    make(chan buffer.Buffer, options.OutboundQueueSize),
			},
		},
		batchSize: options.BatchSize,
		events:    make(chan tun.Event, 1),
		mtu:       mtu,
	}
	defer func() {
		if err != nil {
			dev.Close()
		}
	}()
	if options.ReceiveBufferSize != 0 {
		if _, err := dev.configureReceiveBuffer(options.ReceiveBufferSize); err != nil {
			return nil, nil, err
		}
	}
	sackEnabledOpt := tcpip.TCPSACKEnabled(true)
	tcpipErr := dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt)
	if tcpipErr != nil {
		return nil, nil, fmt.Errorf("could not enable TCP SACK: %v", tcpipErr)
	}

	tcpipErr = dev.stack.CreateNICWithOptions(1, dev.ep, stack.NICOptions{QDisc: dev.ep})
	if tcpipErr != nil {
		return nil, nil, fmt.Errorf("CreateNIC: %v", tcpipErr)
	}
	for _, ip := range localAddresses {
		if !ip.IsValid() {
			return nil, nil, fmt.Errorf("invalid local IP address")
		}
		protoNumber := protocolFor(ip)
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          protoNumber,
			AddressWithPrefix: netip.PrefixFrom(ip, ip.BitLen()),
		}
		tcpipErr := dev.stack.AddProtocolAddress(1, protoAddr, stack.AddressProperties{})
		if tcpipErr != nil {
			return nil, nil, fmt.Errorf("AddProtocolAddress(%v): %v", ip, tcpipErr)
		}
		if ip.Is4() {
			dev.hasV4 = true
		} else if ip.Is6() {
			dev.hasV6 = true
		}
	}
	if dev.hasV4 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if dev.hasV6 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}

	dev.events <- tun.EventUp
	return dev, dev.Net, nil
}

func (n *Net) configureReceiveBuffer(size int) (int, error) {
	var limits tcpip.ReceiveBufferSizeOption
	if err := n.stack.Option(&limits); err != nil {
		return 0, fmt.Errorf("get receive buffer limits: %v", err)
	}
	if size != 0 {
		limits.Default = size
		if err := n.stack.SetOption(limits); err != nil {
			return 0, fmt.Errorf("configure receive buffer: %v", err)
		}
	}
	return limits.Default, nil
}
