//go:build linux && !android

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Keep the PKTINFO payload with the endpoint, independent of the pooled OOB buffer.
type stickySource struct {
	data [unix.SizeofInet6Pktinfo]byte
	size uint8
}

func (e *StdNetEndpoint) SrcIP() netip.Addr {
	switch e.src.size {
	case unix.SizeofInet4Pktinfo:
		info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&e.src.data[0]))
		return netip.AddrFrom4(info.Spec_dst)
	case unix.SizeofInet6Pktinfo:
		info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&e.src.data[0]))
		// TODO: set zone. in order to do so we need to check if the address is
		// link local, and if it is perform a syscall to turn the ifindex into a
		// zone string because netip uses string zones.
		return netip.AddrFrom16(info.Addr)
	}
	return netip.Addr{}
}

func (e *StdNetEndpoint) SrcIfidx() int32 {
	switch e.src.size {
	case unix.SizeofInet4Pktinfo:
		info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&e.src.data[0]))
		return info.Ifindex
	case unix.SizeofInet6Pktinfo:
		info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&e.src.data[0]))
		return int32(info.Ifindex)
	}
	return 0
}

func (e *StdNetEndpoint) SrcToString() string {
	return e.SrcIP().String()
}

// getSrcFromControl parses the control for PKTINFO and if found updates ep with
// the source information found.
func getSrcFromControl(control []byte, ep *StdNetEndpoint) {
	ep.ClearSrc()

	for len(control) >= unix.SizeofCmsghdr {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return
		}
		switch {
		case hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO && len(data) == unix.SizeofInet4Pktinfo,
			hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_PKTINFO && len(data) == unix.SizeofInet6Pktinfo:
			ep.src.size = uint8(copy(ep.src.data[:], data))
			return
		}
		control = rest
	}
}

// setSrcControl writes the sticky source before any traffic class or GSO data.
func setSrcControl(control *[]byte, ep *StdNetEndpoint) {
	*control = (*control)[:0]
	size := int(ep.src.size)
	if size == 0 || cap(*control) < unix.CmsgSpace(size) {
		return
	}
	buf := (*control)[:unix.CmsgSpace(size)]
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level, hdr.Type = unix.IPPROTO_IP, unix.IP_PKTINFO
	if size == unix.SizeofInet6Pktinfo {
		hdr.Level, hdr.Type = unix.IPPROTO_IPV6, unix.IPV6_PKTINFO
	}
	hdr.SetLen(unix.CmsgLen(size))
	copy(buf[unix.CmsgLen(0):], ep.src.data[:size])
	clear(buf[unix.CmsgLen(size):])
	*control = buf
}

// stickyControlSize returns the recommended buffer size for pooling sticky
// offloading control data.
var stickyControlSize = unix.CmsgSpace(unix.SizeofInet6Pktinfo)

const StdNetSupportsStickySockets = true
