// SPDX-License-Identifier: MIT

package conn

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

var trafficClassControlSize = unix.CmsgSpace(4)

func enableReceiveTrafficClass(network, _ string, raw syscall.RawConn) error {
	level, option := unix.IPPROTO_IP, unix.IP_RECVTOS
	if network == "udp6" {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), level, option, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

func getTrafficClass(control []byte) byte {
	for len(control) >= unix.SizeofCmsghdr {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			break
		}
		switch {
		case hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_TOS && len(data) >= 1:
			return data[0]
		case hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_TCLASS && len(data) >= 4:
			return byte(binary.NativeEndian.Uint32(data))
		}
		control = rest
	}
	return 0
}

func setTrafficClass(control *[]byte, v6 bool, class byte) {
	if class == 0 {
		return
	}
	start := len(*control)
	*control = append(*control, make([]byte, trafficClassControlSize)...)
	buf := (*control)[start:]
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level, hdr.Type = unix.IPPROTO_IP, unix.IP_TOS
	if !v6 {
		hdr.SetLen(unix.CmsgLen(1))
		buf[unix.CmsgLen(0)] = class
		return
	}
	hdr.Level, hdr.Type = unix.IPPROTO_IPV6, unix.IPV6_TCLASS
	hdr.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(buf[unix.CmsgLen(0):], uint32(class))
}
