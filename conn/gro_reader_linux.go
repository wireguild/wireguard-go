//go:build linux && !android && (amd64 || arm64)

// SPDX-License-Identifier: MIT

package conn

import (
	"math/bits"
	"net"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const groSlots = IdealBatchSize / udpSegmentMaxDatagrams

// Only GRO reads have a small, fixed upper bound on the number of datagrams.
// Keep their syscall descriptors and source addresses with the socket.
type groReaderState struct {
	raw     syscall.RawConn
	headers [groSlots]unix.Mmsghdr
	vectors [groSlots]unix.Iovec
	names   [groSlots]unix.RawSockaddrInet6
	addrs   [groSlots]net.UDPAddr
	count   int
	errno   syscall.Errno
	read    func(uintptr) bool
}

func newGROReader(conn *net.UDPConn) batchReader {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	r := &groReaderState{raw: raw}
	r.read = r.readReady
	return r
}

func (r *groReaderState) readReady(fd uintptr) bool {
	for {
		n, _, err := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.headers[0])), uintptr(r.count), 0, 0, 0)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			return false
		}
		r.count, r.errno = int(n), err
		return true
	}
}

func (r *groReaderState) ReadBatch(msgs []ipv6.Message, _ int) (int, error) {
	r.count = len(msgs)
	for i := range msgs {
		m := &msgs[i]
		buf := m.Buffers[0]
		r.vectors[i] = unix.Iovec{Base: unsafe.SliceData(buf), Len: uint64(len(buf))}
		r.headers[i].Hdr = unix.Msghdr{
			Name: (*byte)(unsafe.Pointer(&r.names[i])), Namelen: unix.SizeofSockaddrInet6,
			Iov: &r.vectors[i], Iovlen: 1,
			Control: unsafe.SliceData(m.OOB), Controllen: uint64(len(m.OOB)),
		}
	}
	err := r.raw.Read(r.read)
	// Do not pin caller buffers while the socket is idle.
	clear(r.vectors[:])
	for i := range msgs {
		r.headers[i].Hdr.Control = nil
	}
	if err != nil {
		return 0, err
	}
	if r.errno != 0 {
		return 0, os.NewSyscallError("recvmmsg", r.errno)
	}
	for i := range r.count {
		h := &r.headers[i]
		name := &r.names[i]
		addr := &r.addrs[i]
		// Both supported targets are little-endian.
		addr.Port = int(bits.ReverseBytes16(name.Port))
		addr.Zone = ""
		switch {
		case name.Family == unix.AF_INET && h.Hdr.Namelen == unix.SizeofSockaddrInet4:
			addr.IP = (*unix.RawSockaddrInet4)(unsafe.Pointer(name)).Addr[:]
		case name.Family == unix.AF_INET6 && h.Hdr.Namelen == unix.SizeofSockaddrInet6:
			addr.IP = name.Addr[:]
			if id := int(name.Scope_id); id != 0 {
				if iface, err := net.InterfaceByIndex(id); err == nil {
					addr.Zone = iface.Name
				} else {
					addr.Zone = strconv.Itoa(id)
				}
			}
		default:
			return 0, unix.EAFNOSUPPORT
		}
		m := &msgs[i]
		m.Addr, m.N, m.NN, m.Flags = addr, int(h.Len), int(h.Hdr.Controllen), int(h.Hdr.Flags)
	}
	return r.count, nil
}
