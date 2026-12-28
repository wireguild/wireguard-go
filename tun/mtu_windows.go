// SPDX-License-Identifier: MIT

package tun

import (
	"time"
	"unsafe"

	"github.com/wireguild/wintun-go"
	"golang.org/x/sys/windows"
)

const defaultWintunMTU = 1420

func (tun *NativeTun) MTU() (int, error) {
	tun.mtuMu.Lock()
	defer tun.mtuMu.Unlock()
	return tun.mtu, nil
}

// ForceMTU overrides the reported MTU without changing Windows settings.
// Zero tracks the smallest available IPv4/IPv6 MTU once per second.
// If neither family is available, retain the last MTU (initially 1420).
func (tun *NativeTun) ForceMTU(mtu int) {
	tun.mtuMu.Lock()
	defer tun.mtuMu.Unlock()
	if tun.closed.Load() || mtu < 0 {
		return
	}
	old := tun.mtu
	if mtu == 0 {
		if tun.stopMonitor == nil {
			tun.startMonitor()
		}
	} else {
		tun.stopMonitorLocked()
		tun.mtu = mtu
	}
	if old != tun.mtu {
		tun.notifyMTULocked()
	}
}

func (tun *NativeTun) notifyMTULocked() {
	// The consumer queries MTU(), so one pending notification suffices.
	select {
	case tun.events <- EventMTUUpdate:
	default:
	}
}

func (tun *NativeTun) stopMonitorLocked() {
	if tun.stopMonitor != nil {
		close(tun.stopMonitor)
		tun.stopMonitor = nil
	}
}

// Called before publication or with mtuMu held.
func (tun *NativeTun) startMonitor() {
	stop := make(chan struct{})
	tun.stopMonitor = stop
	tun.mtu = interfaceMTU(tun.luid, tun.mtu)
	tun.monitor.Go(func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				tun.mtuMu.Lock()
				if tun.stopMonitor != stop {
					tun.mtuMu.Unlock()
					return
				}
				if mtu := interfaceMTU(tun.luid, tun.mtu); mtu != tun.mtu {
					tun.mtu = mtu
					tun.notifyMTULocked()
				}
				tun.mtuMu.Unlock()
			}
		}
	})
}

func interfaceMTU(luid uint64, fallback int) int {
	var mtu uint32
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		// The Windows ABI aligns InterfaceLuid at offset 8 even on 32-bit
		// systems. Shift the x/sys row's payload there and set Family at
		// the original base address. On 64-bit systems the shift is zero.
		var buf struct {
			_   [8 - unsafe.Offsetof(windows.MibIpInterfaceRow{}.InterfaceLuid)]byte
			row windows.MibIpInterfaceRow
			_   [8]byte
		}
		buf.row.InterfaceLuid = luid
		row := (*windows.MibIpInterfaceRow)(unsafe.Pointer(&buf))
		row.Family = family
		if err := windows.GetIpInterfaceEntry(row); err != nil {
			continue
		}
		if n := buf.row.NlMtu; n > 0 && n <= wintun.PacketSizeMax && (mtu == 0 || n < mtu) {
			mtu = n
		}
	}
	if mtu == 0 {
		return fallback
	}
	return int(mtu)
}
