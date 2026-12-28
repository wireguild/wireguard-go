//go:build wintun_integration

// SPDX-License-Identifier: MIT

package tun

import (
	"fmt"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	getProcessHandleCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
	getThreadID           = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetThreadId")
	ntQueryObject         = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")
)

func processHandles(t *testing.T) uint32 {
	t.Helper()
	var n uint32
	if ok, _, err := getProcessHandleCount.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n))); ok == 0 {
		t.Fatal(err)
	}
	return n
}

// PROCESS_HANDLE_SNAPSHOT_INFORMATION begins with two ULONG_PTRs followed
// by PROCESS_HANDLE_TABLE_ENTRY_INFO records. Query only this process.
type processHandleEntry struct {
	handle                                  windows.Handle
	handles, pointers                       uintptr
	access, typeIndex, attributes, reserved uint32
}

func handleInventory(t *testing.T) map[string]int {
	t.Helper()
	const word = unsafe.Sizeof(uintptr(0))
	const entryWords = unsafe.Sizeof(processHandleEntry{}) / word
	for capacity := uintptr(processHandles(t)) + 64; capacity <= 1<<20; capacity *= 2 {
		buf := make([]uintptr, 2+capacity*entryWords)
		err := windows.NtQueryInformationProcess(windows.CurrentProcess(), windows.ProcessHandleInformation,
			unsafe.Pointer(&buf[0]), uint32(len(buf)*int(word)), nil)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH || err == windows.STATUS_BUFFER_TOO_SMALL {
			continue
		}
		if err != nil {
			t.Fatal("snapshot process handles: ", err)
		}
		if buf[0] > capacity {
			t.Fatalf("snapshot returned %d handles for %d slots", buf[0], capacity)
		}
		entries := unsafe.Slice((*processHandleEntry)(unsafe.Pointer(&buf[2])), buf[0])
		types := make(map[uint32]string)
		counts := make(map[uint32]int)
		var info [256]uintptr
		for _, e := range entries {
			counts[e.typeIndex]++
			if types[e.typeIndex] != "" {
				continue
			}
			// Request only ObjectTypeInformation. A handle can disappear
			// concurrently, so retry on the next handle of the same type.
			const objectTypeInformation = 2
			status, _, _ := ntQueryObject.Call(uintptr(e.handle), objectTypeInformation,
				uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0)
			if status == 0 {
				types[e.typeIndex] = (*windows.NTUnicodeString)(unsafe.Pointer(&info)).String()
			}
		}
		inventory := make(map[string]int)
		for index, n := range counts {
			name := types[index]
			if name == "" {
				name = fmt.Sprintf("type#%d", index)
			}
			inventory[name] += n
		}
		// Multiple handles may refer to a single OS thread. Preserve the
		// total, including handles that disappeared during enumeration.
		seen := make(map[uintptr]bool)
		for _, e := range entries {
			if types[e.typeIndex] != "Thread" {
				continue
			}
			id, _, _ := getThreadID.Call(uintptr(e.handle))
			if id == 0 {
				continue
			}
			if seen[id] {
				inventory["Thread"]--
				inventory["Thread/extra"]++
			}
			seen[id] = true
		}
		return inventory
	}
	t.Fatal("snapshot exceeds one million handle slots")
	return nil
}
