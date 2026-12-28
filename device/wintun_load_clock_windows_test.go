//go:build wintun_integration

// SPDX-License-Identifier: MIT

package device

import "golang.org/x/sys/windows"

// Use the same high-resolution wall clock for both processes. On Windows,
// a loopback round trip can fit entirely within one tick of time.Now.
func udpTimestamp() int64 {
	var now windows.Filetime
	windows.GetSystemTimePreciseAsFileTime(&now)
	return now.Nanoseconds()
}
