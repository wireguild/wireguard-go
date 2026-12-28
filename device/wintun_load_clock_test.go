//go:build wintun_integration && !windows

// SPDX-License-Identifier: MIT

package device

import "time"

func udpTimestamp() int64 { return time.Now().UnixNano() }
