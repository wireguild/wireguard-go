//go:build !linux || android || (!amd64 && !arm64)

// SPDX-License-Identifier: MIT

package conn

import "net"

func newGROReader(*net.UDPConn) batchReader { return nil }
