//go:build !linux

// SPDX-License-Identifier: MIT

package conn

import "syscall"

const trafficClassControlSize = 0

func enableReceiveTrafficClass(string, string, syscall.RawConn) error { return nil }
func getTrafficClass([]byte) byte                                     { return 0 }
func setTrafficClass(*[]byte, bool, byte)                             {}
