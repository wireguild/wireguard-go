/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"

	"golang.org/x/sys/windows"

	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/device"
	"github.com/wireguild/wireguard-go/ipc"
	"github.com/wireguild/wireguard-go/tun"
)

const (
	ExitSetupSuccess = 0
	ExitSetupFailed  = 1
)

func windowsTransport(value string) (conn.Bind, tun.WintunOptions, error) {
	batch := 1
	if value != "" {
		n, err := strconv.Atoi(value)
		if err != nil {
			return nil, tun.WintunOptions{}, err
		}
		batch = n
	}
	bind, err := conn.NewWinRingBindWithBatchSize(batch)
	if err != nil {
		return nil, tun.WintunOptions{}, err
	}
	// Match the actual bind, including the single-packet Winsock fallback.
	return bind, tun.WintunOptions{
		RequestedGUID:        tun.WintunStaticRequestedGUID,
		MTU:                  device.DefaultMTU,
		RestartOnInvalidData: true,
		BatchSize:            bind.BatchSize(),
	}, nil
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(ExitSetupFailed)
	}
	interfaceName := os.Args[1]

	fmt.Fprintln(os.Stderr, "Warning: this is a test program for Windows, mainly used for debugging this Go package. For a real WireGuard for Windows client, the repo you want is <https://git.zx2c4.com/wireguard-windows/>, which includes this code as a module.")

	logger := device.NewLogger(
		device.LogLevelVerbose,
		fmt.Sprintf("(%s) ", interfaceName),
	)
	logger.Verbosef("Starting wireguard-go version %s", Version)

	bind, opts, err := windowsTransport(os.Getenv("WG_WINDOWS_BATCH_SIZE"))
	if err != nil {
		logger.Errorf("Invalid WG_WINDOWS_BATCH_SIZE: %v", err)
		os.Exit(ExitSetupFailed)
	}
	logger.Verbosef("Windows batch size: %d", opts.BatchSize)
	nic, err := tun.CreateTUNWithOptions(interfaceName, opts)
	if err == nil {
		realInterfaceName, err2 := nic.Name()
		if err2 == nil {
			interfaceName = realInterfaceName
		}
	} else {
		logger.Errorf("Failed to create TUN device: %v", err)
		os.Exit(ExitSetupFailed)
	}

	device := device.NewDevice(nic, bind, logger)
	err = device.Up()
	if err != nil {
		logger.Errorf("Failed to bring up device: %v", err)
		os.Exit(ExitSetupFailed)
	}
	logger.Verbosef("Device started")

	uapi, err := ipc.UAPIListen(interfaceName)
	if err != nil {
		logger.Errorf("Failed to listen on uapi socket: %v", err)
		os.Exit(ExitSetupFailed)
	}

	errs := make(chan error)
	term := make(chan os.Signal, 1)

	go func() {
		for {
			conn, err := uapi.Accept()
			if err != nil {
				errs <- err
				return
			}
			go device.IpcHandle(conn)
		}
	}()
	logger.Verbosef("UAPI listener started")

	// wait for program to terminate

	signal.Notify(term, os.Interrupt)
	signal.Notify(term, os.Kill)
	signal.Notify(term, windows.SIGTERM)

	select {
	case <-term:
	case <-errs:
	case <-device.Wait():
	}

	// clean up

	uapi.Close()
	device.Close()

	logger.Verbosef("Shutting down")
}
