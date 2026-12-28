# WireGuild / wireguard-go

This repository is a fork of [wireguard-go](https://git.zx2c4.com/wireguard-go/), the Go implementation of [WireGuard](https://www.wireguard.com/).

The Go module is `github.com/wireguild/wireguard-go`. Import packages such as `github.com/wireguild/wireguard-go/device` and `github.com/wireguild/wireguard-go/tun/netstack` from the same module.

## Usage

Most Linux kernel WireGuard users are used to adding an interface with `ip link add wg0 type wireguard`. With wireguard-go, instead simply run:

```
$ wireguard-go wg0
```

This will create an interface and fork into the background. To remove the interface, use the usual `ip link del wg0`, or if your system does not support removing interfaces directly, you may instead remove the control socket via `rm -f /var/run/wireguard/wg0.sock`, which will result in wireguard-go shutting down.

To run wireguard-go without forking to the background, pass `-f` or `--foreground`:

```
$ wireguard-go -f wg0
```

When an interface is running, you may use [`wg(8)`](https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8) to configure it, as well as the usual `ip(8)` and `ifconfig(8)` commands.

To run with more logging you may set the environment variable `LOG_LEVEL=debug`.

## Platforms

### Linux

This will run on Linux; however you should instead use the kernel module, which is faster and better integrated into the OS. See the [installation page](https://www.wireguard.com/install/) for instructions.

### macOS

This runs on macOS using the utun driver. It does not yet support sticky sockets, and won't support fwmarks because of Darwin limitations. Since the utun driver cannot have arbitrary interface names, you must either use `utun[0-9]+` for an explicit interface name or `utun` to have the kernel select one for you. If you choose `utun` as the interface name, and the environment variable `WG_TUN_NAME_FILE` is defined, then the actual name of the interface chosen by the kernel is written to the file specified by that variable.

### Windows

Windows builds use the [WireGuild Go bindings](https://github.com/wireguild/wintun-go) for [Wintun](https://www.wintun.net/). Place the official `wintun.dll` for the target architecture next to the executable.

The existing constructors retain a single packet per read, an 8 MiB ring and adaptive spinning for up to 12.5 µs at high rates. Windows applications can tune both sides of the tunnel independently.

```go
bind, err := conn.NewWinRingBindWithBatchSize(16)
if err != nil {
    return err
}
nic, err := tun.CreateTUNWithOptions("WireGuild", tun.WintunOptions{
    RingCapacity: 8 << 20,
    BatchSize:    16,
    MTU:          1420,
})
if err != nil {
    return err
}
dev := device.NewDevice(nic, bind, logger)
```

- `tun.OpenTUN` starts a session on an existing adapter. Keep its original owner alive. `CreateTUNWithOptions` creates a new adapter.
- A zero MTU in the new options follows the smallest available IPv4 or IPv6 interface MTU, polled once per second. `ForceMTU(0)` resumes tracking. The legacy constructors retain their fixed 1420 fallback.
- Ring capacity must be a power of two between 128 KiB and 64 MiB. `nic.Stats().SendRingDrops` counts packets dropped when the Wintun send ring fills.
- `EmptyReads` counts empty records already released by the bindings. The reader skips them, but fails after 64 consecutive empty records. `InvalidReads` counts native Wintun invalid-data errors. By default a native error stops the reader. Set `RestartOnInvalidData: true` to replace the session once on the same adapter when the DLL returns `ERROR_INVALID_DATA`. This discards both queues and may interrupt traffic. `SessionRestarts` counts successful replacements. A failed replacement or a second native error ends the read with an error.
- Batch limits are 1, 8, 16, 32 or 64. Reads return available packets without waiting to fill a batch. Check `bind.BatchSize()` because Windows can fall back to the standard UDP bind when registered I/O is unavailable.
- `conn.NewWinRingBindWithQueueSize(batch, depth)` accepts 64–8192 RIO slots per direction and IP family. Zero selects 1024. The four rings reserve 8 MiB at the default depth. `WinRingBind.Stats()` reports socket buffer sizes, submissions that failed, completion errors and queue occupancy per family. RX preposts all slots and TX reaps completions when it needs space, so high occupancy alone does not establish a loss.
- A negative `SpinDuration` disables adaptive spinning. A positive duration sets its upper bound.

The [Windows driver workflow](.github/workflows/wintun.yml) uses a pinned Wintun bindings checkout in a temporary Go workspace. The regular module build still uses the version in `go.mod`. The driver tests require an elevated, disposable Windows machine. They assign 192.0.2.1/30 and 2001:db8:fe::1/126 to a temporary adapter and exercise a second peer over loopback.

The [Go benchmark runner](.github/wintunbench/main.go) runs alongside the isolated Wintun ring test. The five independent Windows jobs cover the ring, controlled load, stress, latency and UDP transport. Compare builds within each job because runners can differ. The default-tunnel comparison covers master, master with updated bindings, and the branch in all six execution orders. The job summary reports medians and paired percentage changes. Only complete pairs contribute to a comparison. Failed or missing cases fail the job after the remaining runs finish. Raw measurements and separate echo CPU profiles are kept for 14 days. CPU (100% per logical core) and working set cover both peers and the in-process harness.

- The direct ring test sends UDP from 192.0.2.5/30 without WireGuard, gVisor or RIO. It compares 128 KiB and 8 MiB rings with batch sizes 1 and 64. A separate recovery test injects a single native read error and checks the adapter LUID and delivery on the new session.
- The transport benchmark compares all four RIO and standard UDP pairings with requested socket buffers of 128 KiB, 1, 4, 8 and 16 MiB. Check the actual buffer sizes and both directions' send and receive counts in the logs.
- Each echo operation sends 32 UDP requests. Goodput counts on-time replies once. RTT percentiles cover up to 65,536 recent on-time replies. A 500 ms burst deadline records a timeout. The client tracks late replies by sequence number and waits up to another 500 ms after measurement for outstanding replies. Loss counts replies still missing at that point. Compare client and server counts to locate the affected direction.
- Paced UDP splits a total payload budget of 10, 50, 100, 250, 500 or 1000 Mbit/s across both directions and one or four streams per direction. Compare the target with actual socket writes (`offered-Mbit/s`) and in-window delivery (`Mbit/s`). The generator bounds catch-up after a stall. UDP loss excludes packets recovered during the 500 ms drain.
- PPS trials use a separate Windows sender process and a gVisor receiver on the same host. Each target from 10,000 to 200,000 packets/s runs for three seconds. One-way p99 uses the shared host clock for packets received before the sender stopped. The report ranks median delivered rates only when loss after draining stays below 0.01% in both trials. This is a sampled operating point, not a guaranteed limit.
- `netstack.CreateNetTUNWithOptions` accepts `OutboundQueueSize` (default 1024 packets) and `BatchSize` (default 1). `Net.OutboundQueueStats()` reports capacity, current depth and cumulative overflow. The queue benchmark varies gVisor capacity, read batch, RIO depth and application pacing separately. Before a UDP write, an application can call `Net.WaitForOutboundSpace(ctx)`. At 75% occupancy it waits until the queue is at most half full. Cancellation and device closure unblock waiters. Other senders can still fill the available space. The benchmark compares this policy with timed pauses and unrestricted writes. Compare actual offered rates along with losses. The stack itself never waits for the application to drain a full link.
- Separate unpaced stress tests (`mbps=0`) exercise saturation. A flow with zero in-window delivery fails even if the drain recovers packets. TCP checks ordered delivery through shutdown. The batch comparison uses four duplex streams at 50 Mbit/s and without pacing, with batch sizes 1, 8, 16, 32 and 64.
- Diagnostic runs count UDP sends, TUN reads, encrypted sends and receives, TUN writes and final deliveries in each direction relative to Windows. RX includes admissions to the gVisor outbound queue, the queue depth after draining and, when available, Wintun send-ring drops. These counts localize gaps. Queue notifications include all outbound traffic, encrypted packets are identified by type and padded length, and a failed bind send may have partially succeeded. Use the isolated test network and compare against the uninstrumented runs.
- The adapter test records handle types and Go thread counts over 1000 reopen cycles. Separate processes run 100 cycles each for adapter opens, sessions and MTU monitoring. After ten warmup cycles it requires five stable samples by cycle 30. The baseline then stays fixed. Growth above four handles after a one-second settling period fails the test.

### FreeBSD

This will run on FreeBSD. It does not yet support sticky sockets. Fwmark is mapped to `SO_USER_COOKIE`.

### OpenBSD

This will run on OpenBSD. It does not yet support sticky sockets. Fwmark is mapped to `SO_RTABLE`. Since the tun driver cannot have arbitrary interface names, you must either use `tun[0-9]+` for an explicit interface name or `tun` to have the program select one for you. If you choose `tun` as the interface name, and the environment variable `WG_TUN_NAME_FILE` is defined, then the actual name of the interface chosen by the kernel is written to the file specified by that variable.

## Building

Use Go 1.27.5 or later.

```sh
git clone https://github.com/wireguild/wireguard-go.git
cd wireguard-go
go build .
go test ./...
```

On Unix, `make` builds the same binary and `make install` installs it under `$(PREFIX)/bin`.

## Tunnel interoperability tests

The [CI workflow](.github/workflows/test.yml) tests the Linux executable against both kernel WireGuard and the pre-ECN revision `cf69645`. Each run uses two containers on an internal Docker network. The Docker host needs Linux WireGuard and `/dev/net/tun`. Only the test containers need `NET_ADMIN`.

Run the kernel test from the repository root on Linux. Pass a second Linux binary to test against that version instead of the kernel.

```sh
CGO_ENABLED=0 go build -o artifacts/wireguard-go .
tests/interop.sh artifacts/wireguard-go
```

The test checks the handshake, traffic counters, full-MTU IPv4 and IPv6 packets, TCP payload integrity, port conflicts, endpoint roaming and UDP delivery. The broader [namespace suite](tests/netns.sh) is separate and includes NAT and routing tests.

## Device API

Use `dev.PeerStats(publicKey)` to read `RxBytes`, `TxBytes` and `LastHandshake` without parsing UAPI output. The second return value is false for an unknown peer. For a known peer, a zero `time.Time` means no handshake has completed.

`dev.SetListenPort(port)` rebinds a running device immediately or configures the next `Up` while down. Pass zero to request an automatically assigned port. Read the selected port with `dev.ListenPort()` after the bind succeeds. Opening a new port closes the old sockets first. If opening fails, the port resets to zero and you must rebind to resume receiving traffic.

### Linux traffic classification

Linux enables [ECN](https://www.rfc-editor.org/rfc/rfc6040#section-4) by default. This applies to the command line, `conn.NewDefaultBind()` and `conn.NewStdNetBind()`. Set `WG_ECN=0` to disable ECN for the whole interface. On other platforms ECN stays off.

WireGuard does not negotiate ECN. An older peer can exchange packets but may ignore congestion marks on the outer header. In Go, call `peer.SetECNCompatibility(true)` for a peer with unknown or missing support. This clears outbound ECN bits for that peer while preserving inbound processing. `peer.SendsECN()` reports the local sending policy only. Set compatibility to false to restore the bind's policy.

DSCP copying remains off by default. `WG_COPY_DSCP=1` exposes the inner traffic class to observers along the tunnel path. To opt in from Go while keeping the platform's ECN default, start with `conn.DefaultTrafficClassConfig()`. An explicit `conn.TrafficClassConfig{}` disables both features.

```go
cfg := conn.DefaultTrafficClassConfig()
cfg.CopyDSCP = true
bind, err := conn.NewStdNetBindWithTrafficClass(cfg)
if err != nil {
    return err
}
dev := device.NewDevice(tunDevice, bind, logger)
```

## Userspace networking

The [netstack adapter](tun/netstack) uses the gVisor `go` branch at the revision pinned in [go.mod](go.mod). Call `Close` on the device returned by `CreateNetTUN` to shut down the stack. Numeric addresses work without DNS servers. Hostname lookups use only the configured servers.

Run the in-memory IPv4, IPv6, DNS and ICMP tests and the UDP-to-TUN benchmark without a system tunnel or external peers.

```sh
go test -race ./tun/netstack
go test -run '^$' -bench BenchmarkPacketRead -benchmem ./tun/netstack
```

## License

Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.

[MIT License](LICENSE)
