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

For the Windows command-line program, set `$env:WG_WINDOWS_BATCH_SIZE = '8'` in PowerShell before starting the process to let Wintun and RIO handle up to eight packets per call. This setting requires no receiver feedback. Valid limits are 1 (default), 8, 16, 32 and 64. If RIO is unavailable the program uses one packet on both paths. The selected limit is logged on startup. Larger batches can move loss downstream to an overloaded receiver, so compare end-to-end delivery and p99 as well as interface discards. Library callers use the options below.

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
- `EmptyReads` counts empty records already released by the bindings. The reader skips them, but fails after 64 consecutive empty records. `InvalidReads` counts native Wintun invalid-data errors. `CreateTUN` and `CreateTUNWithRequestedGUID` replace the session once on the same adapter when the DLL returns `ERROR_INVALID_DATA`. With `CreateTUNWithOptions` or `OpenTUN`, opt in with `RestartOnInvalidData: true`. This discards both queues and may interrupt traffic. `SessionRestarts` counts successful replacements. A failed replacement or a second native error ends the read with an error.
- Batch limits are 1, 8, 16, 32 or 64. Reads return available packets without waiting to fill a batch. Check `bind.BatchSize()` because Windows can fall back to the standard UDP bind when registered I/O is unavailable.
- `conn.NewWinRingBindWithQueueSize(batch, depth)` accepts 64–8192 RIO slots per direction and IP family. Zero selects 1024. The four rings reserve 8 MiB at the default depth. `WinRingBind.Stats()` reports socket buffer sizes, submissions that failed, completion errors and queue occupancy per family. RX preposts all slots and TX reaps completions when it needs space, so high occupancy alone does not establish a loss.
- `WinRingOptions.ReceiveQueueSize` sets 64–16384 preposted receives per family independently of TX. Zero inherits `QueueSize`. For example, `conn.WinRingOptions{BatchSize: 8, QueueSize: 4096, ReceiveQueueSize: 16384}` reserves 80 MiB per bind across IPv4 and IPv6. Budget one slot per datagram arriving while the reader is stalled, plus headroom. Larger queues can increase latency and cannot absorb sustained overload. Use sender feedback when the receiver cannot keep up.
- Set `WinRingOptions.ReceiveBatchQueue` to 1–64 to let the device read RIO while a separate goroutine processes batches in order. Zero (default) processes them inline. Each address family can hold up to this many extra batches of `BatchSize` packet buffers. A short batch bypasses the worker if no older batch is pending. When the ring fills, the reader can drain queued work itself, preserving order, then process inline. Read-ahead resumes after two consecutive short reads with at least 5 ms spent in the second receive. With a batch size of one, only the 5 ms threshold applies. Measure CPU, loss and tail latency under your workload before enabling this option.
- `conn.NewWinRingBindWithOptions(conn.WinRingOptions{BatchSize: 32, QueueSize: 8192, ReceiveBufferSize: 4 << 20, SendBufferSize: 4 << 20})` also requests 4 MiB Winsock buffers on IPv4 and IPv6. These byte limits are independent of registered slots. Zero keeps each socket default. Check the actual sizes in `Stats()` after opening. The standard fallback ignores RIO options.
- A negative `SpinDuration` disables adaptive spinning. A positive duration sets its upper bound.

#### Duplex UDP on Windows

For applications that control both Windows endpoints, start with a batch limit of 8 on Wintun, both RIO binds and the gVisor link. The `dualRIO` benchmark uses `conn.NewWinRingBindWithQueueSize(8, 4096)` on each peer, `netstack.Options{BatchSize: 8, OutboundQueueSize: 4096, ReceiveBufferSize: 2 << 20}` on the userspace peer and `SetReadBuffer(2 << 20)` on each Windows application UDP socket. This reserves 32 MiB for registered buffers per bind. Check the memory budget before increasing queue depth.

The gVisor sender calls `network.WaitForOutboundSpace(ctx)` before writing. It can slow the producer when the link queue fills. It cannot prevent loss at the opposite socket or make UDP reliable. Keep the application rate below the sustained rate measured in both directions. These settings are opt-in.

#### Sharing CPU without receiver feedback

If synchronous UDP writes compete with readers in the same Go process, keep a `var burst udpflow.Burst` per sending goroutine and call `burst.AfterWrite(n)` after each successful datagram write. It yields to the Go scheduler after 1200 payload bytes or eight packets, whichever comes first. This can reduce local queue buildup at the cost of more scheduling work. It does not cap the bitrate, require acknowledgments or protect a remote receiver from overload.

#### Receiver feedback for cooperating UDP applications

The optional [udpflow](udpflow) package controls the producer before a datagram enters the tunnel. Both applications must support feedback. WireGuard peers and the wire protocol are unchanged. Use a fresh session per flow and direction with similarly sized packets.

1. Create `s := udpflow.NewSender()`. In one sending goroutine call `id, err := s.Next(ctx)` before each write. Stop on error. Include the returned sequence in the application payload.
2. Keep a `var r udpflow.Receiver` at the destination. After validating, deduplicating and processing each packet, call `high, count, due := r.Processed(id)`. When due, send both counters back immediately. Feedback must bypass the data window, including when both senders are blocked.
3. Use a separate reader to validate the session and origin of each report and call `s.Feedback(high, count)`. The application owns the message format, authentication and session lifetime. Cancel the context when the session ends.

The sender starts with 128 slots. Receiver progress releases slots. After a clean window that exhausted the available credit, the sender targets two feedback delays' worth of delivery plus 64 packets. It estimates packets per second over a full delivery window and samples the time from a send permit to a cumulative report covering that packet. Both estimates are smoothed. Feedback delay includes processing, batching, reverse traffic and scheduling. With no estimate yet, the sender can grow by a quarter. Each adjustment towards the target is limited to 25% within 64–512 packets per stream.

A wait of at least 25 ms before valid feedback reduces the window by a quarter. A new sequence gap halves it. These reductions apply once per outstanding burst. Reordering can look like loss. When a full window stalls for 100 ms the sender permits a single probe and backs off up to one second between probes. This limits bursts and can reduce throughput on high-delay paths. It provides neither retransmission nor a guaranteed bitrate.

For duplex applications that support an optional report in their data format, use one `p := udpflow.NewPiggyback()` per receiving direction.

- Run `p.Run(ctx, sendStandalone)` in a separate goroutine. Handle write errors and cancel the context on shutdown. The callback sends the two counters without waiting for data credit.
- For each due report, call `p.Queue(high, count)`. A newer cumulative report replaces the pending one without moving its deadline.
- After obtaining reverse send credit and checking the MTU, call `p.Take()` just before writing. If it returns a report, include both counters in that datagram. Validate the session and payload before passing the counters to the opposite sender's `Feedback` method.
- If no writer claims the report within 2 ms, the timer schedules a standalone write. Leave the report queued if there is no space. Both peers must agree on framing. This option changes only the application payload.

The Windows `adaptive` benchmark uses the same settings as `dualRIO`. It returns 24-byte reports over the reverse tunnel on the first packet, every 64 packets, on a new gap and on the next packet at least 25 ms after the last report. Keep the report interval within the sender's minimum window. The `slow` and `slow-adaptive` cases pause each reader for 50 ms every 1024 data packets at saturation. Compare offered and delivered rates, loss after drain and CPU per delivered packet. Payload and stage counters exclude reports. Interface and aggregate stack counters include them.

The `piggyback` and `slow-piggyback` profiles append two little-endian 64-bit counters to fixed-size data payloads. The benchmark excludes these extra bytes from useful throughput. `feedback/1k` counts standalone reports per thousand data packets sent. `feedback-attached` counts trailers and `feedback-reports` counts accepted updates from both paths. `feedback-delay-us` averages final delay estimates across streams and `estimated-pps` sums their final rate estimates. `window-mean` averages final windows across streams, `window-waits` counts waits for credit, `window-stalls` counts waits of at least 25 ms ending in feedback and `window-cuts` counts reductions due to gaps or delays. Probe timeouts are counted separately.

The [Windows driver workflow](.github/workflows/wintun.yml) uses a pinned Wintun bindings checkout in a temporary Go workspace. The regular module build still uses the version in `go.mod`. The driver tests require an elevated, disposable Windows machine. They assign 192.0.2.1/30 and 2001:db8:fe::1/126 to a temporary adapter and exercise a second peer over loopback.

The [Go benchmark runner](.github/wintunbench/main.go) runs alongside the isolated Wintun ring test. The five independent Windows jobs cover the ring, controlled load, stress, latency and UDP transport. Compare builds within each job because runners can differ. The default-tunnel comparison covers master, master with updated bindings, and the branch in all six execution orders. The job summary reports medians and paired percentage changes. Only complete pairs contribute to a comparison. Failed or missing cases fail the job after the remaining runs finish. Raw measurements and separate echo CPU profiles are kept for 14 days. CPU (100% per logical core) and working set cover both peers and the in-process harness.

- The direct ring test sends UDP from 192.0.2.5/30 without WireGuard, gVisor or RIO. It compares 128 KiB and 8 MiB rings with batch sizes 1 and 64. A separate recovery test injects a single native read error and checks the adapter LUID and delivery on the new session. A second test injects the fault after 4096 reads while four UDP senders transmit 64-byte payloads. It requires continued delivery on the new ring through the default constructor.
- The transport benchmark compares all four RIO and standard UDP pairings with requested socket buffers of 128 KiB, 1, 4, 8 and 16 MiB. Check the actual buffer sizes and both directions' send and receive counts in the logs.
- The transport job runs `BenchmarkWintunDuplexRates` with four flows in each direction. It compares `default`, `combined` (batch 8 and 2 MiB application buffers), `dualRIO`, `rxBurst` and `deepSocket`. Relative to `dualRIO`, `rxBurst` changes only RIO receive depth to 16384. The `deepSocket` profile uses the RIO example above at both ends and 8192 outbound gVisor slots. Each bind reserves 64 MiB for registered buffers. Wintun and gVisor still read up to 8 packets at a time.
- Run `device.test.exe -test.run=NoTests -test.bench=BenchmarkWintunDuplexRates -test.benchtime=3s` for intermediate settings. Relative to `dualRIO`, `wide` changes the RIO batch limit to 32, `socket` requests 4 MiB socket buffers and `wideSocket` combines them. The `deep` case uses the larger queues with system socket defaults. Compare the signed `tx-bind-gap-%` and `rx-bind-gap-%` with interface discards, UDP receive errors, late delivery and total loss. The gap measures successful bind submissions minus matching receives, divided by submissions. It does not identify a kernel drop reason.
- `pipelined` and `pipelined-piggyback` set `ReceiveBatchQueue: 16` on both peers. Compare with `dualRIO` and `piggyback`, respectively. For 1300-byte datagrams, `pipelined-burst` changes only the Windows application sender to use `udpflow.Burst`. Compare offered load and goodput with `pipelined` at each rate. Both run without receiver feedback.
- Compare `windows8` with `default` to isolate the Windows side. It sets `tun.WintunOptions.BatchSize` and `conn.WinRingOptions.BatchSize` to 8, keeps the 8 MiB ring and 1024 RIO slots, and leaves the remote standard UDP bind and single-packet gVisor reads unchanged. Neither profile uses feedback. Compare actual offered rates, including at the same target bitrate.
- The UDP load generator timestamps every 64th datagram of at least 24 bytes. `udp-p50-us` and `udp-p99-us` measure one-way time from application write to delivery on the same host across both directions during the timed run. `tx-udp-p99-us` starts at Windows and `rx-udp-p99-us` starts at gVisor. `udp-drained-p99-us` also includes samples delivered in the 500 ms drain. Lost packets have no latency sample. Check `udp-samples`, loss and late arrivals alongside latency.
- In the stage and duplex diagnostics, `tx-ingress-gap-%` measures the share of Windows application sends still missing at Wintun read after the drain. Compare with `tx-if-discards`, which also counts unrelated interface traffic. `tx-tun-read-p99-us` measures time from application send through Wintun read. `tx-tun-write-p99-us` measures time from the same origin to the start of injection into gVisor. The corresponding `rx` metrics follow the reverse path. Each includes the drain and counts only samples reaching that stage. Check the stage sample counts and avoid subtracting percentiles.
- The transport comparison fails if either direction of an `adaptive`, `piggyback`, `pipelined-piggyback`, `slow-adaptive` or `slow-piggyback` trial loses a datagram after the 500 ms drain. The report retains failed samples. Profiles without feedback measure loss under saturation separately.
- For separate CPU profiles, set `WINTUN_CPU_DIR` to an existing directory and run `device.test.exe -test.run=NoTests -test.bench=^BenchmarkWintunDuplexRates$/^dualRIO$/mbps=0$ -test.benchtime=10s` in PowerShell. Omit `-test.cpuprofile`. Each UDP trial captures both peers and generators, excluding adapter setup and the drain. Windows samples can include blocked system calls. Use process CPU time per delivered packet to compare costs. The transport job repeats this for `dualRIO`, `adaptive` and `piggyback`, saving separate profiles and flat and cumulative pprof reports for each mode and payload size.
- Compare `cpu-ns/packet` at similar `offered-Mbit/s`. It divides process CPU time during load by packets delivered during that interval. Directional loss includes packets recovered during the 500 ms drain as delivered. The zero-rate cases intentionally saturate the tunnel, so compare actual throughput and loss together.
- The same job runs `BenchmarkWintunIngress` twice with a separate Windows process sending 1300-byte datagrams at targets of 150,000 and 200,000 packets/s. Starting with an 8 MiB ring, batch 1 and the stack's default receive buffer, individual trials change one setting to a 64 MiB ring, batch 16 or a gVisor receive buffer of 1, 2 or 4 MiB. A final trial combines the 64 MiB ring with the 4 MiB receive buffer. Compare actual `offered-pps`, `delivered-pps`, stage counts and p99 together. Larger buffers can move losses to another queue or increase delay.
- `gvisor-rcvbuf` reports the configured non-TCP default in bytes (217088 on the current stack). Compare `tx-tun-write - tx-delivered` with `gvisor-udp-rejected`, which counts UDP receive errors across the isolated stack, including full, frozen or closed receivers. The separate `gvisor-drops` counter measures the outbound link queue.
- Each echo operation sends 32 UDP requests. Goodput counts on-time replies once. RTT percentiles cover up to 65,536 recent on-time replies. A 500 ms burst deadline records a timeout. The client tracks late replies by sequence number and waits up to another 500 ms after measurement for outstanding replies. Loss counts replies still missing at that point. Compare client and server counts to locate the affected direction.
- Paced UDP splits a total payload budget of 10, 50, 100, 250, 500 or 1000 Mbit/s across both directions and one or four streams per direction. Compare the target with actual socket writes (`offered-Mbit/s`) and in-window delivery (`Mbit/s`). The generator bounds catch-up after a stall. UDP loss excludes packets recovered during the 500 ms drain.
- PPS trials use a separate Windows sender process and a gVisor receiver on the same host. Each target from 10,000 to 200,000 packets/s runs for three seconds. One-way p99 uses the shared host clock for packets received before the sender stopped. The report ranks median delivered rates only when loss after draining stays below 0.01% in both trials. This is a sampled operating point, not a guaranteed limit.
- `netstack.CreateNetTUNWithOptions` accepts `OutboundQueueSize` (default 1024 packets) and `BatchSize` (default 1). `Net.OutboundQueueStats()` reports capacity, current depth and cumulative overflow. The queue benchmark varies gVisor capacity, read batch, RIO depth and application pacing separately. Before a UDP write, an application can call `Net.WaitForOutboundSpace(ctx)`. At 75% occupancy it waits until the queue is at most half full. Cancellation and device closure unblock waiters. Other senders can still fill the available space. The benchmark compares this policy with timed pauses and unrestricted writes. Compare actual offered rates along with losses. The stack itself never waits for the application to drain a full link.
- Separate unpaced stress tests (`mbps=0`) exercise saturation. Both paced and unpaced in-process UDP generators yield to the Go scheduler every eight datagrams on both builds. The adaptive profiles still enforce the feedback window. Compare actual offered rates because yielding can change the load. A flow with zero in-window delivery fails even if the drain recovers packets. TCP checks ordered delivery through shutdown. The batch comparison uses four duplex streams at 50 Mbit/s and without pacing, with batch sizes 1, 8, 16, 32 and 64.
- In the branch's unpaced UDP load and batch stress tests, a single Wintun session replacement must pass an encrypted echo check on the original socket after the drain. The runner warns, retains the original log with `wintun-recovered`, and repeats only that case once on a fresh adapter. Only the clean repeat enters the comparison. A second fault, failed echo, failed load worker or missing result still fails the job. Other suites retain their existing error checks.
- Run `device.test.exe -test.run=NoTests -test.bench=BenchmarkWintunScheduling -test.benchtime=3s -test.v` on the integration machine to compare the original tight loops, yielding on Windows only and yielding on both peers. The tight loop can starve the tunnel and fail the run. Each TX flow logs its first attempted send, first TUN read, first injection into gVisor and first application delivery. Check packet IDs before subtracting timestamps. `last-first-us` is the latest first delivery across all flows. `tx-first-wait-us` covers only matching injection and delivery IDs. `sched-max-lower-us` is the lower bound of the slowest sampled Go scheduler bucket across the process.
- Use `tx-if-discards` and `tx-if-errors` from the Windows adapter to investigate the gap between `tx-sent` and `tx-tun-read`. The counters include unrelated interface traffic and can lag the packet counts. Wintun can discard outbound packets on a full ring or when the adapter is unavailable. The opposite direction has a separate `wintun-drops` counter.
- Diagnostic runs count UDP sends, TUN reads, encrypted sends and receives, TUN writes and final deliveries in each direction relative to Windows. RX includes admissions to the gVisor outbound queue, the queue depth after draining and, when available, Wintun send-ring drops. These counts localize gaps. Queue notifications include all outbound traffic, encrypted packets are identified by type and padded length, and a failed bind send may have partially succeeded. Use the isolated test network and compare against the uninstrumented runs.
- Session registration retries only `ERROR_ALREADY_INITIALIZED`, after 1, 4 and 16 ms. A busy adapter still returns an error after the fourth attempt. The handoff test deliberately holds the first registration until the second call has reached the DLL.
- The adapter test records handle types and Go thread counts over 1000 reopen cycles. Separate processes run 1000 cycles each for adapter opens, sessions, MTU monitoring and reader shutdown without the driver. The harness starts six OS threads before measurement, keeps the reopen caller on one OS thread and allows 10 ms for cleanup after each of the first 30 cycles. `Thread/extra` counts additional handles to already counted threads. After ten warmup cycles the test requires five stable samples by cycle 30. The baseline then stays fixed. Growth above four handles after a one-second settling period fails the test. On failure it also records handle inventories after 10 and 65 seconds of idle time. Process counts and inventories are taken separately and may differ.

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

For sustained UDP bursts, try `netstack.CreateNetTUNWithOptions(addrs, dns, mtu, netstack.Options{ReceiveBufferSize: 2 << 20})`. This sets the receive limit per non-TCP socket. Zero preserves gVisor's 212 KiB default. The current stack accepts 4 KiB through 4 MiB. Allow for memory use across all active sockets and check p99 latency under load.

On the Windows integration host, run `device.test.exe -test.run=NoTests -test.bench=BenchmarkWintunQueuesUDP -test.benchtime=1x -test.count=2` to compare five receive limits and Wintun batches of 1, 8 and 16. The external process targets 100,000 and 150,000 packets/s. Compare runs at similar actual offered rates. The `cpu-s` metric includes the tunnel process and drain, excluding the sender process.

Run the in-memory IPv4, IPv6, DNS and ICMP tests and the UDP-to-TUN benchmark without a system tunnel or external peers.

```sh
go test -race ./tun/netstack
go test -run '^$' -bench BenchmarkPacketRead -benchmem ./tun/netstack
```

## License

Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.

[MIT License](LICENSE)
