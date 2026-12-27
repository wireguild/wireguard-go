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

Windows builds use [Wintun](https://www.wintun.net/).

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

## Device API

Use `dev.PeerStats(publicKey)` to read `RxBytes`, `TxBytes` and `LastHandshake` without parsing UAPI output. The second return value is false for an unknown peer. For a known peer, a zero `time.Time` means no handshake has completed.

`dev.SetListenPort(port)` rebinds a running device immediately or configures the next `Up` while down. Pass zero to request an automatically assigned port. Read the selected port with `dev.ListenPort()` after the bind succeeds. Opening a new port closes the old sockets first. If opening fails, the port resets to zero and you must rebind to resume receiving traffic.

### Linux traffic classification

Both options are off by default and apply to all peers on the device.

- `WG_COPY_DSCP=1` copies the inner packet's DSCP to the outer IP header. This exposes the traffic class to observers along the tunnel path.
- `WG_ECN=1` enables [RFC 6040](https://www.rfc-editor.org/rfc/rfc6040#section-4) normal mode. Only enable it when all peers support ECN decapsulation. WireGuard does not negotiate this setting.

Go callers can select the same options independently when creating a bind for `device.NewDevice`.

```go
bind, err := conn.NewStdNetBindWithTrafficClass(conn.TrafficClassConfig{
    CopyDSCP: true,
    ECN:      true,
})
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
