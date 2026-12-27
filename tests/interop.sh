#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run from the repository root with a Linux binary for the Docker host's CPU.
set -euo pipefail

binary=${1:?usage: tests/interop.sh path/to/wireguard-go [path/to/legacy-binary]}
legacy=${2:-}
image=$(docker build -q - < tests/Dockerfile)
network="wg-test-$$-$RANDOM"
userspace="$network-go"
remote_side="$network-linux"
cleanup() {
    local status=$?
    if (( status != 0 )); then
        docker logs "$userspace" >&2 || true
        docker logs "$remote_side" >&2 || true
    fi
    docker rm -f "$userspace" "$remote_side" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null || true
    exit "$status"
}
docker network create --internal "$network" >/dev/null
trap cleanup EXIT
args=(-d --network "$network" --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=0)
start_go() {
    local name=$1 path=$2
    [[ $path = /* ]] || path="$PWD/$path"
    [[ -x $path ]] || { echo "Missing executable: $path" >&2; exit 1; }
    docker run "${args[@]}" --name "$name" --device /dev/net/tun \
        -v "$path:/usr/local/bin/wireguard-go:ro" "$image" wireguard-go -f wg0 >/dev/null
    docker exec "$name" timeout 10 sh -c 'until wg show wg0 listen-port >/dev/null 2>&1; do sleep .1; done'
}
userwg() { docker exec -i "$userspace" "$@"; }
peerwg() { docker exec -i "$remote_side" "$@"; }

start_go "$userspace" "$binary"
if [[ -n $legacy ]]; then
    start_go "$remote_side" "$legacy"
else
    docker run "${args[@]}" --name "$remote_side" "$image" sleep 300 >/dev/null
    peerwg ip link add wg0 type wireguard
fi
for side in userwg peerwg; do
    "$side" sh -ec 'umask 077; wg genkey > /tmp/key; wg set wg0 private-key /tmp/key listen-port 51820'
done
userkey=$(userwg wg show wg0 public-key)
peerkey=$(peerwg wg show wg0 public-key)
remote=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$remote_side")
userwg wg set wg0 peer "$peerkey" endpoint "$remote:51820" allowed-ips 192.0.2.2/32,fd00::2/128
peerwg wg set wg0 peer "$userkey" allowed-ips 192.0.2.1/32,fd00::1/128
userwg ip addr add 192.0.2.1/24 dev wg0
userwg ip addr add fd00::1/64 dev wg0 nodad
peerwg ip addr add 192.0.2.2/24 dev wg0
peerwg ip addr add fd00::2/64 dev wg0 nodad
userwg ip link set wg0 mtu 1420 up
peerwg ip link set wg0 mtu 1420 up

echo 'Checking handshake, bidirectional IPv4/IPv6 and full MTU'
userwg ping -Q 0x02 -c 2 -W 3 -M "do" -s 1392 192.0.2.2
peerwg ping -6 -c 2 -W 3 -M "do" -s 1372 fd00::1
userwg wg show wg0 latest-handshakes | awk -v key="$peerkey" '$1 == key && $2 > 0 {ok=1} END {exit !ok}'
userwg wg show wg0 transfer | awk -v key="$peerkey" '$1 == key && $2 > 0 && $3 > 0 {ok=1} END {exit !ok}'

echo 'Checking TCP stream integrity over IPv4'
docker exec -d "$remote_side" socat TCP4-LISTEN:8001,bind=192.0.2.2,reuseaddr,fork EXEC:cat
peerwg timeout 5 sh -c 'until ss -ltn | grep -q ":8001 "; do sleep .1; done'
userwg bash -euo pipefail -c '
    head -c 1048576 /dev/urandom > /tmp/payload
    timeout 20 socat -t 5 - TCP4:192.0.2.2:8001 < /tmp/payload | cmp /tmp/payload -
'

echo 'Checking occupied port rejection and recovery'
docker exec -d "$userspace" socat UDP4-RECVFROM:51822,fork EXEC:cat
userwg timeout 5 sh -c 'until ss -lun | grep -q ":51822 "; do sleep .1; done'
if result=$(userwg wg set wg0 listen-port 51822 2>&1); then
    echo 'Unexpectedly bound an occupied port' >&2
    exit 1
fi
[[ $result == *"Address already in use"* ]] || { echo "$result" >&2; exit 1; }
[[ $(userwg wg show wg0 listen-port) == 0 ]]

echo 'Checking roaming after live port change and UDP over IPv6'
userwg wg set wg0 listen-port 51821
[[ $(userwg wg show wg0 listen-port) == 51821 ]]
userwg ping -6 -c 1 -W 3 fd00::2
peerwg wg show wg0 endpoints | awk -v key="$userkey" '$1 == key && $2 ~ /:51821$/ {ok=1} END {exit !ok}'
docker exec -d "$userspace" socat "UDP6-RECVFROM:8002,bind=[fd00::1],fork" EXEC:cat
userwg timeout 5 sh -c 'until ss -lun | grep -q ":8002 "; do sleep .1; done'
reply=$(printf 'wireguild-udp' | peerwg timeout 5 socat -t 2 - 'UDP6:[fd00::1]:8002')
[[ $reply == wireguild-udp ]]
echo 'WireGuard interoperability passed'
