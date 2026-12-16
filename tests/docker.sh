#!/usr/bin/env bash
# Run from the repository root with a locally built image.
set -euo pipefail
image=${1:?pass image tag}
name=exit-test-$$
cleanup() {
    docker logs --tail 60 "$name" 2>&1 || :
    docker rm -fv "$name" >/dev/null || :
    docker volume rm "$name" >/dev/null || :
    docker image rm "$name" >/dev/null || :
}
trap cleanup EXIT
docker build -q -t "$name" -f - tests <<EOF
FROM $image
COPY *.py /tests/
ENTRYPOINT ["/sbin/tini","--","python3","-u","/tests/container.py"]
EOF
opts=(--network none --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1)
docker run --rm "${opts[@]}" --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.all.forwarding=1 --entrypoint python3 "$name" /tests/packets.py
start() {
    docker run -d --name "$name" "${opts[@]}" --device /dev/net/tun \
        -e ROTATE_SECONDS="$1" -e LOC=nl_amsterdam -v "$name:/var/lib/tailscale" "$name"
}
wait_for() {
    for _ in {1..60}; do
        if docker exec "$name" sh -ec "$1" 2>/dev/null; then return; fi
        sleep 1
    done
    echo "timeout waiting for $1"
    exit 1
}
start 300
ready='test -f /run/exit-ready && test "$(pidof tailscaled | wc -w)" -eq 1'
wait_for "$ready"
docker exec "$name" touch /var/lib/tailscale/identity-fixture
for _ in 1 2; do
    docker restart -t 15 "$name"
    wait_for "$ready"
done
for signal in KILL STOP; do
    old=$(docker exec "$name" pidof tailscaled)
    docker exec "$name" kill "-$signal" "$old"
    wait_for "$ready && test \"\$(pidof tailscaled)\" != $old"
done
key=$(docker exec "$name" wg show wg0 public-key)
docker exec "$name" ip link delete wg0
wait_for "$ready && test \"\$(wg show wg0 public-key)\" != '$key' && test -d /sys/class/net/wg0"
docker stop -t 15 "$name"
docker logs "$name" 2>&1 | awk '/Stopping tailscaled/{s=NR} /Removing WireGuard/{w=NR} /orderly stop/{o=NR} END{exit !(s && s<w && w<o)}'
docker rm -v "$name"
start 12
wait_for "$ready && test -f /var/lib/tailscale/identity-fixture"
key=$(docker exec "$name" wg show wg0 public-key)
wait_for "$ready && test \"\$(wg show wg0 public-key)\" != '$key' && test -d /sys/class/net/wg0"
docker logs "$name" 2>&1 | grep 'Scheduled PIA rotation'
docker stop -t 15 "$name"
echo "Docker lifecycle tests passed"
