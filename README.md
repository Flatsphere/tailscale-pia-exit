# Tailscale PIA exit node

This fork runs a kernel-mode Tailscale exit node and a native PIA WireGuard
client in **one Docker container**. Exit clients get IPv4 internet access via
PIA. IPv6 internet forwarding is blocked. Selected private IPv4 subnets can be
advertised separately. Tailscale control, DERP and encrypted peer transport
may use the normal uplink.

**Recovery redesign under validation.** Read the [technical audit](docs/how-it-works.md)
and [validation, migration and rollback plan](docs/migration.md) before changing
an existing stack. The stable tag only changes after manual promotion. An
existing stable image may predate this code.

## Test a checkout

Use a Linux Docker bridge network on AMD64 or ARM64, a recent kernel with
nftables, policy routing, conntrack, WireGuard and `/dev/net/tun`. The base
can fall back to wireguard-go if kernel WireGuard is absent. Tailscale still
requires TUN. Allow NET_ADMIN and the Compose sysctls. No privileged mode,
host networking, Docker socket or published port is needed.

```sh
umask 077
cp .env.example trial.env
# Edit trial.env privately. Use a unique hostname and fresh credentials for testing.
docker build --pull -t pia-exit:trial image
EXIT_IMAGE=pia-exit:trial docker compose -p pia-trial --env-file trial.env up -d
docker logs -f pia-trial-pia-exit-1
```

With no auth key, follow the login URL in the private logs. Approve the exit
node and any advertised subnet in the Tailscale admin console. Restrict access
with tailnet grants. Check key expiry policy for unattended service. Select the
exit node on a remote test client. Linux clients need to accept subnet routes.
Test from outside the advertised LAN to avoid local route precedence.

For Portainer, paste [the Compose file](docker-compose.yml), provide its
variables in the stack editor and set `EXIT_IMAGE` to an available tested
image, preferably by digest. For a local image, use the same Docker engine
and disable forced pulls. Use separate projects and volumes for
[multiple regions](examples/multi-region/README.md).

## Configuration

| Compose variable | Container variable | Meaning |
|---|---|---|
| PIA_LOC | LOC | [Region](docs/regions.md), e.g. `nl_amsterdam`. Comma-separated fallback regions supported. |
| PIA_USER, PIA_PASS | USER, PASS | Native PIA credentials. Direct stacks can replace these with USER_FILE and PASS_FILE pointing to mounted secret files. |
| LAN_NETWORK | LOCAL_NETWORK | Explicit RFC1918 IPv4 CIDRs separated by commas. Leave empty for no direct subnet forwarding. |
| VPN_DNS | VPNDNS | Empty uses PIA's assigned resolvers. Otherwise supply comma-separated IPv4 addresses reachable through PIA. No host DNS fallback. |
| TS_HOSTNAME | same | Defaults to `pia-exit`. |
| TS_AUTHKEY | same | Optional initial login key. Existing node keys are reused. |
| TS_EXTRA_ARGS | same | Exit advertisement is always enabled. To advertise LAN, include `--advertise-routes=192.168.0.0/24` and list the same network in LOCAL_NETWORK. |
| ROTATE_HOURS | same | Integer hours between registrations, ±20% jitter. Zero disables. ROTATE_SECONDS overrides for testing. |
| EXIT_IMAGE | — | Defaults to `ghcr.io/flatsphere/tailscale-pia-exit:stable`. Daily `latest` and unique build tags are candidates. |

Persist **both** `/pia` and `/var/lib/tailscale` (or your existing TS_STATE_DIR).
Treat these volumes, container environment, process arguments and login logs
as secrets. Never share an identity between running instances. Use the same
Compose project name when reusing named volumes. Do not remove volumes on update.

The direct image also accepts MTU and KEEPALIVE (default 25 seconds).
FIREWALL=1, PORT_FORWARDING=0, TS_ACCEPT_DNS=false and kernel networking
are required. The manager owns reconnection. Legacy POST_UP, POST_RECONNECT,
PRE_DOWN, RECONNECT, monitor and custom script settings have no effect.
Dedicated IP, manual endpoint, port forwarding and arbitrary CLI overrides
are outside this image's scope. See `options()` in [manager.py](image/manager.py)
for accepted flags. Review stored preferences when moving from another image.

## Operation

```sh
node=pia-trial-pia-exit-1
docker inspect -f '{{.State.Health.Status}}' "$node"
docker exec "$node" python3 /opt/manager.py health
docker exec "$node" wg show wg0 latest-handshakes
docker exec "$node" tailscale status
docker exec "$node" ip -4 rule
docker exec "$node" nft list table inet pia_exit
```

The watchdog handles repeated failures internally. Docker health status is
observational. Keep `restart: unless-stopped` for VM reboots and fatal exits.
Expect a service interruption at rotation. PIA can assign the same shared IP
again. A client may fall back to its own connectivity when an exit node is
offline. Enforce client-side policy and verify DNS on each client separately.

Run `python3 -m unittest discover -s tests -v` and
`bash tests/docker.sh pia-exit:trial` from the repository root. Docker tests
run offline using generated keys. See [test scope](docs/migration.md).
Daily sync, candidate builds, Trivy and manual stable promotion remain
separate workflows. Never infer live readiness from a candidate tag.

## Credits and licence

Independently maintained fork of [Lattice Labs](https://github.com/latticelabs-au/tailscale-pia-exit).
Credit to the original authors and contributors including addievo for restart
and Alpine security work. Built on [thrnz/docker-wireguard-pia](https://github.com/thrnz/docker-wireguard-pia)
and the [official Tailscale image](https://tailscale.com/kb/1282/docker).
This is an independent distribution. [MIT licence](LICENSE).
