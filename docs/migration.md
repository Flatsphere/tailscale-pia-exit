# Validation and migration runbook

## Offline coverage

- Static checks cover Python compilation, shell syntax, Compose rendering
  and whitespace. They do not validate kernel behaviour.
- `python3 -m unittest discover -s tests -v` uses mocked CLI responses, token
  renewal and registration failures, with a real subprocess timeout. It
  checks unsafe options, route constraints, DNS and handshake failures,
  login key reuse and error propagation. There is no reconnect hook left
  to re-enter. Repeated failed sessions must never launch supervisors.
- `docker build -t pia-exit:trial image` then
  `bash tests/docker.sh pia-exit:trial` uses an offline derivative with test
  fixtures. Real Tini, manager, TUN-mode tailscaled at NeedsLogin, wg-quick,
  generated keys, ip rules and nftables run with NET_ADMIN. PIA registration,
  live probes and login are substituted. Two restarts, stale socket and
  markers, SIGKILL, SIGSTOP, wg0 deletion, timed re-registration,
  ordered stop and recreation with a named volume are exercised. A volume
  sentinel proves persistence, not continuity of a registered node ID.
  Synthetic veth packets exercise the actual guard before, during and after
  tunnel loss, including LAN, DNS, IPv6 and marked output. These counters
  do not test Tailscale's authenticated SNAT or a real router.
- CI additionally builds ARM64 under QEMU and runs the CLI. Require both
  architecture builds and candidate vulnerability reports. Confirm the
  candidate digest separately from the local test build.

## Isolated live trial required

Use a separate Linux VM or isolated stack with new volumes, a distinct
tailnet identity, test credentials and a restricted test client. Never mount
live identity volumes into the trial. Avoid competing subnet routes in the
production tailnet. Use the README build procedure. Example trial settings
in the protected env file, in addition to the account details, are

```dotenv
PIA_LOC=nl_amsterdam
TS_HOSTNAME=pia-nl-trial
LAN_NETWORK=192.168.0.0/24
TS_EXTRA_ARGS=--advertise-exit-node --advertise-routes=192.168.0.0/24
VPN_DNS=
ROTATE_SECONDS=300
```

Approve routes on the test tailnet. The following commands assume the trial
project name from the README and a local trial image. Run each disruption
**only after the previous test has recovered**.

```sh
n=pia-trial-pia-exit-1
check_node() {
  docker exec "$n" python3 /opt/manager.py health &&
  docker exec "$n" tailscale status --json | jq -e '.Self | {ID,TailscaleIPs,Online,ExitNodeOption}' &&
  docker exec "$n" curl -4fsS --max-time 10 https://api.ipify.org && echo
}
check_node
docker exec "$n" cat /etc/resolv.conf
docker exec "$n" wg show wg0 endpoints
docker restart -t 30 "$n"
# Wait for healthy, run check_node and repeat the restart at least twice.
EXIT_IMAGE=pia-exit:trial docker compose -p pia-trial --env-file trial.env up -d --force-recreate
# Once healthy, record identity again and watch at least two automatic rotations.
docker logs --since 15m "$n" 2>&1 | grep -E 'rotation|Registering|ready|probe|failed'
# Separate fault tests
docker exec "$n" sh -c 'kill -STOP $(pidof tailscaled)'
# Wait for recovery and verify one daemon before the next fault.
docker exec "$n" ip link delete wg0
```

From a **remote client** with this exit node selected and local LAN access
disabled, use a known reachable test LAN service instead of the placeholder.

```sh
curl -4fsS --max-time 8 https://api.ipify.org
curl -6fsS --max-time 8 https://api64.ipify.org
nslookup example.org
curl --max-time 5 http://192.168.0.10/
```

Require matching PIA IPv4, failed IPv6 internet, working intended DNS and
approved LAN service. Verify public IP ownership and region independently.
Compare the same node ID and admin approvals across restarts/recreation.
A changed WireGuard public key proves re-registration even if PIA reuses
an IP. Record interruptions, CPU and throughput in both directions. No
1 Gbps result is implied.

On the trial VM, monitor the container uplink with a packet capture during
initial registration, healthy use, rotation, forced tunnel loss and shutdown.
Use a known numeric public IPv4 test destination under your control to
generate continuous client traffic. Substitute its IP below. Restart the
capture after Docker replaces a namespace.

```sh
sudo nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$n")" -n \
  tcpdump -ni eth0 'host TEST_IPV4 or port 53 or port 853 or ip6'
```

Reject direct public test traffic, outbound plaintext DNS or IPv6 payload.
Review the full uplink separately for unexpected destinations, allowing
PIA registration, bootstrap DoH, WireGuard UDP, Tailscale transport and
authorised LAN traffic. Also check client DNS with a unique lookup against
a controlled domain. Repeat with the WAN disconnected and restored, blocked
tunnel DNS, denied PIA registration on a disposable volume, Docker service
restart and a VM reboot. Restore each fault and require automatic recovery
without recreation or duplicate daemons. Review ASUS routing and ACLs if
LAN tests fail. Complete a multi-day soak at ROTATE_HOURS=24 with
ROTATE_SECONDS removed. Validate on real ARM hardware before relying on it.

## Cutover and rollback

1. Keep production on the current upstream image during the trial. Save the
   Portainer stack definition and protected environment, actual image digest,
   volume names/bind paths and current Tailscale ID. Preserve an offline copy
   of the upstream image if registry retention is uncertain.
2. After review and merge, test the exact unique GHCR candidate digest.
   Require successful scans and manual stable promotion before production use.
   Schedule downtime and ensure out-of-band access to Proxmox and Portainer.
3. Stop `pia-ts-exitnode-nl`. Take consistent protected backups of both
   volumes while stopped. Preserve ownership and permissions. Never run two
   copies of the same identity. Do not use `down -v`.
4. Update the existing Portainer service in place using the tested digest,
   original name and **original mounts** at /pia and /var/lib/tailscale.
   Map pre-existing named volumes as external if changing projects. Copy
   the Compose sysctls and restart policy. Keep LOC=nl_amsterdam,
   LOCAL_NETWORK=192.168.0.0/24, TS_ACCEPT_DNS=false, the original hostname,
   approved route flags and ROTATE_HOURS=24. Remove ROTATE_SECONDS, custom
   entrypoints, inherited health overrides and old hook commands.
5. Check health, single daemon, original node ID, client egress, DNS, LAN,
   approval and the first rotations. If identity changes, traffic escapes,
   service does not recover, or the required routes fail, stop the new
   container immediately. For suspected leaks isolate clients first.
6. Restore the original stack and upstream digest. Restore both cold volume
   backups before starting the previous version to avoid state downgrade
   incompatibility. Recheck ID, routes and client behaviour. If the original
   failure recurs, recreate the old container with its saved volumes.
   Keep the failed deployment's redacted diagnostics for investigation.
