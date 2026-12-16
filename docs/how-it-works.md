# Reliability and security audit

## Evidence and limits

Reviewed maintained `d4950ab`, [Lattice Labs `5e6a299`](https://github.com/latticelabs-au/tailscale-pia-exit/tree/5e6a299)
(identical image sources), [thrnz `6c4ba52`](https://github.com/thrnz/docker-wireguard-pia/tree/6c4ba52),
the installed wg-quick, [WireGuard tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/wg-quick/linux.bash)
and [Tailscale `913b516`](https://github.com/tailscale/tailscale/tree/913b516)
including cli/up.go, cli/status.go, ipnlocal, osrouter/router_linux.go and
dns/resolver/tsdns.go. The pulled stable CLI reported 1.104.7 (`cbc74fe`).
The reviewed Tailscale source snapshot and binary are different revisions.
Both PIA helper hashes in the pulled image matched the reviewed scripts.

The supplied final log is a **manual restart**. The build identifier is the
base image's BUILDINFO. It cannot identify the deployed wrapper revision.
A successful addKey and interface creation establish neither a handshake nor
a working exit route. No original rotation timeline, packet capture, process
tree or deployed image digest was available.

| Confirmed behaviour in reviewed code | Consequence and uncertainty |
|---|---|
| The hook starts a background loop, unlinks a socket, then waits for a socket inode for at most 30 seconds. It proceeds even after timeout and ignores CLI failure. | A refused LocalAPI connection was observed. A stale inode, early bind, daemon failure or skipped supervisor could explain it. Unlinking at first entry helps only one case. |
| A run marker compares boot ID and PID 1 start ticks. Check/write is non-atomic and independent of child liveness. | Across most restarts the marker changes. Within one run a dead supervisor stays recorded. Concurrent hooks could duplicate children. A daemon respawn did not reapply configuration or detect a hung API. No marker collision was established. |
| Tini forwards signals to its direct child, the base Bash script. Background hook children can outlive their launching shell. The timer signalled PID 1 and depended on a Docker restart policy. | No explicit daemon stop before base finish tears down WireGuard. Rotation, manual restart and base RECONNECT are distinct paths. Normal restart preserves the writable layer, recreation replaces it. |
| Base fatal_error can sleep forever. RECONNECT is opt-in. The endpoint monitor uses ping, updates the peer in place, changes raw rules and recursively enters now_sleep. The inherited health check can succeed on wg show alone. | A dead node can remain running. Hook success is not a health guarantee. Reconnect also temporarily changes outbound DNS and registration permissions. |
| Unqualified accepts in both FORWARD directions coexist with policy routing and Tailscale SNAT. Several base firewall errors are unchecked. | Loss of a VPN route could expose main-table egress, including established connections. No observed leak was supplied. A separate nft hook can veto other accepts. |
| The root Compose stack used two images, an independent firewall script and a WireGuard-only ping gate. The installer and single-container example referenced upstream. | Testing those paths could exercise different software. Compose now uses one service and explicit fork image selection. |

### Restore failure

The thrnz patch changes src_valid_mark handling and optionally tolerates
iptables-restore failure during **setup**. It does not repair teardown.
The installed remove_firewall scans both families' iptables-save output, keeps
table headers, COMMIT records and tagged wg-quick append rules, changes append
to delete, then pipes the result to restore -n when it found a tagged rule.
It also looks for native wg-quick nft tables. The base reconnect path can
add a tagged raw rule through iptables independently. Mixed table state or
incomplete save output is plausible. The parser error establishes a missing
expected transaction boundary, not the exact offending input. Neither the
saved tables nor the failing stream were captured. No reproduction claimed.

We give wg-quick an explicit Table and FwMark of 51820. This skips automatic
default-route firewall creation and its iptables/nft backend choice. DNS is
removed from its config before up. The manager owns the policy rules for the
namespace lifetime and deletes the link to remove its route. There are no
wg-quick firewall, DNS, down hooks or automatic rules to undo. No ignored
restore failure, global ruleset flush or legacy backend fallback is needed.

### DNS and transport

The timeout to 8.8.4.4 concerns an ordinary resolver query. Bootstrap
success is compatible with a broken resolver, failed tunnel, policy routing
or selective filtering. DERP peer removal alone proves none of them.
Docker's embedded resolver, overlapping private routes and strict reverse
path filtering are additional variables. Compose sets loose rp_filter in
the container and enables src_valid_mark. Check resolver reachability and
MTU on the actual VM before tuning.

Only the registration phase permits curl bootstrap over HTTPS using Cloudflare
DoH at 1.1.1.1 and root TCP source ports 12300–12310 to 443/1337. This
introduces a dependency on Cloudflare reachability and discloses PIA service
lookups to that provider. No tailscaled runs in that phase. PIA helpers use
the bundled RSA CA and verify the signed server list. A trusted container
administrator can of course change the policy. Do not share this namespace
with untrusted processes.

At runtime the manager writes tunnel IPv4 resolvers in place. Tailscale's
Linux exit DNS proxy can use the first OS resolver. Local port 53 lookups
select the tunnel even with the transport mark. Docker DNS at 127.0.0.11
and direct uplink DNS/DoT are blocked. Disabling accept-dns keeps the
daemon from replacing this configuration. Client DNS overrides, encrypted
DNS to arbitrary HTTPS services and client local-LAN exceptions require
separate client review.

## Design choice

A patched hook still has two independent lifecycle owners. A generic
supervisor like s6 could reap and restart children but would still need
custom ordering, readiness, route policy and rotation logic. Reimplementing
PIA authentication would duplicate provider-specific trust and API code.
Instead, Tini reaps orphans and forwards signals to one Python standard
library manager. Python adds package footprint but gives explicit subprocess
handles, monotonic deadlines, validated CIDRs, JSON parsing and testable
failure paths. No service is launched by a reconnect hook.

1. Acquire a kernel file lock in the identity volume. Ignore old markers.
   Install a closed inet table before registration. Load IPv4 rules once.
2. Reuse /pia/.token, renew on auth rejection and generate fresh keys through
   the two base helpers. Bound helper runtime and cancel their process groups.
   Failures back off from 5 to 120 seconds. Stale configs are discarded.
3. Bring up wg0. Require a VPN route, successful DNS query and handshake
   within 240 seconds before starting tailscaled. Poll LocalAPI JSON before
   up. Use the persisted node key when present. Failed up is visible and
   retried. The ready file only gates health and never decides child ownership.
4. Sample every 20 seconds. Three VPN failures recycle the whole session.
   Crashed children are reaped. Repeated LocalAPI, configuration or online
   failures replace just tailscaled. Monitor shutdown and registration use
   bounded waits. The Docker health check independently validates the guard
   chain, daemon, TUN, online state and VPN path. It cannot verify admin
   approval, end-to-end NAT or every firewall rule.
5. On rotation or shutdown terminate the daemon first, escalate after four
   seconds if frozen, atomically close the firewall and remove wg0. Rotation
   repeats registration without exiting Docker. Failed teardown exits so
   Docker can replace the namespace. Never log out or delete node state.

The inet forward hook at priority -10 defaults to drop. Only IPv4 from
tailscale0 to wg0 or explicit private destinations on the uplink is admitted.
Reverse paths require related/established state and the expected interface.
No mark can authorise forwarded payload. Only local output can use the
Tailscale bypass mark 0x80000/0xff0000 or WireGuard UDP mark 51820.
Tailscale retains its own nft filtering and subnet SNAT. LAN rules precede
the forced tailscale0 VPN lookup. Tailscale's 52xx routing rules precede
ordinary local VPN traffic. An empty VPN table can fall through to main,
where the guard still rejects unauthorised traffic. IPv6 internet is denied
even though Tailscale advertises ::/0.

## Supply chain

The local build resolved thrnz latest to
`sha256:1d9af2730f24e8f5839682ba6fe5657021ee5911fa3353dcd450226a7a26c340`
and Tailscale stable to
`sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4`.
Keep daily upstream refresh for security updates. Record resolved build
inputs and deploy by tested output digest. Mutable inputs can change between
regression and publication builds. Recheck the exact candidate before
promotion. A future digest updater should advance both architectures together.
The build hashes the patched wg-quick around apk upgrades and checks the
patch sentinel. Held WireGuard packages still require upstream review.
The optional build_ca BuildKit secret is only for local TLS inspection.
Existing SHA-pinned actions, Dependabot, upstream sync, scans and explicit
stable confirmation remain in place. Regression runs before candidate push.
