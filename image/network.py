"""One private nftables table. Replace it atomically, never flush other owners."""
import ipaddress
import re

PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def networks(value):
    nets = [ipaddress.IPv4Network(item) for item in value.replace(",", " ").split()]
    if any(not any(n.subnet_of(p) for p in PRIVATE) for n in nets):
        raise ValueError("LOCAL_NETWORK must contain only RFC1918 IPv4 subnets")
    return nets


def policy(phase, device, lans):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", device):
        raise ValueError("invalid uplink")
    uplink = f'oifname "{device}"'
    incoming = f'iifname "{device}"'
    forward = []
    output = []
    inbound = []
    if phase == "register":
        # No daemon or tunnel while the two PIA helpers run. curl uses DoH
        # and a reserved local port range for HTTPS and addKey.
        output = [
            f'{uplink} ip daddr 1.1.1.1 tcp dport 443 accept',
            f'{uplink} meta nfproto ipv4 meta skuid 0 tcp sport 12300-12310 tcp dport {{ 443, 1337 }} accept',
        ]
    elif phase in ("probe", "active"):
        output = [
            'oifname "wg0" meta nfproto ipv4 accept',
            f'{uplink} meta nfproto ipv4 meta mark 51820 meta l4proto udp accept',
        ]
        if phase == "active":
            output += [
                'oifname "tailscale0" accept',
                'meta l4proto { tcp, udp } th dport { 53, 853 } counter drop',
                f'{uplink} meta nfproto ipv4 meta mark & 0xff0000 == 0x80000 meta l4proto {{ tcp, udp }} accept',
            ]
            inbound = [
                'iifname "tailscale0" accept',
                f'{incoming} meta nfproto ipv4 udp dport 41641 accept',
            ]
            forward = [
                'iifname "tailscale0" oifname "wg0" meta nfproto ipv4 accept',
                'iifname "wg0" oifname "tailscale0" meta nfproto ipv4 ct state established,related accept',
                'meta l4proto { tcp, udp } th dport { 53, 853 } counter drop',
            ]
            for lan in lans:
                forward += [
                    f'iifname "tailscale0" {uplink} ip daddr {lan} accept',
                    f'{incoming} oifname "tailscale0" ip saddr {lan} ct state established,related accept',
                ]
    elif phase != "closed":
        raise ValueError("unknown policy")
    return f"""add table inet pia_exit
delete table inet pia_exit
table inet pia_exit {{
 chain input {{
  type filter hook input priority filter; policy drop;
  iifname "lo" accept
  ct state established,related accept
  {chr(10).join(inbound)}
 }}
 chain output {{
  type filter hook output priority filter; policy drop;
  ip daddr 127.0.0.11 counter drop
  oifname "lo" accept
  {chr(10).join(output)}
  counter drop
 }}
 chain forward {{
  type filter hook forward priority -10; policy drop;
  {chr(10).join(forward)}
  counter drop
 }}
}}
"""


def routing(lans):
    # The kernel removes the table's device route with wg0. Empty lookups
    # fall through to main, where the guard still denies payload egress.
    yield "100 fwmark 51820 lookup main"
    yield "110 iif lo dport 53 lookup 51820"
    for lan in lans:
        yield f"120 to {lan} lookup main"
    yield "130 iif tailscale0 lookup 51820"
    # Leave room for tailscaled's 52xx rules (transport and tailnet routes).
    yield "6000 lookup 51820"
