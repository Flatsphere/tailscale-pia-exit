"""Offline Docker harness. Real TUN, LocalAPI and WireGuard, no remote peers."""

import socket
import sys
from pathlib import Path

sys.path.insert(0, "/opt")
import manager as m
from runtime import run, Failure

m.INTERVAL = 1
m.RETRIES = 2
m.pia.TOKEN.touch()
for name in ("tailscale-supervisor", "rotate-supervisor"):
    Path("/run", name).write_text("stale")
m.SOCKET.parent.mkdir(exist_ok=True, parents=True)
m.SOCKET.unlink(missing_ok=True)
socket.socket(socket.AF_UNIX).bind(str(m.SOCKET))
run("ip", "link", "add", "eth0", "type", "veth", "peer", "name", "uplink")
for name in ("eth0", "uplink"):
    run("ip", "link", "set", name, "up")
run("ip", "route", "add", "default", "dev", "eth0")


def register():
    if not Path("/pia/retried").exists():
        Path("/pia/retried").touch()
        raise Failure("simulated registration outage")
    private = run("wg", "genkey")
    public = run("wg", "pubkey", data=run("wg", "genkey") + "\n")
    m.pia.CONFIG.write_text(f"""[Interface]
PrivateKey = {private}
Address = 10.1.0.2
DNS = 10.0.0.242,10.0.0.243
[Peer]
PublicKey = {public}
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.1:51820
""")
    m.pia.configure()


def check_vpn():
    run("wg", "show", "wg0", "public-key")
    assert "dev wg0" in run("ip", "-4", "route", "get", "1.1.1.1")


def configure(info, extra):
    assert info["TUN"] and info["BackendState"] == "NeedsLogin"
    assert len(run("pidof", "tailscaled").split()) == 1
    assert "dev wg0" in run("ip", "-4", "route", "get", "8.8.4.4",
                            "mark", "0x80000", "ipproto", "udp", "dport", "53")
    assert "dev eth0" in run("ip", "-4", "route", "get", "8.8.4.4", "mark", "0x80000")


m.pia.register = register
m.check_vpn = check_vpn
m.configure_ts = configure
m.check_ts = m.status
try:
    m.main()
except m.Shutdown:
    print("orderly stop")
