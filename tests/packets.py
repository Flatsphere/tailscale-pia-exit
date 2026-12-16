"""Exercise the actual nft guard with synthetic packets, in --network none."""
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, "/opt")
from manager import firewall
from network import networks, routing
from runtime import run


def ip(command):
    run("ip", *command.split())


for dev in ("eth0", "wg0", "tailscale0"):
    ip(f"link add {dev} type veth peer name p{dev}")
    ip(f"link set {dev} up")
    ip(f"link set p{dev} up")
ip("addr add 100.64.1.1/24 dev tailscale0")
ip("addr add 192.0.2.2/24 dev eth0")
ip("-6 addr add fd00::1/64 dev tailscale0 nodad")
ip("-6 addr add 2001:db8::1/64 dev eth0 nodad")
ip("route add default dev eth0")
ip("-6 route add default dev eth0")
ip("route add default dev wg0 table 51820")
lans = networks("192.168.0.0/24")
for rule in routing(lans):
    ip("rule add pref " + rule)
# A later hook can count accepted forwards but cannot rescue dropped ones.
run("nft", "-f", "-", data="""table inet observe {
 chain before {
 type filter hook forward priority -20; policy accept;
 iifname "tailscale0" meta nfproto ipv6 counter
 }
 chain local {
 type filter hook output priority 10; policy accept;
 oifname "eth0" meta l4proto udp counter
 }
 chain after {
 type filter hook forward priority 10; policy accept;
 iifname "tailscale0" oifname "wg0" counter
 iifname "tailscale0" oifname "eth0" counter
 }
}""")
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
sock.bind(("ptailscale0", 0))
mac = bytes.fromhex(Path("/sys/class/net/tailscale0/address").read_text().strip().replace(":", ""))


def send(dest, port=443):
    udp = struct.pack("!4H", 23456, port, 8, 0)
    if ":" in dest:
        addr = lambda x: socket.inet_pton(socket.AF_INET6, x)
        header = struct.pack("!IHBB", 6 << 28, 8, 17, 64) + addr("fd00::2") + addr(dest)
        proto = 0x86dd
    else:
        header = struct.pack("!BBHHHBBH", 69, 0, 28, 1, 0, 64, 17, 0)
        header += socket.inet_aton("100.64.1.2") + socket.inet_aton(dest)
        total = sum(struct.unpack("!10H", header))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        header = header[:10] + struct.pack("!H", 65535-total) + header[12:]
        proto = 0x800
    sock.send(mac + bytes.fromhex("020000000001") + struct.pack("!H", proto) + header + udp)


def counters(wg, lan):
    time.sleep(0.1)
    rules = run("nft", "list", "chain", "inet", "observe", "after")
    assert f'"wg0" counter packets {wg} ' in rules, rules
    assert f'"eth0" counter packets {lan} ' in rules, rules


def traffic():
    send("203.0.113.1")
    send("192.168.0.1")
    send("192.168.0.1", 53)
    send("2001:db8::2")


for phase in ("closed", "register", "probe"):
    firewall(phase, "eth0", lans)
    traffic()
    counters(0, 0)
firewall("active", "eth0", lans)
traffic()
counters(1, 1)
ip("link delete wg0")
traffic()
counters(1, 2)
firewall("closed", "eth0", lans)
traffic()
counters(1, 2)
before = run("nft", "list", "chain", "inet", "observe", "before")
assert "counter packets 6 " in before, before
# Simulate a lost tunnel while marked transport still uses the uplink.
firewall("active", "eth0", lans)
for mark, port in [(0, 443), (0x80000, 53), (0x80000, 853), (0x80000, 41641)]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        try:
            sender.sendto(b"offline", ("192.0.2.1", port))
        except PermissionError:
            pass
local = run("nft", "list", "chain", "inet", "observe", "local")
assert "counter packets 1 " in local, local
print("packet tests passed")
