"""Use the base image's signed server list, token and native addKey flow."""
import ipaddress
import os
from pathlib import Path
import re
import tempfile

from runtime import CommandError, Failure, run

TOKEN = Path("/pia/.token")
CONFIG = Path("/etc/wireguard/wg0.conf")
CURL = "--ipv4 --doh-url https://1.1.1.1/dns-query --local-port 12300-12310"


def credential(name):
    filename = os.getenv(name + "_FILE")
    return Path(filename).read_text().rstrip("\n") if filename else os.getenv(name, "")


def authenticate(env):
    print("Requesting PIA token")
    token = run("/scripts/pia-auth.sh", "-u", credential("USER"), "-p", credential("PASS"),
                env=env, timeout=20, private=True)
    if not token or any(c.isspace() for c in token):
        raise Failure("invalid PIA token response")
    with tempfile.NamedTemporaryFile(dir=TOKEN.parent, delete=False) as tmp:
        tmp.write(token.encode())
    os.replace(tmp.name, TOKEN)


def register():
    env = {"CURL_OVERRIDE_PARAMS": CURL, "CURL_RETRY": "1", "CURL_MAX_TIME": "20"}
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.unlink(missing_ok=True)
    if not TOKEN.exists() or not TOKEN.stat().st_size:
        authenticate(env)
    for loc in os.environ["LOC"].replace(",", " ").split():
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", loc):
            raise Failure("invalid LOC")
        for attempt in range(2):
            print(f"Registering WireGuard in {loc}")
            try:
                run("/scripts/wg-gen.sh", "-l", loc, "-t", str(TOKEN), "-o", str(CONFIG),
                    "-k", "/RegionsListPubKey.pem", "-c", "/rsa_4096.crt",
                    "-d", os.getenv("VPNDNS", ""), "-m", os.getenv("MTU", ""),
                    timeout=100, env=env, private=True)
                return configure()
            except CommandError as exc:
                if exc.code == 2 and not attempt:
                    authenticate(env)
                elif exc.code in (3, 4, 6):
                    print(f"region unavailable or registration rejected (code {exc.code})")
                    break
                else:
                    raise
    raise Failure("no PIA location registered")


def configure():
    lines = CONFIG.read_text().splitlines()
    dns = []
    safe = []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        if line in ("[Interface]", "[Peer]"):
            safe.append(line)
            continue
        key, _, value = line.partition(" = ")
        if key == "DNS":
            dns = [ipaddress.IPv4Address(x) for x in value.replace(",", " ").split()]
            safe += ["Table = 51820", "FwMark = 51820"]
        elif key in ("PrivateKey", "Address", "MTU", "PublicKey", "AllowedIPs", "Endpoint"):
            safe.append(line)
        else:
            raise Failure("unexpected wg-gen directive")
    if not dns or any(d.is_loopback or d.is_unspecified for d in dns):
        raise Failure("tunnel IPv4 DNS required")
    keepalive = int(os.getenv("KEEPALIVE") or 25)
    CONFIG.write_text("\n".join(safe + [f"PersistentKeepalive = {keepalive}", ""]))
    # Docker mounts resolv.conf as a file, so update it in place. Never use
    # Docker's embedded forwarder, including after a restart.
    Path("/etc/resolv.conf").write_text("".join(f"nameserver {d}\n" for d in dns))
    print("Tunnel DNS", *dns)
