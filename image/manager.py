"""One serial owner for PIA sessions and the foreground tailscaled child."""
import fcntl
import json
import os
from pathlib import Path
import random
import shlex
import signal
import sys
import time

import network
import pia
from runtime import Failure, Shutdown, pause, run, spawn, stop, terminate

SOCKET = Path("/var/run/tailscale/tailscaled.sock")
STATE = Path(os.getenv("TS_STATE_DIR") or "/var/lib/tailscale")
READY = Path("/run/exit-ready")
INTERVAL = 20
RETRIES = 3


def status():
    try:
        info = json.loads(run("tailscale", "status", "--json", "--peers=false",
                              timeout=3, private=True))
        if not info.get("BackendState"):
            raise Failure("missing Tailscale state")
        return info
    except (ValueError, AttributeError) as exc:
        raise Failure("invalid LocalAPI response") from exc


def check_ts():
    info = status()
    if (info["BackendState"] != "Running" or not info.get("TUN")
            or not (info.get("Self") or {}).get("Online")):
        raise Failure(f"Tailscale not online ({info['BackendState']})")
    run("ip", "link", "show", "tailscale0")


def check_vpn():
    route = json.loads(run("ip", "-j", "-4", "route", "get", "1.1.1.1"))
    if not route or route[0].get("dev") != "wg0":
        raise Failure("VPN route missing")
    # Active query exercises both DNS and the data path. No ping dependency.
    run("nslookup", "www.privateinternetaccess.com", timeout=5)
    stamp = run("wg", "show", "wg0", "latest-handshakes").split()
    if len(stamp) != 2 or not stamp[1].isdigit() or not 0 <= time.time() - int(stamp[1]) < 240:
        raise Failure("no recent WireGuard handshake")


def health():
    if not READY.exists():
        raise Failure("session not configured")
    run("nft", "list", "chain", "inet", "pia_exit", "forward")
    check_ts()
    check_vpn()


def configure_ts(info, extra):
    args = ["tailscale", "up", "--timeout=45s",
            "--hostname=" + (os.getenv("TS_HOSTNAME") or "pia-exit"),
            "--accept-dns=false", "--advertise-exit-node", *extra]
    key = os.getenv("TS_AUTHKEY")
    if key and (not info.get("HaveNodeKey") or info["BackendState"] == "NeedsLogin"):
        args.append("--auth-key=" + key)
    # Stream interactive login URLs. Never log argv or ignore exit status.
    proc = spawn(*args)
    deadline = time.monotonic() + 55
    try:
        while proc.poll() is None:
            if time.monotonic() >= deadline:
                raise Failure("tailscale up timed out")
            pause(0.25)
        if proc.returncode:
            raise Failure(f"tailscale up failed ({proc.returncode})")
    finally:
        terminate(proc)


def start_daemon():
    SOCKET.parent.mkdir(parents=True, exist_ok=True)
    SOCKET.unlink(missing_ok=True)
    return spawn("tailscaled", "--tun=tailscale0", "--port=41641",
                 f"--state={STATE}/tailscaled.state", f"--socket={SOCKET}",
                 env={"TS_DEBUG_FIREWALL_MODE": "nftables"})


def supervise(deadline, extra):
    daemon = None
    vpn_errors = ts_errors = 0
    configured = False
    try:
        while time.monotonic() < deadline:
            try:
                check_vpn()
                vpn_errors = 0
            except Failure as exc:
                vpn_errors += 1
                print(f"VPN probe {vpn_errors}/{RETRIES}: {exc}")
                if vpn_errors >= RETRIES:
                    raise
                pause(INTERVAL)
                continue

            if daemon is None or daemon.poll() is not None:
                if daemon is not None:
                    print(f"tailscaled exited ({daemon.returncode}), restarting")
                    READY.unlink(missing_ok=True)
                    pause(5)
                daemon = start_daemon()
                configured = False
                ts_errors = 0
                print(f"Started tailscaled pid={daemon.pid}")
                pause(1)
            try:
                if not configured:
                    info = status()
                    print(f"Configuring Tailscale ({info['BackendState']})")
                    configure_ts(info, extra)
                    configured = True
                check_ts()
                if not READY.exists():
                    print("WireGuard and Tailscale ready")
                    READY.touch()
                ts_errors = 0
            except Failure as exc:
                ts_errors += 1
                print(f"Tailscale probe {ts_errors}/{RETRIES}: {exc}")
                if ts_errors >= RETRIES:
                    READY.unlink(missing_ok=True)
                    terminate(daemon)
                    daemon = None
                    print("Stopped unhealthy tailscaled")
            pause(min(INTERVAL if configured else 5, max(0, deadline - time.monotonic())))
        print("Scheduled PIA rotation")
    finally:
        if daemon is not None:
            print("Stopping tailscaled")
            terminate(daemon)


def firewall(phase, device, lans):
    run("nft", "-f", "-", data=network.policy(phase, device, lans), cleanup=True)
    print(f"Firewall phase={phase}")


def session(device, lans, rotation, extra):
    try:
        firewall("register", device, lans)
        pia.register()
        firewall("probe", device, lans)
        run("wg-quick", "up", "wg0", timeout=15)
        print("WireGuard configured")
        firewall("active", device, lans)
        delay = rotation * random.uniform(0.8, 1.2) if rotation else float("inf")
        if rotation:
            print(f"Next registration in {int(delay)}s")
        supervise(time.monotonic() + delay, extra)
    finally:
        # Never reopen bootstrap if cleanup failed. On a fatal error the
        # namespace goes away with Tini and Docker starts a fresh one.
        try:
            firewall("closed", device, lans)
            READY.unlink(missing_ok=True)
            if Path("/sys/class/net/wg0").exists():
                print("Removing WireGuard")
                run("ip", "link", "delete", "dev", "wg0", cleanup=True)
            pia.CONFIG.unlink(missing_ok=True)
        except Failure as exc:
            raise SystemExit(f"unsafe to retry after cleanup failure: {exc}") from exc


def options(lans):
    if os.getenv("FIREWALL", "1") != "1" or os.getenv("TS_ACCEPT_DNS", "false") not in ("false", "0"):
        raise Failure("require FIREWALL=1 and TS_ACCEPT_DNS=false")
    if not os.getenv("LOC") or os.getenv("PORT_FORWARDING", "0") != "0":
        raise Failure("require LOC and PORT_FORWARDING=0")
    if os.getenv("TS_USERSPACE", "false") not in ("0", "false"):
        raise Failure("kernel-mode Tailscale required")
    seconds = int(os.getenv("ROTATE_SECONDS") or int(os.getenv("ROTATE_HOURS") or 0) * 3600)
    if seconds < 0:
        raise Failure("rotation interval cannot be negative")
    extra = shlex.split(os.getenv("TS_EXTRA_ARGS", ""))
    for arg in extra:
        flag, _, value = arg.partition("=")
        if flag == "--advertise-routes":
            if not set(network.networks(value)).issubset(lans):
                raise Failure("advertised routes must be explicitly listed in LOCAL_NETWORK")
        elif arg not in ("--advertise-exit-node", "--advertise-exit-node=true",
                         "--accept-routes=false", "--accept-dns=false", "--reset") and flag not in (
                             "--advertise-tags", "--login-server", "--shields-up", "--ssh"):
            raise Failure(f"unsupported TS_EXTRA_ARGS flag {flag}")
    return seconds, extra


def main():
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGQUIT):
        signal.signal(sig, lambda *_: stop.set())
    STATE.mkdir(parents=True, exist_ok=True)
    lock = (STATE / ".exit.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    READY.unlink(missing_ok=True)
    firewall("closed", "eth0", [])
    lans = network.networks(os.getenv("LOCAL_NETWORK", ""))
    rotation, extra = options(lans)
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise Failure("set net.ipv4.ip_forward=1 in Docker sysctls")
    while True:
        routes = json.loads(run("ip", "-j", "-4", "route", "show", "default"))
        if routes:
            device = routes[0]["dev"]
            break
        print("Waiting for default route")
        pause(5)
    for rule in network.routing(lans):
        run("ip", "-4", "rule", "add", "pref", *rule.split())
    backoff = 5
    while not stop.is_set():
        started = time.monotonic()
        try:
            session(device, lans, rotation, extra)
            backoff = 5
        except Failure as exc:
            if time.monotonic() - started > 300:
                backoff = 5
            print(f"Session failed: {exc}. Retry in {backoff}s")
            pause(backoff)
            backoff = min(120, backoff * 2)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["health"]:
            health()
        else:
            main()
    except Shutdown:
        print("Shutdown complete")
    except (OSError, ValueError, Failure) as error:
        sys.exit(f"exit-node: {error}")
