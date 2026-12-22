"""Read the live Apps Connect server address without probing the Internet."""

import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Optional


_NODE = (Path(__file__).with_name("expected-node.txt").read_text(encoding="utf-8")
    if Path(__file__).with_name("expected-node.txt").is_file() else "示例节点")
_PIN = Path.home() / "Library/Application Support/org.netkitmac.monitor/verified-entry"


def _pin():
    # Read only the maintenance tool's single host mapping. Never resolve the host.
    fd = os.open(_PIN, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o022 or info.st_size > 512):
            return None
        match = re.fullmatch(rb"hosts:\n  '[a-zA-Z0-9.-]+': ([0-9.]+)\n", handle.read(513))
    if not match:
        return None
    addr = ipaddress.IPv4Address(match[1].decode("ascii"))
    if addr.is_global and not addr.is_multicast and not addr.is_reserved:
        return str(addr)
    return None


def _run(*args):
    return subprocess.check_output(args, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.STDOUT, timeout=0.8,
                                   text=True, errors="replace")


def _active():
    info = _run("/usr/sbin/scutil", "--nc", "status", "Apps Connect")
    device = re.search(r"InterfaceName\s*:\s*(utun[0-9]{1,5})\b", info)
    return (info.startswith("Connected\n") and "IsPrimaryInterface : 1" in info
            and device and re.search(r"interface:\s*" + device[1] + r"\b",
                                     _run("/sbin/route", "-n", "get", "default")))


def _pid(port):
    return _run("/usr/sbin/lsof", "-nP", "-i4TCP:" + port, "-sTCP:LISTEN", "-t").strip()


def _owner():
    pid = _pid("9790")
    if not re.fullmatch(r"[1-9][0-9]*", pid) or pid != _pid("9890"):
        return None
    signature = _run("/usr/bin/codesign", "-dv", pid).splitlines()
    if ("Identifier=uk.skynet.ios.pt" in signature
            and "TeamIdentifier=U5P6T9K4A7" in signature):
        return pid
    return None


def _get(resource):
    # Numeric loopback only, no automatic redirects or environment proxy.
    client = http.client.HTTPConnection("127.0.0.1", 9790, timeout=0.55)
    try:
        client.request("GET", "/" + resource)
        reply = client.getresponse()
        if reply.status != 200:
            return None
        limit = 4 * 1024 * 1024
        data = reply.read(limit + 1)
        if len(data) <= limit:
            return json.loads(data)[resource]
    finally:
        client.close()
    return None


def _selected(proxies):
    choices = [p.get("now") for p in proxies.values() if p.get("type") == "Selector"
               and _NODE in p.get("all", [])]
    return (proxies.get("GLOBAL", {}).get("now") == _NODE and len(choices) >= 2
            and all(choice == _NODE for choice in choices))


def _matches(addr, flows, sockets):
    # destinationIP identifies the requested site, not the VPN server.
    ports = set(re.findall(r"^n[^\n]*->" + re.escape(addr) + r":([0-9]+)$", sockets, re.M))
    if not ports:
        return False
    found = False
    for flow in flows:
        if (flow.get("chains") or [])[:1] != [_NODE]:
            continue
        meta = flow.get("metadata") or {}
        remote = meta.get("remoteDestination")
        if meta.get("network") != "tcp" or not remote:
            continue
        host, sep, port = remote.partition(":")
        if host != addr:
            return False
        if not sep or port in ports:
            found = True
    return found


def entry_ip() -> Optional[str]:
    """Return only a confirmed live server IPv4, never an exit IP or cached guess."""
    try:
        addr = _pin()
        if not addr or not _active():
            return None
        pid = _owner()
        if not pid or not _selected(_get("proxies")):
            return None
        flows = _get("connections")
        sockets = _run("/usr/sbin/lsof", "-nP", "-a", "-p", pid, "-i4TCP",
                       "-sTCP:ESTABLISHED", "-Fn")
        if _matches(addr, flows, sockets) and _pid("9790") == pid:
            return addr
    except (OSError, subprocess.SubprocessError, http.client.HTTPException,
            ValueError, TypeError, AttributeError, KeyError, RecursionError):
        # No raw controller errors, command output or addresses in logs.
        pass
    return None
