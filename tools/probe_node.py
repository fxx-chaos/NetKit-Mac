"""One-shot, macOS-only comparison of a candidate and the current proxy exit.

The candidate runs only as a nested proxy. This does not test a direct route,
discover other nodes or select anything in the primary application.
"""

import argparse
import base64
from contextlib import contextmanager
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode


LOOPBACK = "127.0.0.1"
PROXY = 9890
CONTROL = 9790
SANDBOX = "/usr/bin/sandbox-exec"
TRACE = ("one.one.one.one", "speed.cloudflare.com")
RESOLVERS = (("dns.google", "/resolve"), ("cloudflare-dns.com", "/dns-query"))
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
MAX_PROFILE = 2 * 1024 * 1024
ALLOWED = {
    "name", "type", "port", "server", "uuid", "tls", "servername",
    "reality-opts", "network", "udp", "client-fingerprint", "skip-cert-verify",
    "flow", "cipher", "alterId",
}


class Refused(Exception):
    """Only constant, non-identifying messages should be shown to users."""


def require(condition, message="条件不满足或结果不可靠，已停止。"):
    if not condition:
        raise Refused(message)


def hostname(value):
    require(isinstance(value, str) and 1 < len(value) <= 253)
    labels = value.split(".")
    require(len(labels) > 1 and labels[-1].isalpha())
    require(all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", s)
                for s in labels))
    return value.lower()


def public_v4(value):
    require(isinstance(value, str))
    address = ipaddress.IPv4Address(value)
    require(address.is_global and not address.is_multicast and not address.is_reserved)
    return str(address)


def candidate(node):
    """Rebuild from a strict allowlist. No nested transports, headers or groups."""
    require(type(node) is dict and not set(node).difference(ALLOWED),
            "候选节点含未支持的字段。")
    require(node.get("type") == "vless" and node.get("network", "tcp") == "tcp")
    require(node.get("tls") is True and node.get("skip-cert-verify", False) is False)
    require(type(node.get("udp", False)) is bool and node.get("alterId", 0) == 0)
    require(node.get("cipher", "none") in ("auto", "none", ""))
    require(type(node["port"]) is int and 1 <= node["port"] <= 65535)
    require(re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", node["uuid"]))
    reality = node["reality-opts"]
    require(type(reality) is dict and set(reality) <= {"public-key", "short-id"})
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}", reality["public-key"]))
    short = reality.get("short-id", "")
    require(re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", short))
    flow = node.get("flow", "")
    require(flow in ("", "xtls-rprx-vision"))
    fingerprint = node.get("client-fingerprint", "chrome")
    require(fingerprint in ("chrome", "firefox", "safari", "ios", "android", "edge"))
    return hostname(node["server"]), {
        "type": "vless", "name": "candidate", "port": node["port"],
        "network": "tcp", "tls": True, "udp": False, "skip-cert-verify": False,
        "uuid": node["uuid"], "servername": hostname(node["servername"]),
        "reality-opts": {"public-key": reality["public-key"], "short-id": short},
        "flow": flow, "client-fingerprint": fingerprint, "dialer-proxy": "existing",
    }


def read_candidate(path, name):
    # No profile discovery. Parse only an explicitly specified local private file.
    require(path.is_absolute())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077 and info.st_size <= MAX_PROFILE,
                "请指定当前用户私有的普通配置文件，权限应为 600。")
        raw = src.read(MAX_PROFILE + 1)
    require(len(raw) <= MAX_PROFILE)
    # Disallow object deserialization and alias expansion. Output just one entry.
    parser = """
require 'json'
require 'yaml'
name = JSON.parse(STDIN.readline)
root = YAML.safe_load(STDIN.read, [], [], false)
matches = root.fetch('proxies').select {|n| n['name'] == name }
abort unless matches.size == 1
print JSON.generate(matches.first)
"""
    result = subprocess.run(
        ["/usr/bin/ruby", "--disable-gems", "-e", parser],
        input=json.dumps(name).encode("ascii") + b"\n" + raw,
        env=dict(ENV, LC_ALL="en_US.UTF-8"), timeout=5, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    return candidate(json.loads(result.stdout))


def local_command(*args):
    return subprocess.check_output(
        args, stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT, timeout=3,
        env=ENV, text=True, errors="replace",
    )


def listener(port):
    pids = local_command("/usr/sbin/lsof", "-nP", "-iTCP:" + str(port),
                         "-sTCP:LISTEN", "-t").splitlines()
    require(len(pids) == 1 and pids[0].isdigit())
    return int(pids[0])


def control(key):
    require(key in ("proxies", "connections", "configs"))
    conn = http.client.HTTPConnection(LOOPBACK, CONTROL, timeout=2)
    try:
        conn.request("GET", "/" + key)
        response = conn.getresponse()
        require(response.status == 200)
        data = response.read(4194305)
        require(len(data) <= 4194304)
        return json.loads(data)
    finally:
        conn.close()


def active(primary, expected_pid=None):
    owner = listener(PROXY)
    require(owner == listener(CONTROL) and expected_pid in (None, owner))
    signature = local_command("/usr/bin/codesign", "-dv", str(owner)).splitlines()
    require("Identifier=uk.skynet.ios.pt" in signature and "TeamIdentifier=U5P6T9K4A7" in signature)
    state = local_command("/usr/sbin/scutil", "--nc", "status", "Apps Connect")
    device = re.search(r"InterfaceName\s*:\s*(utun[0-9]+)\b", state)
    require(state.startswith("Connected\n") and "IsPrimaryInterface : 1" in state and device)
    route = local_command("/sbin/route", "-n", "get", "default")
    require(re.search(r"interface:\s*" + device[1] + r"\b", route))
    config = control("configs")
    require(config.get("mode") in ("rule", "global") and config.get("mixed-port") == PROXY
            and config.get("tun", {}).get("enable") is True)
    proxies = control("proxies")["proxies"]
    selected = [p.get("now") for p in proxies.values()
                if p.get("type") == "Selector" and primary in p.get("all", [])]
    require(proxies["GLOBAL"].get("now") == primary and selected
            and all(choice == primary for choice in selected),
            "无法确认主节点，已停止。")
    return owner


def verify_flow(primary, host, port, source_ports):
    for flow in control("connections")["connections"]:
        meta = flow.get("metadata", {})
        if (meta.get("network") == "tcp" and meta.get("sourceIP") == LOOPBACK
                and str(meta.get("sourcePort")) in source_ports
                and str(meta.get("destinationPort")) == str(port)
                and host in (meta.get("host"), meta.get("destinationIP"))):
            chain = flow.get("chains") or []
            require(chain and chain[0] == primary and "DIRECT" not in chain,
                    "上游路径有变，已停止。")
            return
    raise Refused("未能确认上游流量经主节点，本次结果无效。")


def get_https(host, path, primary, child=None):
    """No redirects, proxy environment, resolver calls, bare requests or retries."""
    port = PROXY
    headers = {}
    if child is not None:
        process, port, auth, address, service_port = child
        require(process.poll() is None and listener(port) == process.pid)
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    conn = http.client.HTTPSConnection(LOOPBACK, port, timeout=8, context=ssl.create_default_context())
    conn.set_tunnel(host, port=443, headers=headers)
    try:
        conn.connect()
        if child is None:
            verify_flow(primary, host, 443, {str(conn.sock.getsockname()[1])})
        else:
            owners = local_command("/usr/sbin/lsof", "-nP", "-a", "-p", str(process.pid),
                                   "-i4TCP:" + str(PROXY), "-sTCP:ESTABLISHED", "-Fn")
            ports = set(re.findall(r"^n127\.0\.0\.1:(\d+)->127\.0\.0\.1:9890$", owners, re.M))
            require(ports and process.poll() is None)
            verify_flow(primary, address, service_port, ports)
        conn.request("GET", path, headers={
            "Cache-Control": "no-cache", "Connection": "close",
            "Accept": "text/plain" if host in TRACE else "application/dns-json",
        })
        reply = conn.getresponse()
        require(reply.status == 200)
        body = reply.read(16385)
        require(len(body) <= 16384)
        return body
    finally:
        conn.close()


def resolve(host, primary):
    shared = None
    for resolver, endpoint in RESOLVERS:
        query = urlencode({"name": host, "type": "A"})
        data = json.loads(get_https(resolver, endpoint + "?" + query, primary))
        require(data.get("Status") == 0)
        answers = {public_v4(row["data"]) for row in data.get("Answer", []) if row["type"] == 1}
        shared = answers if shared is None else shared.intersection(answers)
    require(len(shared) == 1, "两处加密解析结果缺少唯一一致的公网地址，已停止。")
    return next(iter(shared))


def trace_pair(primary, child=None):
    samples = []
    for host in TRACE:
        body = get_https(host, "/cdn-cgi/trace", primary, child).decode("utf-8")
        values = dict(row.split("=", 1) for row in body.splitlines() if "=" in row)
        require(re.fullmatch("[A-Z]{2}", values["loc"]))
        samples.append((public_v4(values["ip"]), values["loc"]))
    require(samples[0] == samples[1], "两处出口测试结果不一致，本次结果无效。")
    return samples[0]


def config_for(node, address, port, auth):
    outgoing = dict(node, server=public_v4(address))
    return {
        "mode": "rule", "allow-lan": False, "bind-address": LOOPBACK,
        "port": port, "authentication": [auth], "ipv6": False, "log-level": "silent",
        "tun": {"enable": False}, "dns": {"enable": False}, "geo-auto-update": False,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "proxies": [{"name": "existing", "type": "http", "server": LOOPBACK, "port": PROXY},
                    outgoing],
        "rules": [f"DOMAIN,{host},candidate" for host in TRACE] + ["MATCH,REJECT"],
    }


def sandbox(port):
    require(type(port) is int and 1024 < port < 65536 and port not in (PROXY, CONTROL))
    return f"""(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write* (subpath (param "PROBE_DIR")) (literal "/dev/null"))
(allow network-bind network-inbound (local tcp "localhost:{port}"))
(allow network-outbound (remote tcp "localhost:{PROXY}"))
"""


def sandbox_command(folder, port):
    directory = str(Path(folder).resolve())
    return [SANDBOX, "-D", "PROBE_DIR=" + directory, "-p", sandbox(port)]


def check_sandbox():
    require(os.access(SANDBOX, os.X_OK), "系统沙盒不可用，无法进行隔离测试。")
    with tempfile.TemporaryDirectory(prefix="probe-preflight-") as folder:
        try:
            result = subprocess.run(
                sandbox_command(folder, 38080) + ["/usr/bin/true"], timeout=4,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=ENV,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise Refused("系统沙盒不可用，无法进行隔离测试。") from None
        require(result.returncode == 0, "系统不支持所需沙盒规则，已停止。")


def stop_process(proc):
    """Reap the whole private process group, including a failed startup."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            break
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            continue
    proc.wait(timeout=3)


@contextmanager
def isolated(binary, node, address):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK, 0))
        port = sock.getsockname()[1]
    auth = "probe:" + secrets.token_hex(24)
    payload = json.dumps(config_for(node, address, port, auth)).encode("utf-8")
    require(len(payload) < 4096)
    with tempfile.TemporaryDirectory(prefix="node-check-") as folder:
        cmd = sandbox_command(folder, port) + [str(binary), "-d", folder, "-f", "/dev/stdin"]
        proc = subprocess.Popen(
            cmd, cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=dict(ENV, HOME=folder, TMPDIR=folder),
            start_new_session=True,
        )
        try:
            with proc.stdin as stream:
                stream.write(payload)
            until = time.monotonic() + 7
            while time.monotonic() < until and proc.poll() is None:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(0.2)
                    if sock.connect_ex((LOOPBACK, port)) == 0:
                        require(listener(port) == proc.pid)
                        yield proc, port, auth, address, node["port"]
                        return
                time.sleep(0.12)
            raise Refused("沙盒或隔离进程启动失败，已停止，不会回退到直接连接。")
        finally:
            stop_process(proc)


def run(args):
    require(sys.platform == "darwin" and os.geteuid() != 0, "仅支持 macOS 普通用户。")
    check_sandbox()
    require(args.mihomo.is_absolute() and not args.mihomo.is_symlink())
    info = args.mihomo.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
            and not info.st_mode & 0o022 and os.access(args.mihomo, os.X_OK),
            "请提供已验证的 mihomo 可执行文件绝对路径。")
    require(all(0 < len(s) <= 128 and s == s.strip() and s.isprintable()
                and s not in ("DIRECT", "REJECT", "GLOBAL", "PASS")
                for s in (args.primary, args.node)) and args.primary != args.node)
    require(args.profile.is_absolute())
    pid = active(args.primary)
    host, node = read_candidate(args.profile, args.node)
    original = trace_pair(args.primary)
    active(args.primary, pid)
    address = resolve(host, args.primary)
    active(args.primary, pid)
    with isolated(args.mihomo, node, address) as child:
        observed = trace_pair(args.primary, child)
    active(args.primary, pid)
    final = trace_pair(args.primary)
    active(args.primary, pid)
    require(original == final, "主出口在测试期间发生变化，本次结果无效。")
    if observed == original:
        print("本次候选链路与主出口一致。")
        return 0
    print("本次候选链路与主出口不同。")
    return 2


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(1, "参数不完整或格式错误，请使用 --help。\n")


def interrupted(*_):
    raise KeyboardInterrupt


def main(argv=None):
    parser = PrivateParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--mihomo", type=Path, help="已验证的 mihomo 可执行文件绝对路径")
    parser.add_argument("--profile", type=Path, help="当前用户私有 YAML 配置文件绝对路径")
    parser.add_argument("--primary", help="当前主节点名")
    parser.add_argument("--node", help="要比较的单个候选节点名")
    parser.add_argument("--run", action="store_true", help="显式发起联网测试")
    args = parser.parse_args(argv)
    if not args.run:
        parser.print_help()
        return 0
    if not all((args.node, args.primary, args.profile, args.mihomo)):
        parser.error("missing options")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        return run(args)
    except Refused as exc:
        print(str(exc), file=sys.stderr)
    except (Exception, KeyboardInterrupt):
        print("测试未完成，未确认出口一致性。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
