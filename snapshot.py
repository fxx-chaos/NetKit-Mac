"""Read-only local status for the menu app. This module never opens an external URL."""
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time


ROOT = Path(__file__).resolve().parent
if not (ROOT / "firewall.py").is_file() and (ROOT / "bundle/firewall.py").is_file():
    ROOT = ROOT / "bundle"  # Unpackaged source tree.
HOME = Path.home()
STATE = HOME / "Library/Application Support/org.netkitmac.monitor"
TARGET = (Path(__file__).with_name("expected-node.txt").read_text(encoding="utf-8")
    if Path(__file__).with_name("expected-node.txt").is_file() else "示例节点")
SERVERS = {"1.1.1.1", "8.8.8.8"}
KEYS = ("vpn", "node", "mode", "auto", "dns", "firewall", "maintenance",
        "claude", "chatgpt", "traffic")
SERVICES = {
    "Claude": ("claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com",
               "claudeusercontent.ai"),
    "ChatGPT": ("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"),
}


def row(state, value, detail):
    return {"state": state, "value": value, "detail": detail}


def unknown(detail="暂时无法读取本机状态，请稍后重试。"):
    return row("unknown", "待核对", detail)


def command(*args, timeout=0.9, stderr=False):
    """Only execute the system tools below, with no inherited proxy settings."""
    try:
        proc = subprocess.run(
            args, timeout=timeout, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if stderr else subprocess.DEVNULL,
            env={"LC_ALL": "C", "HOME": str(HOME), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
            text=True, errors="replace")
        if proc.returncode == 0 or (args[0] == "/usr/bin/pgrep" and proc.returncode == 1):
            return proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def running(name):
    # macOS pgrep omits ancestors (including ChatGPT when invoked inside it) without -a.
    result = command("/usr/bin/pgrep", "-a", "-x", "-u", str(os.getuid()), name)
    return None if result is None else bool(result.strip())


def autoconnect():
    text = command("/usr/sbin/scutil", "--nc", "show", "Apps Connect")
    if not text:
        return unknown("未取得 Apps Connect 的按需连接设置。")
    enabled = re.search(r"OnDemandEnabled\s*:\s*TRUE\b", text)
    actions = re.split(r"\bAction\s*:\s*", text)[1:]
    wifi = any(re.match(r"Connect\b", a) and
               re.search(r"InterfaceTypeMatch\s*:\s*WiFi\b", a) for a in actions)
    if enabled and wifi:
        return row("ok", "已开启", "已保存 Wi-Fi 按需连接规则。")
    return row("warn", "未开启", "未确认 Wi-Fi 接入时会自动连接 VPN。")


def listener_identity():
    def pid(port):
        out = command("/usr/sbin/lsof", "-nP", "-i4TCP:" + port, "-sTCP:LISTEN", "-t")
        return (out or "").strip()
    owner = pid("9790")
    if not re.fullmatch(r"[0-9]+", owner) or owner != pid("9890"):
        return False
    cert = command("/usr/bin/codesign", "-dv", owner, stderr=True)
    lines = (cert or "").splitlines()
    return "Identifier=uk.skynet.ios.pt" in lines and "TeamIdentifier=U5P6T9K4A7" in lines


def api(resource):
    # No system proxy, redirects or cookies. Discard the raw reply after aggregation.
    conn = http.client.HTTPConnection("127.0.0.1", 9790, timeout=0.55)
    try:
        conn.request("GET", "/" + resource)
        reply = conn.getresponse()
        if reply.status == 200:
            data = json.loads(reply.read(4 * 1024 * 1024))
            if isinstance(data, dict):
                return data
    except (OSError, http.client.HTTPException, ValueError):
        pass
    finally:
        conn.close()
    return {}


def selected(proxies):
    if not proxies:
        return unknown("未读到当前节点。")
    choices = [p.get("now") for p in proxies.values() if p.get("type") == "Selector"
               and TARGET in p.get("all", [])]
    if (proxies.get("GLOBAL", {}).get("now") == TARGET and len(choices) >= 2
            and all(c == TARGET for c in choices)):
        return row("ok", "指定节点", "节点选择一致。公网出口需单独检测。")
    return row("bad", "节点有变", "请核对 Apps Connect 中的指定节点。")


def routing(cfg, rules):
    if not cfg.get("mode"):
        return unknown("未能取得分流模式。")
    if cfg["mode"] != "rule":
        name = {"global": "全局模式", "direct": "直连模式"}.get(cfg["mode"], "其他模式")
        return row("bad", name, "当前未使用指定的分流模式。")
    if not isinstance(rules, list):
        return unknown("分流已开启，未读到已加载的规则。")
    # Use the same route validation as the launch check without running any probes.
    spec = importlib.util.spec_from_file_location("firewall", ROOT / "firewall.py")
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    try:
        guard.verify_routes(rules, TARGET)
    except ValueError:
        return row("bad", "分流规则有变", "应用、DNS 或 WebRTC 的优先分流规则不完整。")
    return row("ok", "分流模式", "应用、DNS 和 WebRTC 的 15 条优先规则已加载。")


def dns_status(text, device, cfg, connections):
    if not text:
        return unknown("未取得系统 DNS。")
    servers = set(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", text))
    if not servers:
        return unknown("未读到有效的系统解析器。")
    if servers != SERVERS:
        return row("bad", "系统 DNS 有变", "当前解析器与 Cloudflare 和 Google 的组合不符。")
    primary = text.split("DNS configuration (for scoped", 1)[0]
    blocks = [b for b in re.split(r"(?m)^resolver #\d+\s*$", primary) if "nameserver[" in b]
    if not device or not blocks or any(not re.search(
            r"if_index\s*:\s*\d+\s*\(" + re.escape(device) + r"\)", b) for b in blocks):
        return row("bad", "DNS 路径待查", "未确认所有默认解析器都绑定到当前 VPN。")
    if not cfg:
        return unknown("未能核对 VPN 的 DNS 接管设置。")
    tun = cfg.get("tun") or {}
    if not tun.get("enable") or "any:53" not in tun.get("dns-hijack", []):
        return row("bad", "未确认接管", "Apps Connect 没有启用预期的 DNS 接管设置。")
    if not isinstance(connections, list):
        return row("warn", "DNS 接管开启", "未能读取 VPN 中的 DNS 连接，暂时无法核对上游。")
    sampled = False
    for flow in connections or ():
        meta = flow.get("metadata") or {}
        port = str(meta.get("destinationPort"))
        if port in ("53", "853"):
            if (port != "853" or meta.get("destinationIP") not in SERVERS
                    or (flow.get("chains") or [])[:1] != [TARGET]):
                return row("bad", "DNS 路径有变", "发现明文 DNS、其他服务商或未走指定节点的查询。")
            sampled = True
    info = ("当前可见的加密 DNS 连接均经指定节点。" if sampled
            else "已核对系统解析器与 VPN 接管，当前没有上游样本。")
    return row("ok", "Cloudflare·Google", info)


def traffic(connections):
    if not isinstance(connections, list):
        return unknown("未取得 VPN 连接表。")
    counts = dict.fromkeys(SERVICES, 0)
    unexpected = direct = 0
    for flow in connections:
        host = ((flow.get("metadata") or {}).get("host") or "").lower().rstrip(".")
        for name, domains in SERVICES.items():
            if any(host == d or host.endswith("." + d) for d in domains):
                counts[name] += 1
                chain = flow.get("chains") or []
                if chain[:1] != [TARGET]:
                    unexpected += 1
                    direct += int("DIRECT" in chain)
                break
    total = sum(counts.values())
    if not total:
        return row("unknown", "暂无样本", "VPN 中暂未观察到两个服务的活动连接。")
    detail = "Claude {} 条，ChatGPT {} 条。仅统计 VPN 可见的域名连接。".format(
        counts["Claude"], counts["ChatGPT"])
    if direct:
        return row("bad", f"{direct} 条直连", detail)
    if unexpected:
        return row("warn", f"{unexpected} 条待查", detail)
    return row("ok", f"{total} 条经台湾", detail)


def network(rows):
    info = command("/usr/sbin/scutil", "--nc", "status", "Apps Connect")
    if not info:
        return
    if not info.startswith("Connected\n"):
        if info.startswith(("Connecting\n", "Disconnecting\n")):
            rows["vpn"] = row("warn", "正在切换", "等待 VPN 连接稳定后再检查。")
        else:
            rows["vpn"] = row("bad", "未连接", "Apps Connect 未连接。")
        for key in ("node", "mode", "traffic"):
            rows[key] = row("unknown", "等待连接", "VPN 连接后才能核对。")
        rows["dns"] = row("warn", "未受 VPN 接管", "VPN 离线，无法确认解析路径。")
        return
    device = re.search(r"InterfaceName\s*:\s*(utun[0-9]{1,5})\b", info)
    default = command("/sbin/route", "-n", "get", "default") or ""
    if (not device or "IsPrimaryInterface : 1" not in info or
            not re.search(r"interface:\s*" + device[1] + r"\b", default)):
        rows["vpn"] = row("bad", "路由异常", "未确认 Apps Connect 正在接管默认路由。")
        return
    if not listener_identity():
        rows["vpn"] = row("warn", "代理待核对", "没有确认本机代理和控制端口均由 Apps Connect 提供。")
        return
    cfg = api("configs")
    if not cfg:
        rows["vpn"] = row("warn", "状态未确认", "VPN 显示已连接，但未取得应用内部状态。")
    elif cfg.get("mixed-port") != 9890 or not (cfg.get("tun") or {}).get("enable"):
        rows["vpn"] = row("bad", "代理设置有变", "未确认预期的隧道和代理端口。")
    elif cfg.get("ipv6") is not False or "interface:" in (
            command("/sbin/route", "-n", "get", "-inet6", "2606:4700:4700::1111") or ""):
        rows["vpn"] = row("warn", "IPv6 待查", "检测到 IPv6 路由或设置变化，需重新核对出口。")
    elif re.search(r"(?:HTTP|HTTPS|SOCKS|ProxyAutoConfig|ProxyAutoDiscovery)Enable : 1",
                   command("/usr/sbin/scutil", "--proxy") or ""):
        rows["vpn"] = row("warn", "存在系统代理", "系统存在额外的代理设置，需重新核对出口。")
    else:
        rows["vpn"] = row("ok", "已连接 · " + device[1], "默认路由与本机代理均指向 Apps Connect。")
    flows = api("connections").get("connections")
    rows["dns"] = dns_status(command("/usr/sbin/scutil", "--dns"), device[1], cfg, flows)
    rows["traffic"] = traffic(flows)
    rows["node"] = selected(api("proxies").get("proxies"))
    rows["mode"] = routing(cfg, api("rules").get("rules"))


def firewall_status():
    tool = ROOT / "firewall.py"
    if not tool.is_file() or not (STATE / "required.json").is_file():
        return unknown("缺少防火墙检查组件或用户审核的规则基准。")
    try:
        r = subprocess.run(["/usr/bin/python3", "-I", "-B", str(tool)], timeout=2.3,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return unknown("未能及时核对 LuLu。")
    if r.returncode:
        return row("bad", "检查未通过", "请检查 LuLu 规则、内容过滤和虚拟网段保护任务。")
    return row("ok", "规则已核对", "LuLu 内容过滤和虚拟网段保护已核对。")


def maintenance():
    """Only check that a usable local reference exists. Do not probe the Internet."""
    result = subprocess.run(["/usr/bin/python3", "-IB", str(ROOT / "exitpin.py"), "--ready"],
                            timeout=2, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    if result.returncode:
        return row("warn", "出口基准待确认", "请在工具与维护中首次确认出口，或核对基准文件权限。")
    return row("ok", "已保存", "已检查本机校验值的格式和权限。请主动检查出口以确认当前地址。")


def claude_settings():
    env = json.loads((HOME/".claude/settings.json").read_bytes()).get("env", {})
    flags = {
        "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
        "DISABLE_FEEDBACK_COMMAND": "1", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
        "CLAUDE_CODE_ENABLE_TELEMETRY": "0", "OTEL_SDK_DISABLED": "true",
        "CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL": "0",
        "CLAUDE_CODE_DISABLE_FEATURE_FLAGS": "1",
    }
    flags.update({"OTEL_LOG_"+s: "0" for s in ("ASSISTANT_RESPONSES", "USER_PROMPTS",
                  "MANAGED_SETTINGS", "TOOL_DETAILS", "TOOL_CONTENT", "RAW_API_BODIES")})
    return all(env.get(k) == v for k,v in flags.items())


def codex_settings():
    # System Python 3.9 has no tomllib. Read only the known keys of the two tables.
    expected = {"analytics": {"enabled": "false"},
                "otel": {"exporter": '"none"', "metrics_exporter": '"none"',
                         "trace_exporter": '"none"', "log_user_prompt": "false"}}
    table = None
    matched = set()
    with (HOME/".codex/config.toml").open(encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if line.startswith("["):
                table = expected.get(line.split("#", 1)[0].strip()[1:-1].strip())
            elif table and "=" in line:
                k, v = line.split("=", 1)
                key = k.strip()
                if key in table:
                    if key in matched or table[key] != v.split("#", 1)[0].strip().replace("'", '"'):
                        return False
                    matched.add(key)
    return len(matched) == sum(map(len, expected.values()))


def application(name, checker, label):
    active = running(name)
    prefix = {True: "运行中", False: "未运行", None: "状态待查"}[active]
    try:
        configured = checker()
    except (OSError, ValueError, AttributeError):
        return row("unknown", prefix + " · 待核对", label + " 设置暂时不可读。")
    if not configured:
        return row("warn", prefix + " · 设置有变", label + " 的遥测设置与预期不完全一致。")
    return row("ok" if active is not None else "unknown", prefix + " · 已配置",
               label + " 遥测限制已写入，不代表全部桌面请求已拦截。")


def snapshot():
    rows = {key: unknown() for key in KEYS}
    def load(name, query):
        try:
            if name == "network":
                network(rows)
            else:
                rows[name] = query()
        except Exception:
            pass  # Do not expose exceptions or raw system data through either UI.
    jobs = {"network": None, "auto": autoconnect, "firewall": firewall_status,
            "maintenance": maintenance,
            "claude": lambda: application("Claude", claude_settings, "Claude Code"),
            "chatgpt": lambda: application("ChatGPT", codex_settings, "Codex")}
    end = time.monotonic() + 5.1
    workers = [threading.Thread(target=load, args=job, daemon=True) for job in jobs.items()]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(max(0, end-time.monotonic()))
    return rows.copy()


def desktop(rows):
    import ipaddress
    details = {"dns": [], "entry": None, "blocks": None, "code": None}
    try:
        addresses = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", command("/usr/sbin/scutil", "--dns") or "")
        details["dns"] = list(dict.fromkeys(str(ipaddress.ip_address(a.split("%", 1)[0])) for a in addresses))[:16]
    except (ValueError, OSError):
        pass
    try:
        if rows['vpn']['state'] == "ok" and rows['node']['state'] == "ok":
            spec = importlib.util.spec_from_file_location("entry", ROOT / "entry.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            details["entry"] = mod.entry_ip()
    except Exception:
        pass
    try:
        if rows["firewall"]["state"] == "ok":
            groups = json.loads((STATE/"required.json").read_bytes())
            details["blocks"] = sum(1 for rs in groups.values() for r in rs
                if "/Claude.app" in r["path"] and r.get("isEndpointAddrRegex") and r.get("action")==0
                and "sentry" in r.get("endpointAddr","") and "datadog" in r.get("endpointAddr",""))
        env = json.loads((HOME/".claude/settings.json").read_bytes()).get("env", {})
        details["code"] = all(env.get(k)==v for k,v in {
            "DISABLE_TELEMETRY":"1","DISABLE_ERROR_REPORTING":"1",
            "CLAUDE_CODE_ENABLE_TELEMETRY":"0","OTEL_SDK_DISABLED":"true"}.items())
    except Exception:
        pass
    return {"rows": rows, "facts": details}


if __name__ == "__main__":
    import sys
    current = snapshot()
    print(json.dumps(desktop(current) if sys.argv[1:]==["--desktop"] else current, ensure_ascii=False, separators=(",", ":")))
