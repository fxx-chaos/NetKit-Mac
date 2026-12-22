"""Safari-only BrowserLeaks checks. Called after the app's full network check."""
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("safari-test.applescript")
REFERENCE = Path.home() / "Library/Application Support/org.netkitmac.monitor/exit-reference.json"
NODE = (Path(__file__).with_name("expected-node.txt").read_text(encoding="utf-8")
    if Path(__file__).with_name("expected-node.txt").is_file() else "示例节点")
EMPTY = {"", "-", "—", "–", "N/A"}
INCOMPLETE = {s.casefold() for s in EMPTY} | {"unknown", "pending", "loading", "loading...", "loading…"}
PROVIDERS = {"cloudflare", "cloudflare, inc.", "google", "google llc", "google inc."}
NO_LEAK = re.compile(r"[✔✓\s]*No Leak", re.I)


class Stopped(Exception):
    """Only use fixed strings for diagnostics. Never print page content."""


class WindowUnavailable(Stopped):
    """Never close or read a window again once its identity is uncertain."""


def result(state, headline, detail):
    return {"state": state, "headline": headline, "detail": detail}


def reference():
    try:
        if REFERENCE.is_symlink() or REFERENCE.stat().st_size > 4096:
            raise ValueError
        ref = json.loads(REFERENCE.read_bytes())
        if not re.fullmatch("[a-f0-9]{48}", ref["salt"]) or not re.fullmatch("[a-f0-9]{64}", ref["digest"]):
            raise ValueError
        return ref
    except (OSError, ValueError, KeyError, TypeError):
        raise Stopped("无法读取台湾出口校验值。请先核对已保存的出口。")


def vpn_data(name):
    conn = http.client.HTTPConnection("127.0.0.1", 9790, timeout=2)
    try:
        conn.request("GET", "/" + name)
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError
        return json.loads(response.read(4 * 1024 * 1024))
    finally:
        conn.close()


def check_vpn():
    try:
        config = vpn_data("configs")
        groups = vpn_data("proxies")["proxies"]
        chosen = [g["now"] for g in groups.values() if g.get("type") == "Selector" and NODE in g.get("all", [])]
        if (config["mode"] == "rule" and config["tun"]["enable"] and "any:53" in config["tun"]["dns-hijack"]
                and len(chosen) >= 2 and set(chosen) == {NODE} and groups["GLOBAL"]["now"] == NODE):
            return
    except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
        pass
    raise Stopped("未能持续确认分流模式、指定节点和 DNS 接管。本次结果无效。")


def safari(action, page, deadline, window=None, marker=None):
    if action not in ("start", "read", "finish") or page not in ("dns", "rtc"):
        raise Stopped("Safari 参数无效。")
    if action == "finish" and marker is None:
        raise Stopped("仅允许清理本次自动测试页。")
    if marker is not None and not re.fullmatch("[0-9a-f]{32}", marker):
        raise Stopped("测试标记无效。")
    operation = action if marker is None else action + "-auto"
    cmd = ["/usr/bin/osascript", str(SCRIPT), operation, page]
    if action != "start":
        if not window or not re.fullmatch("[1-9][0-9]{0,9}", window):
            raise WindowUnavailable("无法确认本次测试窗口。")
        cmd.append(window)
    if marker is not None:
        cmd.append(marker)
    timeout = min(30 if action == "start" else 6, deadline - time.monotonic())
    if timeout <= 0:
        raise Stopped("Safari 响应超时。请检查网络并重试。")
    try:
        task = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        if action == "read":
            raise WindowUnavailable("测试页读取超时，请稍后复测。")
        raise Stopped("Safari 未及时响应。请处理 Mac 上的自动化授权提示后重试。")
    if task.returncode:
        if any(code in task.stderr for code in ("-1743", "-1744", "-10004")):
            raise Stopped("请在系统设置的「隐私与安全性」中打开「自动化」，允许本工具控制 Safari 后重试。")
        if "1402" in task.stderr:
            raise WindowUnavailable("未找到新建的独立测试窗口。请检查 Safari 能否正常载入检测页。")
        if any(code in task.stderr for code in ("1401", "-1728", "-1719")):
            raise WindowUnavailable("测试窗口已关闭、切换或跳转。请重试并保留两个原始检测页。")
        raise Stopped("无法读取 Safari 检测页。请确认已允许自动化且网页可以正常加载。")
    output = task.stdout.strip()
    if action == "start" and not re.fullmatch("[1-9][0-9]{0,9}", output):
        raise Stopped("无法确认新建的检测窗口，已停止读取。")
    return output


def field(text, name):
    match = re.search(r"^" + re.escape(name) + r"\t+([^\r\n]+)", text, re.MULTILINE)
    return match.group(1).strip() if match else ""


def address_match(raw, ref):
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    digest = hashlib.sha256((ref["salt"] + "|TW " + str(address)).encode()).hexdigest()
    return address.version == 4 and address.is_global and hmac.compare_digest(digest, ref["digest"])


def inspect_pages(dns, rtc, ref):
    """Return local-only stability key, verdict and whether the sample is complete."""
    ips = (field(dns, "IP Address"), field(rtc, "IPv4 Address"), field(rtc, "Public IP Address"))
    status = field(rtc, "WebRTC Leak Test")
    local, ipv6 = field(rtc, "Local IP Address"), field(rtc, "IPv6 Address")
    found = re.search(r"\bFound\s+([0-9]+)\s+Servers?\b", field(dns, "Test Results"), re.I)
    total = int(found.group(1)) if found else 0
    servers = {}
    for row in dns.splitlines():
        parts = [part.strip() for part in row.split("\t")]
        if len(parts) != 3:
            continue
        try:
            address = ipaddress.ip_address(parts[0])
        except ValueError:
            continue
        servers[address] = (parts[1].casefold(), parts[2].casefold())
    key = (ips, local, ipv6, status, total, frozenset(servers.items()))
    problems, pending = [], []
    for index, value in enumerate(ips):
        match = address_match(value, ref)
        if match is None:
            pending.append("缺少 WebRTC 公网地址" if index == 2 else "缺少网页公网地址")
            continue
        if not match:
            problems.append("WebRTC 出口与保存值不一致" if index == 2 else "Safari 网页出口与保存值不一致")
    if not local or not ipv6 or not status:
        pending.append("WebRTC 结果不完整")
    if local not in EMPTY or ipv6 not in EMPTY:
        problems.append("检测到本地地址或额外 IPv6 路径")
    if status and not NO_LEAK.fullmatch(status):
        pending.append("网页未确认 WebRTC 通过")
    if not total or len(servers) != total:
        pending.append("DNS 样本不足或仍在加载")
    if any(provider not in PROVIDERS or location.split(",")[0].strip() != "taiwan"
           for provider, location in servers.values()):
        problems.append("DNS 结果中有预期之外的地区或服务商")
    if problems or pending:
        detail = "。".join(dict.fromkeys(problems + pending)) + "。请核对两张 Safari 测试页。"
        return key, result("warn", "Safari 测试需核对", detail), not pending
    providers = "、".join(sorted({"Google" if p.startswith("google") else "Cloudflare" for p, _ in servers.values()}))
    detail = ("网页和 WebRTC 公网地址均匹配保存的台湾出口。\n"
              "未显示本机地址或公网 IPv6。\n"
              f"检测到 {total} 个台湾 DNS 地址，来自 {providers}。")
    return key, result("ok", "本次 Safari 实测通过", detail), True


def observed_addresses(key):
    """Only expose literal addresses from a stable sample on explicit request."""
    ips, _, _, _, _, rows = key
    fields = {}
    # Compare the WebRTC candidate to the HTTP address on that same page.
    for name, raw in (("browserIP", ips[1]), ("browserIP", ips[0]), ("webRTC", ips[2])):
        if name in fields or "%" in raw:
            continue
        try:
            fields[name] = str(ipaddress.ip_address(raw))
        except ValueError:
            continue
    addresses = {addr for addr, _ in rows if "%" not in str(addr)}
    if addresses:
        ordered = sorted(addresses, key=lambda addr: (addr.version, int(addr)))
        fields["resolvers"] = [str(addr) for addr in ordered[:128]]
        # Bind the country to its address before sorting. Never use positional
        # matches or keep the raw page, city, or service-provider text.
        countries = {str(addr): place.split(",", 1)[0].strip()
                     for addr, (_, place) in rows}
        fields["resolverCountries"] = {
            ip: countries[ip] for ip in fields["resolvers"]
            if 0 < len(countries.get(ip, "")) <= 60
        }
    return fields


def observed_checks(key, ref):
    """Return independent tri-state results for the two stable test pages."""
    ips, local, ipv6, status, total, rows = key
    dns_http, rtc_http, candidate = (address_match(raw, ref) for raw in ips)
    rtc = None
    if rtc_http is False or candidate is False or re.fullmatch(
            r"[✗✘×❌\s]*(?:WebRTC )?Leak(?: Detected)?", status, re.I):
        rtc = False
    elif local not in EMPTY or ipv6 not in EMPTY:
        for raw in (local, ipv6):
            try:
                ipaddress.ip_address(raw)
            except ValueError:
                continue
            rtc = False
    elif rtc_http and candidate and local and ipv6 and NO_LEAK.fullmatch(status):
        rtc = True

    resolver = None
    if dns_http is False:
        resolver = False
    elif total and len(rows) == total:
        # Check all rows, including any omitted from the capped display list.
        metadata = [(provider, location.split(",")[0].strip()) for _, (provider, location) in rows]
        if any((provider not in INCOMPLETE and provider not in PROVIDERS)
               or (country not in INCOMPLETE and country != "taiwan") for provider, country in metadata):
            resolver = False
        elif dns_http and all(provider in PROVIDERS and country == "taiwan" for provider, country in metadata):
            resolver = True
    return {"rtcOK": rtc, "resolverOK": resolver}


def run(addresses=False, auto=False):
    ref = reference()
    limit = time.monotonic() + 62
    owned, unavailable = {}, {}
    try:
        for page in ("dns", "rtc"):
            check_vpn()
            marker = secrets.token_hex(16) if auto else None
            try:
                win = safari("start", page, limit, None, marker)
            except WindowUnavailable as exc:
                unavailable[page] = str(exc)
                continue
            if any(win == other[0] for other in owned.values()):
                owned.clear()
                raise Stopped("无法确认两个独立的 Safari 测试窗口。")
            owned[page] = (win, marker)
        if not owned:
            raise Stopped(next(iter(unavailable.values())))
        reply = collect(ref, limit, addresses, owned, unavailable)
        if auto and reply["state"] == "warn":
            reply["detail"] = reply["detail"].replace("请核对两张 Safari 测试页。", "可手动复测并查看 Safari 页面。")
        return reply
    finally:
        # Only verified windows from this call may be closed. The script checks
        # ID, one-tab ownership and the exact tagged URL again before closing.
        if auto:
            for page, (win, marker) in reversed(list(owned.items())):
                try:
                    safari("finish", page, time.monotonic() + 4, win, marker)
                except (Stopped, OSError):
                    pass


def collect(ref, limit, addresses, owned, unavailable):
    start = time.monotonic()
    stop = min(limit - 5, start + 36)
    previous = {}
    stable = {"dns": 0, "rtc": 0}
    text = {"dns": "", "rtc": ""}
    while time.monotonic() < stop:
        time.sleep(1.8)
        check_vpn()
        for page, (win, marker) in list(owned.items()):
            try:
                text[page] = safari("read", page, limit, win, marker)
            except WindowUnavailable as exc:
                del owned[page]
                unavailable[page] = str(exc)
                text[page] = ""
                stable[page] = 0
            except Exception:
                # Do not close a window whose check timed out or failed.
                del owned[page]
                raise
        if not owned:
            raise Stopped(next(iter(unavailable.values())))
        key, _, complete = inspect_pages(text["dns"], text["rtc"], ref)
        ips, local, ipv6, status, total, rows = key
        # The DNS page can keep adding resolvers after WebRTC has settled.
        values = {"dns": (ips[0], total, rows), "rtc": (ips[1:], local, ipv6, status)}
        for page in owned:
            stable[page] = stable[page] + 1 if previous.get(page) == values[page] else 1
            previous[page] = values[page]
        if all(stable[p] >= 3 for p in owned) and time.monotonic() - start >= 12:
            if complete:
                break
            if unavailable:
                checks = observed_checks(key, ref)
                names = {"dns": "resolverOK", "rtc": "rtcOK"}
                if all(checks[names[p]] is not None for p in owned):
                    break
    check_vpn()
    if reference() != ref:
        raise Stopped("检测时出口校验值发生变化，请重新检测。")
    for page in text:
        if stable[page] < 3 or time.monotonic() - start < 12:
            text[page] = ""
    key, last, _ = inspect_pages(text["dns"], text["rtc"], ref)
    if unavailable:
        last["detail"] = " ".join(("DNS" if p == "dns" else "WebRTC") + "：" + why
                                   for p, why in unavailable.items()) + " " + last["detail"]
    if addresses:
        last.update(observed_addresses(key))
        last.update(observed_checks(key, ref))
    return last


if __name__ == "__main__":
    try:
        args = sys.argv[1:]
        if args not in ([], ["--addresses"], ["--addresses", "--auto"]):
            raise Stopped("Safari 命令参数无效。")
        reply = run(addresses="--addresses" in args, auto="--auto" in args)
    except Stopped as exc:
        reply = result("error", "Safari 实测未完成", str(exc))
    except Exception:
        reply = result("error", "Safari 实测未完成", "请检查 VPN 和 Safari 检测窗口，再试一次。")
    print(json.dumps(reply, ensure_ascii=False))
