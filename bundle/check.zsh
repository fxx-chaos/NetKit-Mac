#!/bin/zsh -f
emulate -L zsh
setopt pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY no_proxy
show_address=0
if [[ "${1:-}" == --addresses ]]; then show_address=1; shift; fi
failcheck() { print -r -- "$1"; exit 1; }
scriptroot="${0:A:h}"
if [[ "$#" -eq 0 ]]; then
  /usr/bin/python3 -IB "$scriptroot/exitpin.py" --ready || failcheck '缺少有效的出口基准，请在工具与维护中先确认出口。'
elif [[ "$#" -ne 1 || "$1" != --establish ]]; then
  failcheck '参数无效。'
fi
tunnel_info() {
  local details dev pids ident actual
  details="$(scutil --nc status 'Apps Connect')" || return 1
  [[ "$details" = Connected$'\n'* && "$details" = *'IsPrimaryInterface : 1'* ]] || return 1
  dev="$(print -r -- "$details" | awk '/InterfaceName : utun[0-9]+$/ {print $3;exit}')"
  [[ "$dev" = utun<-> ]] || return 1
  actual="$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')"
  [[ "$actual" = "$dev" ]] || return 1
  pids="$(lsof -nP -i4TCP:9890 -sTCP:LISTEN -t 2>/dev/null)"
  [[ "$pids" = <-> ]] || return 1
  ident="$(codesign -dv "$pids" 2>&1)" || return 1
  [[ "$ident" = *'Identifier=uk.skynet.ios.pt'$'\n'* && "$ident" = *'TeamIdentifier=U5P6T9K4A7'* ]] || return 1
  [[ "$(lsof -nP -i4TCP:9790 -sTCP:LISTEN -t 2>/dev/null)" = "$pids" ]] || return 1
  print -r -- "$dev $pids"
}
check_routes() {
  local v6dns dnsout
  v6dns="$(route -n get -inet6 2606:4700:4700::1111 2>/dev/null | awk '/interface:/ {print $2}')"
  [[ -z "$v6dns" || "$v6dns" = "$device" ]] || failcheck 'IPv6 可能走其他接口。请检查 VPN 的 IPv6 支持。'
  [[ -n "$v6dns" ]] && failcheck '当前有 IPv6 路由，本工具仅验证 IPv4 出口。'
  dnsout="$(scutil --dns | awk '/resolver #1$/ {readblock=1;next} /resolver #/ {exit} readblock && /if_index/ {print $NF}')"
  [[ "$dnsout" = "($device)" ]] || failcheck '首选 DNS 解析器没有绑定到当前 VPN。'
  scutil --dns | awk -v dev="($device)" '
  function verify() {if (ns && iface != dev) bad=1; if(ns) count++; ns=0; iface=""}
  /^DNS configuration .*scoped/ {exit}
  /^resolver #/ {verify()}
  /nameserver\[/ {ns=1}
  /if_index/ {iface=$NF}
  END {verify(); exit (bad || !count)}' || failcheck '发现其他非限定 DNS 解析器，无法确认 DNS 路径。'
  scutil --dns | awk '/nameserver\[/ {seen[$3]=1; if ($3!="1.1.1.1" && $3!="8.8.8.8") bad=1} END {exit(bad || !seen["1.1.1.1"] || !seen["8.8.8.8"])}' || failcheck '系统 DNS 有其他地址。若刚重连，请稍等几秒后重试。'
  if scutil --proxy | grep -Eq '(HTTP|HTTPS|SOCKS|ProxyAutoConfig|ProxyAutoDiscovery)Enable : 1'; then
    failcheck '检测到额外的系统代理。请先核对代理设置，当前测试无法代表应用路径。'
  fi
}
autoconnect="$(scutil --nc show 'Apps Connect' | awk '/OnDemandEnabled : TRUE/ {on=1} /Action :/ {action=$3} /InterfaceTypeMatch : WiFi/ && action=="Connect" {wifi=1} END {print on && wifi ? "on":"off"}')"
[[ "$autoconnect" = on ]] || failcheck 'Apps Connect 的 Wi-Fi 自动连接尚未启用。'
snapshot="$(tunnel_info)" || failcheck '未确认 Apps Connect 正在接管默认路由并监听本机 9890 端口。请检查 VPN 是否已连接、代理端口是否变更。'
device="${snapshot%% *}"
node_check() {
  local note
  note="$(/usr/bin/python3 -I -B "$scriptroot/firewall.py" --vpn 2>/dev/null)" || failcheck "${note:-未能确认指定节点或 DNS 接管。}"
}
# No external probes before both the user-supplied baseline and live filter pass.
firewall_status="$(/usr/bin/python3 -I -B "$scriptroot/firewall.py" 2>/dev/null)" || failcheck "${firewall_status:-未能核实防火墙，暂不启动应用。}"
node_check
check_routes
for domain in claude.ai api.anthropic.com sso.claude.com chatgpt.com api.openai.com auth.openai.com; do
  addrs="$(dscacheutil -q host -a name "$domain" | awk '/^ipv6_address:|^ip_address:/ {print $2}')"
  [[ -n "$addrs" ]] || failcheck "无法解析 $domain。"
  v4found=0
  for addr in ${(f)addrs}; do
    if [[ "$addr" = *:* ]]; then
      v6result="$(route -n get -inet6 "$addr" 2>&1)"
      [[ "$v6result" = *'not in table'* ]] || failcheck "$domain 存在 IPv6 路径，无法确认其出口。"
      continue
    fi
    [[ "$addr" = 198.18.<0-255>.<0-255> ]] || failcheck "$domain 未返回 Apps Connect 虚拟地址，暂停启动。"
    v4found=1
    [[ "$(route -n get "$addr" 2>/dev/null | awk '/interface:/ {print $2}')" = "$device" ]] || failcheck "$domain 的系统路由没有指向 VPN。"
  done
  [[ "$v4found" = 1 ]] || failcheck "$domain 无可用 IPv4 路径。"
done
# Only Cloudflare is contacted over HTTPS. Do not save addresses or cookies.
probe() {
  local result region address
  result="$(curl -q -4 -fsS --connect-timeout 4 --max-time 7 --max-filesize 8192 "$@" 2>/dev/null)" || return 1
  region="$(print -r -- "$result" | awk -F= '/^loc=/ {print $2}')"
  address="$(print -r -- "$result" | awk -F= '/^ip=/ {print $2}')"
  [[ "$region" = [A-Z][A-Z] && "$address" = <->.<->.<->.<-> ]] || return 1
  print -r -- "$region $address"
}
first="$(probe --proxy http://127.0.0.1:9890 https://speed.cloudflare.com/cdn-cgi/trace)" || first="$(probe --proxy http://127.0.0.1:9890 https://cloudflare.com/cdn-cgi/trace)" || failcheck '无法通过当前 VPN 获取 Cloudflare 测试结果。'
second="$(probe --proxy http://127.0.0.1:9890 https://one.one.one.one/cdn-cgi/trace)" || failcheck '无法通过本机代理完成 HTTPS 测试。'
[[ "$first" = "$second" ]] || failcheck '两次测试的出口不同，可能存在分流或网络切换。'
[[ "${first%% *}" = TW ]] || failcheck "当前测试地区为 ${first%% *}，与本机首次检查记录的 TW 不同。"
[[ "$(tunnel_info)" = "$snapshot" ]] || failcheck '检查期间 VPN 已切换，请重新检查。'
check_routes
node_check
firewall_status="$(/usr/bin/python3 -I -B "${0:A:h}/firewall.py" 2>/dev/null)" || failcheck "${firewall_status:-未能核实防火墙，暂不启动应用。}"
if ((show_address)); then
  print -r -- "@address=${first#* }"
  print -r -- "@region=${first%% *}"
fi
if [[ "${1:-}" = --establish && "$#" -eq 1 ]]; then
   third="$(probe --proxy http://127.0.0.1:9890 https://chatgpt.com/cdn-cgi/trace)" || failcheck '无法核对 ChatGPT 的出口。'
   fourth="$(probe --proxy http://127.0.0.1:9890 https://claude.ai/cdn-cgi/trace)" || failcheck '无法核对 Claude 的出口。'
   [[ "$first" = "$third" && "$third" = "$fourth" && "$(tunnel_info)" = "$snapshot" ]] || failcheck '出口尚未稳定，未保存新基准。'
   node_check
   print -r -- "$first" | /usr/bin/python3 -I -B "$scriptroot/exitpin.py" --new || failcheck '无法写入出口校验值。'
fi
print -r -- "$first" | /usr/bin/python3 -I -B "$scriptroot/exitpin.py" || failcheck '公网 IP 与保存的台湾出口不一致，或本机校验值缺失。请核对指定节点，已暂缓启动。'
print -r -- "$firewall_status"
print -r -- "分流模式 · 指定节点 · $device · 本机代理 9890"
print -r -- "6 个域名返回 VPN 虚拟地址，系统 DNS 为 Cloudflare 和 Google。未发现可用公网 IPv6 路由。"
print -r -- "两次代理测试均匹配已保存的台湾公网 IPv4。"
