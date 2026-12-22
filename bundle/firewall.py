"""Check the macOS filter, saved rules in matching order, and VPN selectors."""
from pathlib import Path
import json, plistlib, re, subprocess, sys, http.client
folder=Path('/Library/Objective-See/LuLu')
def require(value,message):
    if not value:raise ValueError(message)
def get(o,v):return (o[v.data] if v.data else None) if isinstance(v,plistlib.UID) else v
def pairs(o,v):
    x=get(o,v)
    return {get(o,k):get(o,w) for k,w in zip(x['NS.keys'],x['NS.objects'])}
def os_filter(pl):
    o=pl['$objects']
    flags=[get(o,get(o,cfg['ContentFilter']).get('Enabled')) for cfg in o if isinstance(cfg,dict) and get(o,cfg.get('Name'))=='com.objective-see.lulu.app' and 'ContentFilter' in cfg]
    require(flags==[True],'macOS 未启用 LuLu 内容过滤，或存在多个配置。')
def ordered(pl):
    o=pl['$objects']
    for key,item in pairs(o,pl['$top']['root']).items():
        for uid in pairs(o,item)['rules']['NS.objects']:
            raw=get(o,uid)
            r={k:get(o,v) for k,v in raw.items() if k!='$class'}
            require(key==r['key'],'LuLu 规则所属应用与记录不一致。')
            if r.get('csInfo'):
                cs=pairs(o,r['csInfo'])
                cs['signatureAuthorities']=[get(o,x) for x in cs['signatureAuthorities']['NS.objects']]
                r['csInfo']=cs
            yield r
# Roles are public application signing identifiers. Never ship a machine's
# actual rule UUIDs, signing chains, subscription, or exported LuLu archive.
CHATGPT_IDS = {
    'com.openai.codex', 'com.openai.codex.framework.AlertNotificationService',
    'com.openai.codex.helper', 'com.openai.codex.helper.renderer',
    'com.openai.codex.dock-tile-plugin', 'com.openai.sky.app',
    'browser_crashpad_handler', 'codex', 'codex-code-mode-host', 'node', 'node_repl',
}
CLAUDE_IDS = {
    'com.anthropic.claudefordesktop', 'com.anthropic.claudefordesktop.helper',
    'com.anthropic.claude.ios-sim',
}
CUA_ID = 'com.openai.sky.CUAService'


def validate_baseline(required):
    """Accept only full, narrowly scoped sets. Reject failed imports before audit."""
    error = 'LuLu 基准不完整或规则范围异常，请重新审核主程序、助手和目录规则。'
    require(isinstance(required, dict) and required, error)
    identifiers, directories, uuids = set(), set(), set()
    auxiliary = Path.home() / '.codex'
    skydive = str(auxiliary / 'skydive/Skydive.app/*')
    cua = str(auxiliary / 'computer-use/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService')
    expected_dirs = {'/Applications/ChatGPT.app/*', '/Applications/Claude.app/*', skydive}
    for key, rules in required.items():
        require(isinstance(key, str) and isinstance(rules, list) and len(rules) >= 3, error)
        require(all(isinstance(r, dict) for r in rules), error)
        path = rules[0].get('path')
        require(isinstance(path, str) and '..' not in Path(path).parts, error)
        package = re.fullmatch(r'((?:/Volumes/[^/]+)?/Applications/(ChatGPT|Claude)\.app)/(.+)', path)
        cs = rules[0].get('csInfo')
        if key == path:
            require(not cs and (path == skydive or (package and package[3] == '*')), error)
            directories.add(path)
        else:
            require(isinstance(cs, dict) and cs.get('signatureStatus') == 0 and cs.get('signatureSigner') == 3, error)
            ident, authorities = cs.get('signatureIdentifier'), cs.get('signatureAuthorities')
            require(isinstance(ident, str) and isinstance(authorities, list) and authorities and
                    all(isinstance(v, str) and v for v in authorities) and key == ident + ':' + authorities[0], error)
            if ident == CUA_ID:
                require(path == cua, error)
            else:
                require(package and package[3].startswith('Contents/'), error)
                require(ident in (CLAUDE_IDS if package[2] == 'Claude' else CHATGPT_IDS), error)
                expected_dirs.add(package[1] + '/*')
                if ident in ('com.openai.codex', 'com.anthropic.claudefordesktop'):
                    require(package[3] == 'Contents/MacOS/' + package[2], error)
            require(ident not in identifiers, error)
            identifiers.add(ident)
        endpoints = set()
        for rule in rules:
            uid = rule.get('uuid')
            require(isinstance(uid, str) and re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}', uid)
                    and uid.lower() not in uuids, error)
            uuids.add(uid.lower())
            require(rule.get('path') == path and rule.get('key') == key and rule.get('csInfo') == cs and
                    rule.get('type') == 3 and rule.get('scope') in (0, 1, 2) and
                    not any(rule.get(k) for k in ('expiration', 'pid', 'isDisabled', 'endpointHost')), error)
            shape = tuple(rule.get(k) for k in ('action', 'endpointAddr', 'endpointPort', 'isEndpointAddrRegex'))
            if shape[0] == 0 and shape[3] == 1 and shape[2] in ('*', '443') and isinstance(shape[1], str):
                continue  # additional deny-only regex
            require(shape not in endpoints, error)
            endpoints.add(shape)
        require(endpoints == {(0, '*', '*', 0), (1, '127.0.0.1', '9890', 0), (1, '198.18.0.0/16', '443', 2)}, error)
    require(identifiers == CHATGPT_IDS | CLAUDE_IDS | {CUA_ID} and expected_dirs.issubset(directories), error)


def audit(prefs,entries,required):
    validate_baseline(required)
    require(prefs.get('disabled')==False, 'LuLu 处于停用状态或当前状态无法确认。')
    require(not prefs.get('currentProfile'), '检测到自定义 LuLu 配置文件，无法确认当前规则。')
    require(not any(prefs.get(k) for k in ('useAllowList','blockMode','passiveMode')), 'LuLu 全局模式或额外放行列表发生变化，请先核对。')
    wanted={r['uuid']:r for group in required.values() for r in group}
    found=set()
    denied=set()
    for r in entries:
        if r.get('isDisabled'):continue
        uid=r.get('uuid')
        key=r.get('key')
        if uid not in wanted:
            if key in required:
                prior=(key not in denied and r.get('type')==2 and r.get('action')==1 and r.get('endpointAddr')==r.get('endpointPort')=='*' and not r.get('isEndpointAddrRegex') and not r.get('endpointHost'))
                require(prior,'发现额外的应用规则，请检查 LuLu 中的放行顺序。')
            elif key=='*' or (isinstance(key,str) and key.endswith('/*') and any(g[0]['path'].startswith(key[:-1]) for g in required.values())):
                require(r.get('action')!=1,'发现可能覆盖应用限制的全局或目录放行规则。')
            continue
        ref=wanted[uid]
        fields=('key','scope','action','path','endpointAddr','endpointPort','type','isEndpointAddrRegex')
        require(all(r.get(k)==ref[k] for k in fields) and not r.get('endpointHost') and not r.get('expiration') and not r.get('pid') and uid not in found,'LuLu 的应用规则发生变更。')
        if 'csInfo' in ref:
            require(all((r.get('csInfo') or {}).get(k)==v for k,v in ref['csInfo'].items()),'应用签名规则无法验证。')
        if r.get('action')==0 and r.get('endpointAddr')=='*':denied.add(key)
        found.add(uid)
    require(found==set(wanted) and denied==set(required),'尚未确认全部必要应用规则。')
def verify_routes(rows,target):
    mandatory=[('DomainSuffix',v) for v in ('chatgpt.com','openai.com','oaistatic.com','oaiusercontent.com','claude.ai','claude.com','anthropic.com','claudeusercontent.com','claudeusercontent.ai')]
    mandatory += [('IPCIDR',i+'/32') for i in ('1.1.1.1','8.8.8.8')]
    mandatory += [('DstPort',p) for p in ('3478','5349','19302','19305')]
    require(len(rows)>=len(mandatory) and all((row.get('type'),row.get('payload'))==item and row.get('proxy')==target for row,item in zip(rows,mandatory)),'VPN 尚未载入 AI、DNS 或 WebRTC 分流规则。请检查订阅刷新情况，暂勿启动。')
def selectors():
    def data(name):
        conn=http.client.HTTPConnection('127.0.0.1',9790,timeout=3)
        try:
            conn.request('GET','/'+name)
            res=conn.getresponse()
            require(res.status==200,'未能读取 Apps Connect 本机状态。')
            return json.loads(res.read(4*1024*1024))
        finally:conn.close()
    cfg=data('configs')
    require(cfg.get('mode')=='rule','请在 Apps Connect 切换到分流模式。')
    require(cfg.get('mixed-port')==9890 and cfg.get('tun',{}).get('enable') and 'any:53' in cfg.get('tun',{}).get('dns-hijack',[]) and cfg.get('ipv6') is False,'VPN 模式、DNS 接管、端口或 IPv6 配置已改变。')
    target = (Path(__file__).with_name("expected-node.txt").read_text(encoding="utf-8")
        if Path(__file__).with_name("expected-node.txt").is_file() else "示例节点")
    proxies=data('proxies')['proxies']
    require(proxies.get('GLOBAL',{}).get('now')==target,'预留的全局选择与指定节点不一致，请核对。')
    groups=[p.get('now') for p in proxies.values() if p.get('type')=='Selector' and target in p.get('all',[])]
    require(len(groups)>=2 and all(x==target for x in groups),'请在 Apps Connect 选择「指定节点」并确认没有自动切换。')
    verify_routes(data('rules')['rules'],target)
    for row in data('connections')['connections']:
        meta=row.get('metadata') or {}
        host=(meta.get('host') or '').lower().rstrip('.')
        key_sites=('claude.ai','anthropic.com','claude.com','chatgpt.com','openai.com')
        is_service=any(host==key or host.endswith('.'+key) for key in key_sites)
        port=str(meta.get('destinationPort'))
        if port in ('53','853'):
            require(port=='853' and meta.get('destinationIP') in ('1.1.1.1','8.8.8.8'),'发现未加密或不是预期服务商的 DNS 连接。')
        if port in ('53','853','3478','5349','19302','19305') or is_service:
            require(row.get('chains') and row['chains'][0]==target,'发现 DNS 或目标服务连接没有经过指定节点，暂不启动。')

def guard_health():
    import time
    guard = Path('/Library/Application Support/local.appsconnect.virtualguard/virtual-guard.sh')
    stamp = Path('/var/run/local.appsconnect.virtualguard/status')
    error = '虚拟网段断线保护未就绪，请检查保护任务与 VPN 路由。'
    try:
        for p in (guard, stamp):
            require(p.is_file() and not p.is_symlink() and p.stat().st_uid == 0 and not p.stat().st_mode & 0o022, error)
        require(0 <= time.time() - stamp.stat().st_mtime < 18, error)
        state = stamp.read_text().strip()
        require(re.fullmatch(r'ok (utun[0-9]+|offline)', state), error)
        job = subprocess.check_output(['/bin/launchctl','print','system/local.appsconnect.virtualguard'],text=True,timeout=1)
        require('state = running' in job,error)
        detail = subprocess.check_output(['/bin/sh',str(guard),'--status'],text=True,timeout=1)
        require(detail.startswith('VPN='+state.split()[1]+' '),error)
    except (OSError,subprocess.SubprocessError):
        raise ValueError(error)

def verify():
    exts=subprocess.check_output(['/usr/bin/systemextensionsctl','list'],timeout=6,text=True)
    require(re.search(r'^\*\s+\*\s+VBG97UB4TA\s+com\.objective-see\.lulu\.extension\s+.*\[activated enabled\]',exts,re.M),'LuLu 系统扩展未启用。')
    os_filter(plistlib.loads(Path('/Library/Preferences/com.apple.networkextension.plist').read_bytes()))
    prefs=plistlib.loads((folder/'preferences.plist').read_bytes())
    pl=plistlib.loads((folder/'rules.plist').read_bytes())
    path=Path.home()/'Library/Application Support/org.netkitmac.monitor/required.json'
    require(path.is_file() and not path.is_symlink(),'请先提供本机已审核的 LuLu 规则基准。')
    import os
    info=path.stat()
    require(info.st_uid==os.getuid() and not info.st_mode & 0o022 and info.st_size<=2*1024*1024,'规则基准的权限或大小异常。')
    required=json.loads(path.read_text(encoding='utf-8'))
    audit(prefs,ordered(pl),required)
    guard_health()
    print('LuLu 内容过滤已启用，应用规则已核对。')
if __name__=='__main__':
    try:
        if sys.argv[1:]==['--vpn']:selectors()
        else:verify()
    except Exception as e:
        print(str(e) if isinstance(e,ValueError) and any('\u4e00'<=ch<='\u9fff' for ch in str(e)) else '未能验证 VPN 或 LuLu 配置，暂不启动应用。')
        sys.exit(1)
