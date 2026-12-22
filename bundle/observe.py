from pathlib import Path
import os,sys,collections,time,http.client,json,threading
def fetch(path):
    con=http.client.HTTPConnection('127.0.0.1',9790,timeout=3)
    try:
        con.request('GET',path)
        reply=con.getresponse()
        if reply.status!=200:raise ValueError()
        return json.loads(reply.read(4*1024*1024))
    finally:con.close()
node = (Path(__file__).with_name("expected-node.txt").read_text(encoding="utf-8")
    if Path(__file__).with_name("expected-node.txt").is_file() else "示例节点")
def mode_ok():
    cfg=fetch('/configs')
    return cfg.get('mode')=='rule' and cfg.get('tun',{}).get('enable') and fetch('/proxies')['proxies']['GLOBAL']['now']==node
def query():
    for _ in range(3):
        try:
            if not mode_ok():return
            fetch('/dns/query?name=check-'+os.urandom(7).hex()+'.example.org&type=A')
        except Exception:return
        time.sleep(.4)
def run():
    if not mode_ok():sys.exit('没有确认指定节点的分流模式，停止。')
    before={x['id']:(x.get('upload',0),x.get('download',0)) for x in fetch('/connections')['connections']}
    counts=collections.Counter()
    seen=set()
    end=time.monotonic()+30
    check=time.monotonic()+2
    task=threading.Thread(target=query,daemon=True)
    task.start()
    while time.monotonic()<end:
        if time.monotonic()>=check:
            if not mode_ok():sys.exit('检测期间节点或模式变化，本轮结果无效。')
            check=time.monotonic()+2
        for row in fetch('/connections')['connections']:
            if row['id'] in seen:continue
            if before.get(row['id'])==(row.get('upload',0),row.get('download',0)):continue
            meta=row['metadata']
            port=str(meta.get('destinationPort'))
            host=meta.get('host') or ''
            if port in ('53','853'):
                name='DNS'
                if port=='853' and meta.get('destinationIP')=='1.1.1.1':name='加密 DNS（Cloudflare）'
                if port=='853' and meta.get('destinationIP')=='8.8.8.8':name='加密 DNS（Google）'
            elif port in ('3478','5349','19302','19305') or host.startswith(('stun.','turn.')):name='可能的 WebRTC 连接'
            else:continue
            path=row.get('chains') or []
            direction=node if path[:1]==[node] else ('直连' if 'DIRECT' in path else '其他或未知路径')
            counts[name,direction]+=1
            seen.add(row['id'])
        time.sleep(.055)
    if not mode_ok():sys.exit('结束时无法确认原节点，本轮结果无效。')
    risk=any(route!=node or kind=='DNS' for kind,route in counts)
    incomplete=not any('DNS' in k for k,_ in counts) or not any('WebRTC' in k for k,_ in counts)
    if risk:print('发现异常连接，请检查分流和 DNS。')
    for (kind,route),num in sorted(counts.items()):
        print('  %s 经%s，%d 条'%(kind,'指定节点' if route == node else route,num))
    if any(route!=node for _,route in counts):
        print('注意，有流量没有确认经指定节点转发，请检查分流模式与节点。')
    if any(kind=='DNS' for kind,_ in counts):print('注意，发现其他 DNS 服务器或未加密 DNS 流量。')
    if not any('DNS' in k for k,_ in counts):print('未抓到新的 DNS 样本，无法判断。')
    if not any('WebRTC' in k for k,_ in counts):print('未抓到新的 WebRTC 样本，无法判断。')
    print('仅统计 Apps Connect 在这段时间内可见的新建或流量增加的连接，包含后台流量。连接可能复用，采样也会漏掉短连接。')
    print('服务商所在地与查询发出的公网地址是两个信息。工具无法检查绕过 VPN 的系统流量或网页实际获取到的 IP。')
    if risk:sys.exit(4)
    if incomplete:sys.exit(3)
try:run()
except KeyboardInterrupt:sys.exit('已取消。')
except Exception:sys.exit('未能持续读取 VPN 状态，本轮结果无效。')