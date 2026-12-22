# NetKit for Mac

在菜单栏和原生 WidgetKit 桌面小组件上查看 VPN 入口、公网出口、Safari WebRTC、DNS 和 Claude 遥测设置。打开 Claude 或 ChatGPT 前，可以先核对当前网络和应用防火墙规则。

![NetKit 桌面小组件的浅色与深色预览，已隐藏所有地址、地区和节点名](./docs/widget-private.png)

[单独查看预览图](./docs/widget-private.png) · 预览由模拟状态生成，不读取本机网络。

NetKit 针对 **Apps Connect 分流模式、台湾 IPv4 出口和 LuLu** 开发。可以先编译并查看本机状态。完整检查需要与下文匹配的本地配置。仓库不含订阅、节点凭据、防火墙规则导出、地址库或签名证书。

## 快速开始

需要 Apple Silicon Mac、macOS 14 或更新版本，以及提供 Swift 编译器和 Python 3 的 Xcode Command Line Tools。构建脚本使用系统自带的 zsh。从仓库的 **Code** 菜单克隆或下载项目，进入项目根目录后执行以下命令。

```sh
NETKIT_NODE='替换为 Apps Connect 中的完整节点名' /bin/zsh -f build.zsh
build/NetKit.app/Contents/MacOS/NetKit --status
```

1. 把 `build/NetKit.app` 移到“应用程序”，打开后点击菜单栏盾牌。默认节点名为“示例节点”，修改目标时需重新构建。
2. 在桌面上右键选择“编辑小组件”，搜索 NetKit，添加中号组件。保持菜单栏应用运行。系统决定 WidgetKit 刷新时间，主窗口和可选的悬浮卡片更新更频繁。
3. 缺少检查条件时会显示待核对。若要启用出口测试和检查后启动，请先完成下方的[本机配置](#本机配置)。

构建使用本机临时签名，未做公证。应用通过本机回环端口 `48477` 向小组件提供加密快照。每次构建都会生成新的通信密钥，请一起更新宿主和内嵌扩展，不要分发本机构建目录。

## 读懂卡片

| 项目 | 读数来源与含义 |
| --- | --- |
| 节点入口 | 核对本机 VPN 进程的连接和用户提供的入口地址。缺少可靠匹配时留空。 |
| 公网出口 | 外部 HTTPS 测试服务看到的代理地址。入口和出口可能位于不同地区。 |
| WebRTC | 比较 Safari 测试页的公网候选地址与本次网页及代理出口。无候选地址时无法确认。 |
| 系统 DNS | macOS 报告的解析器地址。全球任播地址可以在多个地区提供服务。 |
| Safari DNS | BrowserLeaks 本次观察到的递归解析器。卡片列出首个地址和其余数量，打开详情可查看列表。 |
| Claude 遥测 | 分别显示 LuLu 中部分桌面遥测域名的限制和 Claude Code 的本地配置。无法据此确认服务端日志或全部遥测都已关闭。 |

在“专项检测 → Safari 实测”发起新测试。首次可能需要授权 NetKit 控制 Safari。手动实测期间请保留新开的两个 BrowserLeaks 窗口。WebRTC 和 DNS 分别判断，单页超时不影响另一页已稳定的结果。样本在 31 分 40 秒后过期，网络变化或关键检查失败也会让结果失效。**等待核对不等于发现泄露**，一次检测通过也只代表当时的观测。

### 可选的自动复测

在“专项检测”中打开“每 25 分钟自动复测”。新安装默认关闭。助手运行时，网络检查通过后会定期打开 Safari 访问 BrowserLeaks。网站可以看到当次浏览器出口和测试所需的网络信息。

- 自动测试使用独立的窗口和随机页面标记。完成时仅关闭本轮创建、仍只有一个标签且网址和标记均匹配的测试页。手动测试保留窗口。
- 如果没有取得完整读数，助手会在首次尝试约 3 分钟后补测一次。持续失败时恢复 25 分钟间隔。睡眠、断网或前置检查失败会推迟测量。
- 在助手的地址详情里可查看测量进度及下一次计划时间。检测失败、没有候选地址和样本过期会分开提示。系统小组件的实际刷新时间由 macOS 决定。

## 本机配置

### 1. 核对 VPN 与分流

- Apps Connect 以 Wi-Fi 按需连接，TUN 接管默认路由，启用 DNS 接管，关闭公网 IPv6 路径。控制接口为 `127.0.0.1:9790`，混合代理为 `127.0.0.1:9890`。不要向局域网开放这些端口。
- 相关选择组指向构建时指定的同一节点。系统 DNS 为 `1.1.1.1` 和 `8.8.8.8`，六个服务域名应解析到 `198.18.0.0/16`。
- [分流验证](bundle/firewall.py) 中的 `verify_routes` 按顺序检查前 15 条规则，覆盖服务域名、DNS 目标和常用 STUN 端口。[启动检查](bundle/check.zsh) 还会核对隧道、进程签名与代理设置。其他端口、地区或软件版本可能无法通过。

### 2. 核对 LuLu 和虚拟网段保护

先在 LuLu 人工核对应用、子进程、目录和规则顺序。当前策略要求默认拒绝，放行本机代理和虚拟网段的 443 端口。完整签名标识、目录和例外校验见 [validate_baseline](bundle/firewall.py)。以下命令不会创建或修改 LuLu 规则。

```sh
python3 -IB tools/baseline.py                   # 只读核查
python3 -IB tools/baseline.py --save-reviewed   # 人工审核后输入 SAVE，首次保存
```

独立的[虚拟网段保护](guard/README.md)仅在启用完整检查时需要。请先阅读安装、验证和卸载说明。该模块需要管理员授权，影响整台 Mac 的 `198.18.0.0/16` 路由和 PF 规则。仅构建或启动 NetKit 不会安装它。

### 3. 建立出口基准

确认当前网络可信后，在“工具与维护 → 出口校验值 → 重新确认”核对 Cloudflare、ChatGPT 和 Claude 的四个 HTTPS 测试结果。首次确认要求同一台湾公网 IPv4。本机保存随机盐和摘要。以后出现差异时先查明原因，再决定是否更新基准。

本机状态目录为 `~/Library/Application Support/org.netkitmac.monitor/`。其中 `required.json` 是规则基准，`exit-reference.json` 是出口校验值。请勿上传这些文件。

<details>
<summary>可选的入口映射与离线地区库</summary>

在状态目录中创建仅本人可写的 `verified-entry` 文件，按以下格式填写已独立核实的节点主机名和公网 IPv4，保留末尾换行。示例地址不会通过校验。NetKit 不修改系统 hosts，也不会用出口推断入口。

```yaml
hosts:
  'edge.example.org': 192.0.2.1
```

如有权使用兼容的 MMDB v2 国家或地区库（IPv6 树、24 位记录），构建时可指定本地文件。没有离线库时仍能显示已知任播地址和检测页返回的地区，其余显示未知。

```sh
NETKIT_MMDB='/绝对路径/Country.mmdb' NETKIT_NODE='目标节点名' /bin/zsh -f build.zsh
```

</details>

## 命令行

```sh
NETKIT=/Applications/NetKit.app/Contents/MacOS/NetKit
"$NETKIT" --status --json    # 本机快照，不发起公网测试
"$NETKIT" --widget-status    # 查询正在运行的助手，不输出完整 IP
"$NETKIT" --check            # 核对配置与公网出口
"$NETKIT" --observe          # 检查后观察 30 秒连接
"$NETKIT" --safari           # 发起独立的 Safari 测试
"$NETKIT" --open claude      # 检查通过后启动或切换到 Claude
"$NETKIT" --open chatgpt     # 检查通过后启动或切换到 ChatGPT
```

需要更新桌面上的浏览器读数时，请从正在运行的助手发起 Safari 实测。命令行的独立测试仅返回本次结果。

### 比较候选节点出口

[单次比较工具](tools/probe_node.py) 在当前主节点内建立第二层代理，前后复核主出口。它不会切换 Apps Connect 的节点、修改原配置或接管系统 DNS。**该测试无法证明本机可直接连接候选入口，也无法验证绕行路径。**

需要普通用户权限、可用的系统 Ruby 与 `sandbox-exec`、自行验证的 mihomo 可执行文件和仅当前用户可读写的 YAML（权限 `600`）。仅接受受支持的 VLESS TCP + TLS/REALITY 字段，候选服务器需为域名，以便通过 Google 与 Cloudflare 加密解析交叉核对。

```sh
python3 -IB tools/probe_node.py --mihomo '/绝对路径/mihomo' \
  --profile '/绝对路径/profile.yaml' --primary '当前节点' --node '候选节点' --run
```

省略 `--run` 只显示帮助。返回码 `0` 表示本次出口相同，`2` 表示不同，`1` 表示无法确认。工具不输出完整 IP。避免将订阅链接、密钥或真实节点信息粘贴到公开 issue 中。

## 测试与隐私边界

```sh
/bin/zsh -f tests.zsh
codesign --verify --deep --strict build/NetKit.app
```

测试使用合成数据，覆盖连接分类、地区标注、浏览器样本有效性、防火墙基准、候选节点校验和模拟断线。不会切换 VPN 或安装系统任务。

- 完成配置后，运行中的助手会定期通过本机代理复核出口。Safari 实测会向 BrowserLeaks 展示当次浏览器网络信息。候选节点比较会将候选主机名交给两家 DNS 服务商解析。
- 分享屏幕前可选择“隐藏地址”，再确认系统小组件已刷新。旧快照可能短暂保留。
- 检查失败时 NetKit 会拒绝经助手启动应用。已有连接、其他启动途径、系统代发请求及未覆盖的协议仍需单独验证。**本项目不提供全机断网保证。**
