# 虚拟网段保护（可选）

此模块适用于使用 Apps Connect 的 Mac。它通过系统级守护任务维护 IPv4 虚拟网段 `198.18.0.0/16` 的路由和 PF 规则。安装后对整台 Mac 生效。仅运行静态预检和离线测试不会安装任务，也不会发起网络请求。

## 安装前

以下命令从项目根目录执行，使用 Python 3 标准库。

```sh
python3 -I -B guard/install.py
python3 -I -B guard/simulate.py
```

第一条只检查脚本语法和生成的 LaunchDaemon 配置。第二条用模拟的路由表、接口与 PF 测试隧道消失、接口变更、规则冲突和清理。它不会中断连接，也不能代替真机测试。

先确认没有其他 VPN、内网或测试环境需要该网段。连接 Apps Connect 后，执行本机只读预检。

```sh
/bin/sh guard/virtual-guard.sh --preflight
```

当前适配要求 VPN 服务名为 `Apps Connect`，扩展标识为 `uk.skynet.ios.pt`，虚拟接口有地址 `198.18.0.1` 并接管默认路由。检测到同名任务、既有部署、冲突路由或不兼容的 PF 环境时请先排查。不要手动清空 PF 或删除其他服务的路由。

## 安装与检查

先审阅项目源码。在普通用户的交互式终端中执行以下命令，输入 `INSTALL` 确认，再按 macOS 的提示完成管理员验证。无需以管理员身份运行 Python。

```sh
python3 -I -B guard/install.py --install
```

任务 `local.appsconnect.virtualguard` 开机自动运行，每 5 秒检查一次隧道。它在 PF 的 `com.apple/*` 下使用独立子规则集，仅拦截虚拟网段绕过该隧道的出站流量。安装器会申请 PF 启用引用，可能使已有的 PF 规则生效。它不重载全局规则，不修改默认路由。

隧道可用时，两条 `/17` 路由通过已核实的接口。接口销毁后，保留的 `/16` 拒绝路由负责兜底。以下命令分别检查路由、任务与最近一次状态。

```sh
/bin/sh guard/virtual-guard.sh --status
launchctl print system/local.appsconnect.virtualguard
cat /var/run/local.appsconnect.virtualguard/status
```

`ok utun…` 表示上次核对通过。`ok offline` 表示上次未找到可用隧道，虚拟网段处于阻断状态。若看到 `degraded`、状态文件缺失或长期未更新，请暂停依赖此保护。单独的 `--status` 只核对路由。

## 卸载

执行以下命令，输入 `UNINSTALL` 确认并完成管理员验证。卸载会停止本项目安装的任务，移除专用路由、子规则和任务文件，并释放自身持有的 PF 引用。验证不了文件归属时会停止操作。

```sh
python3 -I -B guard/install.py --uninstall
```

## 保护范围

此模块不阻止进程通过其他公网 IPv4 地址或 IPv6 直连，也不控制 DNS、WebRTC、代理选择或出口地区。需要按应用限制出站流量时，应另行配置对应的应用防火墙。系统启动、其他网络工具修改路由或 PF、接口复用等情况仍需在目标机器上验证。
