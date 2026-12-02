# Antigravity-Gemini-Guard

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-light.svg">
    <img alt="Antigravity-Gemini-Guard — 直接点击原装应用图标，本地代理与全局 VPN 自动切换" src="docs/images/hero-dark.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/FengXiaohub/Antigravity-Gemini-Guard/actions/workflows/tests.yml"><img alt="macOS Verification" src="https://github.com/FengXiaohub/Antigravity-Gemini-Guard/actions/workflows/tests.yml/badge.svg"></a>
  <a href="https://fengxiaohub.github.io/Antigravity-Gemini-Guard/"><img alt="在线说明页" src="https://img.shields.io/badge/文档主页-GitHub_Pages-0969da"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1a7f37"></a>
</p>

面向 macOS 的 **Gemini.app** 与 **Antigravity.app** 后台无感代理守护工具。安装后不在 `~/Applications` 生成任何额外启动图标、不改动官方应用文件或签名、不挂终端窗口。

### 使用前只需了解 3 件事

1. **无感安装**：安装完成后，应用程序文件夹内**仅多出一个 `ProxyBridge` 应用**且已自动配置好，**不会增加**启动代理的 App 和自动更新的 App。
2. **原版直用**：正常使用时，只需直接点击原版的 **Antigravity** 或 **Gemini** 即可。
3. **原生更新**：更新时，直接在原版 App 上点击自动更新即可，**无需单独把代理配置到全局或 TUN 模式**。

> Background macOS proxy guard (user `LaunchAgent` + notarized `ProxyBridge` Network Extension) for unmodified `/Applications/Gemini.app` and `/Applications/Antigravity.app`. Zero wrapper icons in `~/Applications`, automatic HTTP/SOCKS5 & TUN-VPN adaptation, and native in-app auto-updates without switching to global or TUN mode.

---

## 为什么重做为「无感守护模式」

在本机排查过的版本上，Antigravity 用于登录与 Agent 通信的 Go 后台进程 `Contents/Resources/bin/language_server` 以及 Gemini 桌面端部分内置连接不会完整跟随 macOS 系统代理。早期用额外启动器注入环境变量的做法有两个明显短板：

1. 用户目录多出辅助图标，一旦从 Dock、Spotlight 或官方自更新后直接拉起原版程序，代理环境就会失效；
2. 仅覆盖单次手动启动的 Antigravity，无法同时兼顾官方 `Gemini.app`。

改版后的 **Antigravity-Gemini-Guard** 将代理接管下沉到后台守护进程与已公证的系统网络扩展：

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-light.svg">
    <img alt="改版前后对比与进程级透明分流架构图" src="docs/images/architecture-dark.svg" width="100%">
  </picture>
</p>

### 核心机制

- **原装直启、用户目录零多余图标**：默认安装会自动清理旧版 `Antigravity 代理启动.app` 与 `agy update.app`，并将运行脚本自包含安装到 `~/Library/Application Support/AntigravityHelper/guard`，**安装完成后可直接删除下载解压的文件夹**。
- **按进程分流，强制保留本地回环直连**：通过已签名公证的开源网络扩展 [ProxyBridge](https://github.com/InterceptSuite/ProxyBridge)（Apple Developer Team ID：`L4HJT32Z59`）仅匹配 `Gemini.app` 与 `Antigravity.app` 相关进程，同时固定设置 `includeLocalhost: false`、`dnsEnabled: false`、`sendDomain: false`，确保 `127.0.0.1` / `::1` 本地 LSP、UI 回调与本地开发端口全部直连。
- **三级代理探测 + HTTP / SOCKS5 协议自适应**：
  1. **Tier 1 自定义代理**：优先读取 `~/Library/Application Support/AntigravityHelper/proxy.txt`（仅允许本机回环地址，支持可选本地代理账号密码）；
  2. **Tier 2 动态系统代理**：实时解析 `scutil --proxy`，兼容每次重启更换随机端口的代理软件；
  3. **Tier 3 常见端口自动嗅探**：即使关闭系统代理，也能自动探测 Clash / Mihomo（`7890` / `7891` / `7897`）、Surge（`6152` / `6153`）、V2Ray / Xray（`10808` / `10809` / `1087`）、Sing-box / Nekoray（`2080`）、Shadowsocks（`1080` / `1086`）、v2rayA（`20171`）等本地监听端口并经 `generate_204` 验活。
  - HTTP 代理固定下发 `TCP` 规则（避免 UDP / QUIC 流量误送入 HTTP 代理引起断流），SOCKS5 代理自动启用 `BOTH`；系统休眠唤醒后立即复检，单次瞬时抖动不误断流。
- **关闭代理或切全局 VPN 自动退让**：当本地代理关闭，或检测到系统默认路由位于 `utun*` / `ppp*` / `ipsec*` 全局网卡型 VPN（如 LetsVPN、Astrill、WireGuard、Surge Enhanced Mode）且直连可达时，立即停止转发规则，不抢占 VPN 路由；若用户手动打开 `ProxyBridge` 图形界面，后台守护也会自动暂停礼让。
- **自动修复 `proxybypassdomains` 粘连**：自动拆开 macOS 网络设置中因逗号、分号或换行粘连失效的绕过条目，补齐 `localhost`、`127.0.0.1`、`127.*`、`::1`、`*.local`、`169.254/16`，同时原样保留用户已有的企业或内网域名（绝不写入日志）。

---

## 三步安装与卸载（无需敲终端命令）

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/setup-guide-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/setup-guide-light.svg">
    <img alt="macOS 三步安装与网络扩展开启示意图" src="docs/images/setup-guide-dark.svg" width="100%">
  </picture>
</p>

### 前置条件

- 已从官方渠道安装 `/Applications/Gemini.app` 或 `/Applications/Antigravity.app`（装一个或两个均可）。
- macOS 系统自带 `/usr/bin/python3`、`codesign`、`osacompile`、`systemextensionsctl` 可用。

### 一键安装

1. 在本仓库页面点击右上角 **Code → Download ZIP** 下载并解压（或 `git clone`）。
2. 在访达双击根目录的 **`Install.command`**（终端用户也可执行 `./install.sh`）。
   - 若因浏览器下载附加的隔离属性触发 macOS 拦截提示，右键 `Install.command` 选择 **打开**，或在「系统设置 → 隐私与安全性」点击 **仍要打开**。
3. **首次启用扩展**：若本机尚未安装 `ProxyBridge.app`，安装器会从官方 HTTPS 地址下载 `.pkg`，在校验 `L4HJT32Z59` 开发者签名与系统公证后提示输入一次管理员密码完成安装；随后前往 **系统设置 → 通用 → 登录项与扩展 → 网络扩展**，将 **`ProxyBridge`** 开关打开即可。
4. 安装完成后，解压出来的仓库文件夹可以直接删除。

> **实用小贴士**：
> - 系统「登录项」中如果看到 `GeminiAppLauncher`，那是官方 Gemini 自己的开机自启项，不需要开机自动打开 Gemini 的用户可以放心关掉，不影响本守护运行。
> - 在路由器或 macOS 网络设置中将本机设为「使用 DHCP（手动设定固定局域网 IP）」不会影响本工具（本地代理与守护均走 `127.0.0.1` 回环接口）。

### 一键卸载

- 如果还留着解压目录：直接双击 **`Uninstall.command`**（或运行 `./uninstall.sh`）。
- 如果已经删掉了解压目录：在终端粘贴运行下面一行命令即可干净停用并移除守护：

```sh
/usr/bin/python3 -B "$HOME/Library/Application Support/AntigravityHelper/guard/guard/proxy_guard.py" uninstall --remove-helpers
```

卸载不会改动 `/Applications/Gemini.app`、`/Applications/Antigravity.app` 或 `~/.gemini` 会话数据。若希望连同自定义代理配置 `proxy.txt` 与历史更新备份一并清空，在命令末尾加上 `--remove-state` 即可。

---

## 日常使用与客户端更新说明

### 1. 原装未修改客户端（零操作）

直接在 **Gemini** 或 **Antigravity** 设置里保留官方「自动更新」勾选即可。官方后台下载、替换重启后，Proxy Guard 会继续按进程自动接管代理流量。

### 2. 打过静态中文汉化补丁的 Antigravity（退出时轻提示升级）

给 `/Applications/Antigravity.app` 打静态汉化补丁会改变原包签名，导致官方内置自更新无法直接落盘。为避免像旧方案那样单独保留一个更新图标，新版将安全升级整合进了后台守护：

- **编码期间零打扰**：Antigravity 正在运行时绝不弹窗；
- **退出时按需轻提示**：仅当检测到当前应用为非 Google 官方签名、官方缓存中已下载好通过 **Google Team ID `EQHXZ8M8AV`** 签名与 Apple 公证校验的新版本、且你主动按 `Cmd + Q` 退出 Antigravity 时，才会弹出一次原生确认框；
- 选择 **「立即安全升级」** 会整包替换为最新官方原版并保留上一版备份（升级后如需中文界面重新打一次汉化即可）；选择 **「跳过此版本」** 则该版本号不再重复提醒。
- 如仍习惯保留独立的 `agy update.app` 图标，可在安装时运行 `./install.sh --with-updater`。

### 常用命令行管理（可选）

日常使用不需要敲命令；排查网络或配置带认证的本地代理端口时可调用内置 CLI：

```sh
GUARD="$HOME/Library/Application Support/AntigravityHelper/guard/guard/proxy_guard.py"

# 查看守护实时状态、当前命中的代理端口与系统扩展状态
/usr/bin/python3 -B "$GUARD" status

# 固定指定本机代理端口或带本地账密的 SOCKS5/HTTP 代理（仅允许 127.0.0.1 / ::1）
/usr/bin/python3 -B "$GUARD" set-proxy 7897
/usr/bin/python3 -B "$GUARD" set-proxy 'socks5://user:pass@127.0.0.1:10808'

# 清除固定代理，恢复自动探测系统代理与常见端口
/usr/bin/python3 -B "$GUARD" set-proxy --clear

# 手动触发汉化版安全更新检查 / 一键回滚到上一版备份
/usr/bin/python3 -B "$GUARD" update
/usr/bin/python3 -B "$GUARD" rollback
```

---

## 已知上游限制：`Gemini.app` 内置 CodeMode 黑灰屏说明

经本机抓包、二进制核查与独立 WebView 复现确认：

- 安装本工具并修复 `proxybypassdomains` 后，`Gemini.app` 主窗口对话、内置 `agy` 进程及 `WebKit.Networking` 均可正常走代理访问 Google 服务与本地回环。
- 但官方 **`Gemini.app v1.150.3.1601`（内置 `agy 1.5.5`）** 点击右上角切换到内置 Antigravity（CodeMode）时若出现 `#1e1e1e` 深灰空白页，原因是**官方客户端与内置服务端之间的本地握手参数不匹配**：`Gemini.app` 加载本地 `http://127.0.0.1:<port>` 时只附带了 `X-Codeium-UI-Token` 请求头，未在 URL Hash 传入 `#t=<bootstrapToken>`；而 `agy` 服务端对 `GET /` 清空了 `window.__APP_CONFIG__.csrfToken` 并将 `agy_ui_session` Cookie 标记为 `HttpOnly`，导致前端因 `Error("Missing LS CSRF token cookie")` 中断渲染。
- 本项目严守**不修改、不注入任何官方客户端二进制**的边界，不做字节补丁。在 Google 官方更新修复该握手问题前，需要使用完整 IDE 与 Agent 功能时请直接点击 **`/Applications/Antigravity.app`** 原版图标。

---

## 目录说明、隐私与安全边界

| 路径 | 用途 |
|---|---|
| `~/Library/LaunchAgents/io.github.fengxiaohub.antigravity-proxy-guard.plist` | 当前用户的登录自启守护配置（无需 root 常驻） |
| `~/Library/Application Support/AntigravityHelper/guard/` | 自包含守护与安全更新运行时（支持删源码目录独立运行） |
| `~/Library/Application Support/AntigravityHelper/guard-status.json` | 当前运行状态快照（代理凭据与私密域名均已脱敏） |
| `~/Library/Application Support/AntigravityHelper/proxy.txt` | 可选自定义本机代理文件（`0600` 权限，拒绝软链接） |
| `/Applications/ProxyBridge.app` | 经 Apple 公证的开源透明代理系统扩展宿主（Team ID `L4HJT32Z59`） |

- **零账号与会话读取**：不读取、不上传 Google 账号凭据、OAuth Token、浏览器 Cookie 或 `~/.gemini` 数据。
- **代理密码不落临时文件、不进进程参数**：发往 `ProxyBridge --cli` 的配置全程走内存 `stdin` 管道；`curl` 连通性探测若含本地代理账密亦通过 `-K -` 标准输入传递，`ps` 进程列表不可见；状态文件与日志统一脱敏为 `***@127.0.0.1:port`。
- **不记录私有内网域名**：修复 `proxybypassdomains` 时只统计服务名与条目数量，绝不在日志或状态中输出用户的公司内网或私有域名。
- **安装源与包签名强校验**：`ProxyBridge` 仅允许从官方 HTTPS 白名单（`download.interceptsuite.com` / `github.com`）下载并强制验证开发者 Team ID `L4HJT32Z59`；Antigravity 更新包强制验证 Google Team ID `EQHXZ8M8AV`、SHA-512 与 Apple 公证票据。

---

## 仓库结构与本地测试

```text
Install.command / install.sh / installer.py     原子安装、自包含运行时部署与旧图标清理
Uninstall.command / uninstall.sh                一键停用守护并清理辅助组件
common/helper_state.py                          私有状态目录锁、权限校验与原子写入
common/proxy_discovery.py                       三级代理发现、TUN 路由识别与绕过列表修复
guard/proxy_guard.py                            LaunchAgent 监督循环、ProxyBridge 管道与 CLI
updater/                                        安全更新/回滚引擎与可选弹窗脚本
docs/                                           GitHub Pages 说明页与深浅双色 SVG 参考图
tests/                                          离线隔离单元测试（Python 3.9 标准库，零外部依赖）
```

在不联网、不改动宿主机配置的前提下运行全套语法、编译与单元测试：

```sh
/bin/sh -n install.sh Install.command uninstall.sh Uninstall.command launcher/launch updater/install.sh
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -B -m unittest discover -s tests -v
osacompile -o /tmp/helper.scpt updater/helper.applescript
```

本项目为非官方本地网络辅助工具，与 Google 无关联。遵循 [MIT License](LICENSE) 开源。
