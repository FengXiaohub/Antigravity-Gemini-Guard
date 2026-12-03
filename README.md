# Antigravity-Gemini-Guard

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-light.svg">
    <img alt="Antigravity-Gemini-Guard — 直接点击原装应用图标，本地代理与全局 VPN 自动切换" src="docs/images/hero-dark.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/FengXiaohub/Antigravity-Gemini-Guard/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/FengXiaohub/Antigravity-Gemini-Guard?label=%E6%AD%A3%E5%BC%8F%E7%89%88%E4%B8%8B%E8%BD%BD&color=1a7f37"></a>
  <a href="https://github.com/FengXiaohub/Antigravity-Gemini-Guard/actions/workflows/tests.yml"><img alt="macOS & Windows Verification" src="https://github.com/FengXiaohub/Antigravity-Gemini-Guard/actions/workflows/tests.yml/badge.svg"></a>
  <a href="https://fengxiaohub.github.io/Antigravity-Gemini-Guard/"><img alt="在线说明页" src="https://img.shields.io/badge/文档主页-GitHub_Pages-0969da"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1a7f37"></a>
</p>

面向 **macOS** 与 **Windows 10/11 (x64)** 的 **Gemini** 与 **Antigravity / Antigravity IDE** 后台无感代理守护工具。安装后不在桌面或用户应用程序目录生成多余启动/更新图标、不改动官方应用文件或签名、不挂常驻终端黑框。

### 使用前只需了解 3 件事

1. **无感安装**：安装完成后自动配置好开源透明代理底座 `ProxyBridge`（Windows 会自动清理 `ProxyBridge` 桌面快捷方式），**不会增加**额外代理启动器与自动更新图标，装完即可删掉下载解压文件夹。
2. **原版直用**：正常使用时，只需像平时一样直接点击原版的 **Antigravity** / **Antigravity IDE** 或 **Gemini** 即可。
3. **原生更新**：更新时，直接在原版客户端内自动更新即可，**无需单独把代理切到全局或 TUN 模式**。

> Cross-platform background proxy guard for unmodified official **Gemini** and **Antigravity / Antigravity IDE** on **macOS** (`LaunchAgent` + notarized `ProxyBridge` Network Extension) and **Windows 10/11 x64** (unprivileged Task Scheduler + `ProxyBridgeSvc` Named Pipe IPC). Zero wrapper icons, in-memory credential delivery, automatic HTTP/SOCKS5 & TUN-VPN adaptation, and native in-app auto-updates.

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

### 一键安装（macOS）

1. 前往 [**GitHub Releases**](https://github.com/FengXiaohub/Antigravity-Gemini-Guard/releases/latest) 下载 **`Antigravity-Gemini-Guard-macOS.zip`** 并解压（也可点击右上角 **Code → Download ZIP** 或 `git clone`）。
2. 在访达双击根目录的 **`Install.command`**（终端用户也可执行 `./install.sh`）。
   - 若因浏览器下载附加的隔离属性触发 macOS 拦截提示，右键 `Install.command` 选择 **打开**，或在「系统设置 → 隐私与安全性」点击 **仍要打开**。
3. **首次启用扩展**：若本机尚未安装 `ProxyBridge.app`，安装器会从官方 HTTPS 地址下载 `.pkg`，在校验 `L4HJT32Z59` 开发者签名与系统公证后提示输入一次管理员密码完成安装；随后前往 **系统设置 → 通用 → 登录项与扩展 → 网络扩展**，将 **`ProxyBridge`** 开关打开即可。
4. 安装完成后，解压出来的仓库文件夹可以直接删除。

> **实用小贴士**：
> - 系统「登录项」中如果看到 `GeminiAppLauncher`，那是官方 Gemini 自己的开机自启项，不需要开机自动打开 Gemini 的用户可以放心关掉，不影响本守护运行。
> - 在路由器或 macOS 网络设置中将本机设为「使用 DHCP（手动设定固定局域网 IP）」不会影响本工具（本地代理与守护均走 `127.0.0.1` 回环接口）。

### 一键卸载（macOS）

- 如果还留着解压目录：直接双击 **`Uninstall.command`**（或运行 `./uninstall.sh`）。
- 如果已经删掉了解压目录：在终端粘贴运行下面一行命令即可干净停用并移除守护：

```sh
/usr/bin/python3 -B "$HOME/Library/Application Support/AntigravityHelper/guard/guard/proxy_guard.py" uninstall --remove-helpers
```

卸载不会改动 `/Applications/Gemini.app`、`/Applications/Antigravity.app` 或 `~/.gemini` 会话数据。若希望连同自定义代理配置 `proxy.txt` 与历史更新备份一并清空，在命令末尾加上 `--remove-state` 即可。

---

## Windows 10/11 (x64) 安装与使用

### 支持范围与架构说明

- **支持系统**：Windows 10 / 11 **64 位（x64 / AMD64）**。
- **架构限制**：因上游 `ProxyBridge` 所依赖的 `WinDivert64.sys` 签名内核驱动目前**不支持 Windows ARM64**（如高通骁龙 Copilot+ PC），安装器在 ARM64 设备上会主动拦截并提示。
- **覆盖官方客户端**：官方 `Gemini`（`Gemini.exe` / `GeminiAppLauncher.exe`）、`Antigravity`（`Antigravity.exe`）、`Antigravity IDE`（`Antigravity IDE.exe`）、`Antigravity CLI`（`agy.exe`）及其后台进程 `language_server*.exe`、`agy-desktop-*.exe`、`*_mcp_server.exe`；并可通过 `%LOCALAPPDATA%\AntigravityGeminiGuard\extra-processes.txt` 自行追加进程名或路径规则。
- **核心架构（免管理员常驻、运行期凭据纯内存管道）**：
  - 首次安装仅需**一次 UAC 管理员确认**，提权后在仅管理员可写的目录内二次复核 SHA-256 与 Authenticode 签名（精确校验 `CN=Sourav Kalal` / `O=Sourav Kalal`）再静默安装官方 `ProxyBridge v4.3.0` 与 `ProxyBridgeSvc` 系统服务，同时自动清理桌面 `ProxyBridge.lnk`（保留开始菜单入口）。
  - 日常守护通过 **当前用户普通权限（`LeastPrivilege`）计划任务** 经内置 PSF 签名 `pythonw.exe` 静默运行（无黑框、开机永不弹 UAC、笔记本拔电不停），直接经 `ProxyBridgeSvc` 命名管道 IPC（协议 v6，强校验服务端 PID 防管道劫持）纯内存下发代理与规则，**运行期从不将代理账号密码写入任何磁盘临时文件或进程命令行**（仅当用户主动通过 `proxy.txt` / `set-proxy` 指定自定义代理时保存在当前用户私有目录，带账密建议用 `--stdin` 管道传入）；守护意外退出时服务自动清空规则不残留断网。
  - 自动读取注册表 `HKCU\...\Internet Settings`（支持单地址及 `http=...;https=...;socks=...` 分协议格式），仅在系统代理/PAC 启用且未设置 `<-loopback>` 时规范化 `ProxyOverride`（自动备份原值，卸载时若未被外部修改则自动还原），保留企业内网规则并补齐 `localhost;127.*;127.0.0.1;[::1];<local>`；遇到 `Wintun` / `WireGuard` / `TAP` / `Clash TUN` 等全局 VPN 默认路由且直连可达时自动礼让；打开 `ProxyBridge.exe` GUI 时自动断开礼让，关闭后自动接管。

### 一键安装（Windows）

1. 前往 [**GitHub Releases**](https://github.com/FengXiaohub/Antigravity-Gemini-Guard/releases/latest) 下载 **`Antigravity-Gemini-Guard-Windows-x64.zip`**（内置 PSF 官方签名嵌入式 Python 3.12.10，**电脑无需预装 Python**；也可直接下载本仓库源码 ZIP，安装脚本会在缺少系统 Python 时按 SHA-256 自动拉取 ~11 MB 官方嵌入式运行时）。
2. 解压后双击根目录的 **`Install-Windows.bat`**。
3. 当弹出一次 UAC 管理员确认安装官方 `ProxyBridge`（`ProxyBridgeSvc` + `WinDivert64.sys`）时点击 **是**。
4. 看到完成提示后即可**直接删除下载和解压的文件夹**，平时直接从开始菜单或任务栏打开原版 Gemini / Antigravity 即可。

### 一键卸载与命令行管理（Windows）

- **一键卸载**：双击下载目录中的 **`Uninstall-Windows.bat`**，或直接运行已安装的 `%LOCALAPPDATA%\AntigravityGeminiGuard\Uninstall-Guard.bat`（默认保留 `proxy.txt` 与官方 `ProxyBridge`；如需连同 `ProxyBridge` 一并卸载，在终端加 `--remove-proxybridge`；连同状态清空加 `--remove-state`）。
- **查看实时状态**：双击 `%LOCALAPPDATA%\AntigravityGeminiGuard\Guard-Status.bat`，或在 PowerShell 中调用 CLI：

```powershell
$PY = "$env:LOCALAPPDATA\AntigravityGeminiGuard\python\python.exe"
$GUARD = "$env:LOCALAPPDATA\AntigravityGeminiGuard\guard\guard\win_guard.py"

# 查看计划任务、ProxyBridgeSvc 服务、当前命中的代理与诊断信息
& $PY -B $GUARD status

# 固定指定本机代理端口或带本地账密的 SOCKS5/HTTP 代理（2 秒内自动生效）
& $PY -B $GUARD set-proxy 7897
& $PY -B $GUARD set-proxy "socks5://user:pass@127.0.0.1:10808"

# 清除自定义代理，恢复自动探测注册表与常见本地端口
& $PY -B $GUARD set-proxy --clear
```

### Windows 常见排障与安全提示

- **杀软误报 / 拦截 `WinDivert64.sys`**：`WinDivert64.sys` 虽带有官方 EV 驱动签名，但部分第三方杀软（如 360、火绒等）或企业终端防护可能将其拦截隔离。若 `Guard-Status.bat` 报 `engine_start_failed`，请检查杀软隔离区并将 `C:\Program Files\ProxyBridge\` 加入信任。
- **与其他 WinDivert 工具冲突**：同时运行 GoodbyeDPI、Zapret 或其他加载旧版 `WinDivert` 的工具可能导致抓包失败；请先退出冲突工具再观察 `Guard-Status.bat`。
- **PAC 自动脚本模式**：若系统仅启用了 PAC（`AutoConfigURL`）而关闭了手动代理开关，守护会自动通过常见本地代理端口嗅探 + `generate_204` 验活；如代理软件使用非常见自定义端口，使用 `set-proxy <端口>` 固定即可。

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
Install.command / install.sh / installer.py     macOS 原子安装、自包含运行时部署与旧图标清理
Uninstall.command / uninstall.sh                macOS 一键停用守护并清理辅助组件
Install-Windows.bat / Uninstall-Windows.bat     Windows x64 双击一键安装与卸载入口
windows/win_installer.py / bootstrap.ps1        Windows 自包含部署、签名校验、计划任务与嵌入式 Python 引导
common/helper_state.py                          跨平台私有状态目录、安全锁与原子写入
common/proxy_discovery.py                       跨平台代理模型、三级探测与 macOS 网络适配
common/win_proxy.py                             Windows 注册表代理、ProxyOverride 修复、iphlpapi TUN 检测与 curl 验活
guard/core.py                                   跨平台凭据脱敏、HTTPS 白名单下载校验与原子写入
guard/proxy_guard.py                            macOS LaunchAgent 监督循环与 ProxyBridge stdin 管道
guard/win_ipc.py                                Windows ProxyBridgeSvc 命名管道 IPC 客户端（协议 v6，防劫持校验）
guard/win_guard.py                              Windows 普通权限后台守护主循环与 CLI
updater/                                        macOS 汉化版安全更新/回滚引擎与可选弹窗脚本
docs/                                           GitHub Pages 说明页与深浅双色 SVG 参考图
tests/                                          双平台离线隔离单元测试（Python 标准库，零外部依赖）
```

在不联网、不改动宿主机配置的前提下运行全套语法、编译与单元测试：

```sh
# macOS（运行既有 macOS 测试 + Windows 适配层 Mock 单测）
/bin/sh -n install.sh Install.command uninstall.sh Uninstall.command launcher/launch updater/install.sh
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -B -m unittest discover -s tests -v
osacompile -o /tmp/helper.scpt updater/helper.applescript
```

```powershell
# Windows x64（含原生 Win32 iphlpapi 结构体实测）
python -B -m unittest tests/test_win_proxy.py tests/test_win_ipc.py tests/test_win_guard.py tests/test_win_installer.py -v
```

本项目为非官方本地网络辅助工具，与 Google 无关联。遵循 [MIT License](LICENSE) 开源。
