# RouteBar for Windows

**给每个应用单独选一条代理线路。** 例如，让 Chrome 走东京，Antigravity 走新加坡，其他应用沿用原来的网络。RouteBar 会在启动前核验出口 IP。启用独占线路后，如果检测到线路中断或出口 IP 不符，RouteBar 会断开受保护的连接，等待原线路重新通过核验。

**[下载 Setup.exe](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/Setup.exe)**　·　Windows 10 / 11 x64　·　[图文教程](#使用教程)　·　[链式代理](#配置链式代理)　·　[检查保护](#检查保护状态)　·　[更换线路](#更换线路)　·　[完整手册](Windows/README.md)　·　[DeClaude 非商用许可](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/windows-apps-dark.png">
  <img src="docs/images/windows-apps.png" alt="我的应用中，Chrome 正通过东京 01 联网，Antigravity 已绑定新加坡 01，等待打开。全局代理已关闭。">
</picture>

*截图来自 Windows v2.5.2-win25。应用绑定、订阅、节点、延迟和 IP 均为演示数据。*

## 使用教程

以下用 Google Chrome 演示。请准备自己的订阅链接或节点，RouteBar 不提供代理服务。只想给个别应用设置代理时，保持全局代理和强制分流关闭即可。

### 1. 安装并选择应用

1. 下载 [Setup.exe](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/Setup.exe)，双击后选择 **安装**。安装包已包含运行库和代理内核，无需另装 Python 或下载 MSI。当前版本未签名，可先[核对文件摘要](#安装包与校验)。
2. 从开始菜单打开 **RouteBar for Windows**，使用普通权限运行。保存浏览器里的工作，完全退出 Chrome，包括托盘和后台进程。
3. 在 **我的应用** 点 **＋ 选择应用**，已有应用时点 **＋ 添加应用**。选中 `chrome.exe`，核对路径，点 **下一步**。也可以把本机的 `.exe` 文件直接拖到首页。

<p align="center">
  <img src="docs/images/windows-choose.png" width="640" alt="选择应用窗口，已选中 chrome.exe。找不到应用时可点左下角的选择 .exe 文件。">
</p>

### 2. 导入订阅或节点

在 **选择代理** 窗口点 **导入节点…**。已有可用线路或节点时，可以直接跳到下一步。购买了固定 IP 并希望用订阅节点中转时，导入后请跳到[配置链式代理](#配置链式代理)。

1. 选 **链接或文本**，粘贴 HTTPS 订阅链接或节点内容。手里有二维码图片或配置文件时，切换到对应的选项卡。
2. 核对识别结果，给订阅起个名字，例如「日常网络」，点 **确认导入**。程序会优先显示刚导入的节点。

<p align="center">
  <img src="docs/images/windows-import.png" width="558" alt="导入节点窗口已识别示例 HTTPS 订阅，名称填为日常网络，右下角为确认导入。">
</p>

### 3. 测延迟，选择出口

在搜索框输入国家、城市、节点名或协议。点击卡片上的 **测延迟**，也可以选中节点后按 `Ctrl+T`。右上角的 **测试全部节点** 会测试列表中所有可测节点，包括被筛选隐藏的节点。

选中所需节点（图中为 **东京 01**），保留 **严格保护（推荐）**，点 **保护并打开…**。直接选节点时，RouteBar 会自动创建线路，锁定首次核验到的出口 IP。选已有线路则会复用该线路。

![选择代理窗口每行显示四个节点。东京 01 已选中，显示 38 ms，右上角可测试全部节点。](docs/images/windows-nodes.png)

旗帜和城市默认根据节点名称识别，可在 **我的代理 → 节点与订阅 → 编辑位置** 中更正。从 win26 起，普通节点采用统一延迟，使用与 Clash Verge 相同的默认测速地址。红色 **!** 表示已测到耗时，但测试页未返回预期的 HTTP 204。创建或启用线路时，RouteBar 仍会通过 HTTPS 单独核验出口 IP。

### 4. 确认保护并打开 Chrome

> [!IMPORTANT]
> Chrome 独占模式会为**当前 Windows 账户的所有 Chrome 个人资料和窗口**设置固定代理。退出 RouteBar 或重启电脑后，策略和保护规则仍会保留。部分扩展的本机助手可能被拦截。

在 **启用防直连** 窗口核对主程序和辅助程序的完整路径。只勾选需要保护的程序，并保留 **独占线路**。确认接受上述影响后，勾选固定代理同意项，点 **设置并请求授权**，按 Windows 提示使用同一账户完成管理员授权。

<p align="center">
  <img src="docs/images/windows-guard.png" width="744" alt="Chrome 防直连确认窗口，列出独占线路选项、固定代理同意项、主程序与辅助程序路径，以及设置并请求授权按钮。">
</p>

授权和出口核验通过后，RouteBar 会打开 Chrome。以后从应用卡片点 **打开**，或通过 **更多 → 创建专用快捷方式…** 在桌面创建启动入口。直接使用 Chrome 原图标可能无法联网。

## 配置链式代理

以 **Chrome → 东京 01 → 美国家宽** 为例。东京节点负责中转，网站看到的是美国家宽的出口 IP。

1. 添加应用时，在 **选择代理** 窗口选 **机场中转 + 固定 IP**。如果只想创建线路，打开 **我的代理 → 已保存线路 → ＋ 链式代理**。
2. 粘贴代理商提供的 `服务器:端口:用户名:密码` 或代理链接，按订单选择 SOCKS5 或 HTTP。也可以直接选已保存的固定出口。
3. 若订单指定了公网出口 IP，请填入预期 IP。网关地址和公网出口 IP 可能不同。留空时，请在核验后对照订单，确认无误再锁定。
4. 选一个可信的订阅节点做中转。这里的 **测延迟** 会经过中转和固定出口。中转方可能看到固定代理凭据，**只测试可信节点**。**测试全部链路**（win25 中为 **测试全部节点**）也会测试筛选后隐藏的节点。
5. 核对底部显示的路径，点 **核验并绑定到应用**。单独建线路时点 **核验并创建**。核验失败时，检查协议、账号密码以及服务商是否要求将中转节点的出口 IP 加入白名单。

![Chrome 通过东京 01 中转至美国家宽，底部显示整条线路，右侧可选用测速推荐的中转。](docs/images/windows-relay.png)

## 检查保护状态

在 Chrome 中打开一个网页，再回到 **我的应用** 点 **检查状态** 或 **更多 → 检查保护状态**，查看线路出口、当前连接、防直连规则和 DNS 启动参数。

| 在卡片上看到 | 含义与操作 |
| --- | --- |
| 独占线路连接中 | 已检测到应用正在使用专属入口。可对照卡片上的线路名称和锁定 IP。 |
| 独占线路已阻断 | 原线路未通过核验，程序不会自动换到其他节点。恢复线路后点 **重新核验**。 |
| 严格保护待启用 | 已保存绑定，尚未完成授权。完全退出应用，在线路就绪后点 **启用并打开…**。 |
| 防直连 · 已设规则 | 已限制外网直连，仍允许连接其他本机代理。需要固定到唯一入口时，请使用独占线路。 |

**普通代理允许应用直连。** 严格保护和强制分流仍属实验性功能。状态检查只反映当前 TCP 连接，无法证明从未直连。系统 DNS、上游解析、未纳入保护的程序和其他服务代发的请求可能走不同路径。详见[保护与恢复指南](Windows/windows-app-guard.md)。

## 更换线路

1. 完全退出目标应用及其后台进程。若已启用强制分流，请先在 **设置 → 高级分流** 中关闭。
2. 在 **我的应用** 卡片点 **更换线路**，选择另一条在线线路或点 **＋ 新建线路…**。要换到单个订阅节点，可先在 **我的代理 → 节点与订阅** 选中节点，点 **创建线路… → 核验并创建**。
3. 核对新线路，点 **切换并打开**。RouteBar 会先核验新出口。核验失败时保留原绑定。独占模式下，换线会保留原专属入口和系统过滤规则。

要解除应用代理，在应用完全退出后，点 **更多 → 解除应用代理… → 解除并恢复网络**，按提示完成 Windows 授权。默认保留线路。解除后原专用快捷方式失效，应用可能直连。全局代理需要单独关闭。

## 常见问题

<details>
<summary>为什么没有「严格保护」选项？</summary>

严格保护适用于兼容的 Chromium、Electron 桌面程序等。能加入分流的商店应用仅支持普通代理。经核验的 Codex CLI 需要先启用独占线路，再从卡片复制启动命令到 PowerShell。

</details>

<details>
<summary>如何用两个订阅节点搭建链式代理？</summary>

打开 **我的代理 → 已保存线路 → 高级设置…**，在 **中转** 区域点选已导入的节点，再选另一个节点作为最终出口。未点选时只使用最终出口。独占线路要求固定链路，不支持备用中转。

</details>

<details>
<summary>Antigravity 旧绑定启动后黑屏怎么办？</summary>

完全退出 Antigravity。若卡片上出现 **修复本机连接…**，核对修复说明，点 **授权修复并打开**，按 Windows 提示授权。修复后主程序可以连接由本机语言服务独占的认证端口。

</details>

<details>
<summary>如何彻底退出、迁移或卸载？</summary>

关闭窗口会保留托盘进程。只想退出时，在托盘中选择 **退出并停止线路**。这会停止线路，已设置的防直连规则仍然生效。

迁移安装路径或卸载前，请先退出受保护的应用，在原版 RouteBar 中关闭强制分流和全局代理，逐个解除独占线路和防直连规则，关闭登录启动，再从托盘退出。完成这些步骤后再移除原程序。迁移后在新版重新设置保护。

安装目录为 `%LOCALAPPDATA%\Programs\RouteBar`。从 Windows 的「已安装的应用」卸载后，用户数据仍保留在 `%LOCALAPPDATA%\RouteBar`。再次运行相同版本的 `Setup.exe` 会进入卸载确认界面，平时请从开始菜单启动。

</details>

## 安装包与校验

[查看所有版本](https://github.com/hust-changge/RouteBar-Windows/releases) · [v2.5.2-win26 发行说明](https://github.com/hust-changge/RouteBar-Windows/releases/tag/v2.5.2-win26)

| Windows x64 下载 | 使用方式 | SHA-256 |
| --- | --- | --- |
| **[Setup.exe](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/Setup.exe)** | 推荐。双击运行中文安装向导 | [Setup.exe.sha256](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/Setup.exe.sha256) |
| [MSI 安装包](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/RouteBar-2.5.2-win26-windows-x64.msi) | 需要直接使用 Windows Installer 时选用 | [SHA256SUMS.txt](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/SHA256SUMS.txt) |
| [便携 ZIP](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/RouteBar-2.5.2-win26-windows-x64-portable.zip) | 完整解压后运行 `RouteBar.exe`，保留同目录的文件 | [SHA256SUMS.txt](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win26/SHA256SUMS.txt) |

当前版本未做 Authenticode 签名，Windows 可能显示未知发布者。在下载目录打开 PowerShell，运行以下命令，将结果与对应的摘要文件逐位核对。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\Setup.exe
```

## 从源码构建

在 Windows x64 上从仓库根目录运行。应用构建使用 Python 3.12 或更高版本，安装包生成使用带有标准库 `msilib` 的 64 位 CPython 3.12。构建时会下载 Python 依赖和经摘要校验的 Mihomo。终端用户无需安装 Python。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Windows\build.ps1
py -3.12 -IB Windows\installer.py
```

第一步在独立进程中执行测试模块，生成 `dist\RouteBar` 并运行离线打包检查。第二步生成 `Setup.exe`、MSI、便携 ZIP 和对应的校验文件。封装 EXE 使用 Windows 自带的 .NET Framework 64 位 C# 编译器。已有匹配的 MSI 和 `SHA256SUMS.txt` 时，可在仓库根目录单独运行 `python -IB Windows/setup_exe.py`。发布前请在已暂存全部源码的仓库执行 `python -IB Tools\scan_public.py`。不要将真实订阅、密钥、日志或本机配置提交到仓库。

## 许可与使用范围

本仓库采用 [RouteBar Noncommercial + No Claude License 1.0](LICENSE)，项目中简称 **DeClaude + 非商用**。这是源码公开的自定义许可。以下说明概括了原创部分的使用条件，完整条款以 LICENSE 为准。

- **非商业使用**　符合条件的个人和组织可以学习、使用、修改和再分发。复制、分发和发布衍生作品时须保留完整许可和版权声明，并遵守相同限制。
- **商业使用**　出售、收费托管、付费支持、集成到商业产品、为商业利益在企业内部使用等，须事先获得 [@hust-changge](https://github.com/hust-changge) 明确的书面授权。
- **DeClaude**　不向第 2 条界定的 Anthropic 及关联方、代理人或相关自动化系统授予使用权。不得明知而将作品提供给被排除方。独立用户选择工具的边界见第 2(c) 条。商用授权不会取消该限制。
- **第三方组件**　Mihomo、Qt、PySide6 等继续适用各自的许可，详见[第三方组件说明](THIRD_PARTY.md)。
