# RouteBar for Windows

将选定应用绑定到指定代理线路。可导入订阅或单个节点，查看节点位置与延迟，并在启动应用前核验出口 IP。

**[下载 Setup.exe](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win24/Setup.exe)**　·　[MSI 安装包](https://github.com/hust-changge/RouteBar-Windows/releases/download/v2.5.2-win24/RouteBar-2.5.2-win24-windows-x64.msi)　·　[所有版本](https://github.com/hust-changge/RouteBar-Windows/releases)　·　[使用手册](Windows/README.md)　·　[保护与恢复指南](Windows/windows-app-guard.md)

## 安装与初次使用

1. 用有本仓库权限的账号登录 GitHub，下载 `Setup.exe`。只需要这一个文件，无需单独下载 MSI。适用于 Windows 10/11 x64。安装包包含运行库、桌面端、命令行工具和代理内核。
2. 双击 `Setup.exe`，在中文安装向导中选择「安装」。在开始菜单中打开 **RouteBar for Windows**。安装目录为 `%LOCALAPPDATA%\Programs\RouteBar`，用户数据单独保存在 `%LOCALAPPDATA%\RouteBar`。
3. 在 **我的应用** 中选择程序，导入自己的代理节点或选择已有线路。核对要保护的程序路径，确认后按 Windows 提示授权，之后从 RouteBar 打开应用。

已安装相同版本时，再次打开安装程序会进入卸载确认界面。只想启动应用时请使用开始菜单。

关闭窗口会保留托盘进程。需要退出时，在托盘中选择 **退出并停止线路**。不希望安装时可下载同版便携 ZIP，完整解压后运行 `RouteBar.exe`。

**从其他安装路径迁移**　请先退出受保护应用，在原版 RouteBar 解除防直连和独占线路、关闭全局代理与强制分流、关闭登录启动，然后从托盘退出并停止线路。完成安装后在新版重新设置保护。请勿在保留旧规则时删除原程序。卸载时也请先完成同样的解除步骤，再从 Windows 的「已安装的应用」卸载。卸载会保留数据目录。

## 发行版与校验

下载 [Release](https://github.com/hust-changge/RouteBar-Windows/releases/latest) 中的 `Setup.exe.sha256` 校验安装程序。MSI 和便携 ZIP 的摘要见 `SHA256SUMS.txt`。在下载目录中执行以下命令，将结果与对应文件的摘要逐位核对。当前版本未做 Authenticode 签名，Windows 可能显示未知发布者。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\Setup.exe
```

## 保护范围

- 严格保护与强制分流仍属实验性功能。独占 Chrome 会核对固定代理策略并单独拦截未授权的子进程，部分扩展的本机助手可能无法工作。Chrome 固定代理策略影响当前 Windows 用户下的所有 Chrome 配置文件。
- 独占模式下的 Antigravity 支持核验本机语言服务，减少本机认证超时。旧绑定可在应用卡片中修复。
- 系统服务代发的请求、未纳入保护的应用和上游 DNS 均有独立边界。详细限制和解除步骤见 [保护与恢复指南](Windows/windows-app-guard.md)。

## 从源码构建

在 Windows x64 上从仓库根目录运行。应用构建使用 Python 3.12 或更高版本，安装包生成使用带有标准库 `msilib` 的 64 位 CPython 3.12。构建时会下载 Python 依赖和经摘要校验的 Mihomo。终端用户无需安装 Python。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Windows\build.ps1
py -3.12 -IB Windows\installer.py
```

第一步在独立进程中执行测试模块，生成 `dist\RouteBar` 并运行离线打包检查。第二步生成 `Setup.exe`、MSI、便携 ZIP 和对应的校验文件。封装 EXE 使用 Windows 自带的 .NET Framework 64 位 C# 编译器。已有匹配的 MSI 和 `SHA256SUMS.txt` 时，可在仓库根目录单独运行 `python -IB Windows/setup_exe.py`。发布前请在已暂存全部源码的仓库执行 `python -IB Tools\scan_public.py`。不要将真实订阅、密钥、日志或本机配置提交到仓库。

源码目录包括 Windows 客户端、运行所需的共享后端及 Windows 构建工具。许可见 [LICENSE](LICENSE) 和 [第三方组件说明](THIRD_PARTY.md)。
