# Windows 版第三方组件

- **Mihomo v1.19.35**（GPL-3.0）：官方 `mihomo-windows-amd64-compatible` 原样分发，以独立进程运行。许可见 `engine/LICENSE-mihomo.txt`，[对应源码](https://github.com/MetaCubeX/mihomo/tree/v1.19.35)。
- **Qt 6 / PySide6 6.12.1**（LGPL-3.0）：以可替换的动态库形式位于 `_internal/PySide6`。[源码](https://code.qt.io/cgit/pyside/pyside-setup.git/)。
- **CPython**（PSF）、**PyYAML**（MIT）、**certifi**（MPL-2.0）、**PyInstaller 引导程序**（GPL-2.0 附分发例外）。
- **ZXing-C++ 3.2.2**（Apache-2.0）用于在本机读取二维码。[对应源码](https://github.com/zxing-cpp/zxing-cpp/tree/v3.2.2)，随包许可见 `LICENSE-zxing-cpp.txt`。
- 节点旗帜来自 [country-flag-icons 1.6.20](https://www.npmjs.com/package/country-flag-icons/v/1.6.20)（MIT）。由 `Tools/render_windows_flags.py` 将 3×2 矢量图转换为本地 PNG 图集。许可见 `_internal/LICENSE-country-flag-icons.txt`。
- 界面图标选自 [Remix Icon 4.6.0](https://github.com/Remix-Design/RemixIcon/tree/v4.6.0)（Apache-2.0）。原始 SVG 随程序离线分发，许可见 `_internal/LICENSE-remixicon.txt`。

RouteBar 原创部分仍按 `LICENSE` 授权：仅限非商业使用，并保留 No Claude 条款。
