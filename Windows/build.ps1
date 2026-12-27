# 构建 Windows 版：生成 dist\RouteBar\RouteBar.exe。需要 Python 3.12 或更新版本。
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
function Invoke-Step { & $args[0] $args[1..($args.Count - 1)]; if ($LASTEXITCODE) { throw "步骤失败：$args" } }
$python = '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { Invoke-Step python -m venv .venv }
Invoke-Step $python -m pip install --disable-pip-version-check -q -r Windows\requirements.txt pyinstaller==6.22.3
Invoke-Step $python Windows\fetch_engine.py
foreach ($test in Get-ChildItem -LiteralPath Windows\tests -Filter 'test_*.py' -File) {
    # Each module has its own temporary home and cached platform adapters.
    Invoke-Step $python -IB -m unittest discover -s Windows\tests -p $test.Name
}
Invoke-Step $python -m PyInstaller --noconfirm --clean --log-level WARN --distpath dist --workpath build\pyinstaller Windows\RouteBar.spec
$out = 'dist\RouteBar'
Invoke-Step $python -IB Windows\package_files.py
Invoke-Step $python -IB Windows\tests\package_check.py
Write-Host "已生成：$((Resolve-Path "$out\RouteBar.exe").Path)"
