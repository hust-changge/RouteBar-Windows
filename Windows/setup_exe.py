"""Wrap the verified offline MSI using the .NET Framework compiler supplied by Windows."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

WINDOWS = Path(__file__).resolve().parent
ROOT = WINDOWS.parent
DIST = ROOT / "dist"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build():
    version = re.search(r'^VERSION = "(\d+\.\d+\.\d+-win\d+)"',
                        (WINDOWS / "routebar_win/__init__.py").read_text("utf8"), re.M)[1]
    msi = DIST / f"RouteBar-{version}-windows-x64.msi"
    digest = sha256(msi)
    entries = (DIST / "SHA256SUMS.txt").read_text("ascii").splitlines()
    expected = [row for row in entries if row.endswith("  " + msi.name)]
    if expected != [digest + "  " + msi.name]:
        raise SystemExit("The MSI does not match SHA256SUMS.txt")
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file():
        raise SystemExit("Cannot find the 64-bit .NET Framework compiler")
    work = ROOT / "build/installer"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as td:
        temp = Path(td)
        meta = temp / "Payload.cs"
        numeric = version.replace("-win", ".")
        meta.write_text(f'''using System.Reflection;
[assembly: AssemblyTitle("RouteBar Setup")]
[assembly: AssemblyDescription("Offline setup for RouteBar for Windows")]
[assembly: AssemblyCompany("RouteBar contributors")]
[assembly: AssemblyProduct("RouteBar for Windows")]
[assembly: AssemblyVersion("{numeric}")]
[assembly: AssemblyFileVersion("{numeric}")]
[assembly: AssemblyInformationalVersion("{version}")]
internal static class Payload {{
    internal const long Bytes = {msi.stat().st_size}L;
    internal const string Sha256 = "{digest}";
}}
''', "ascii")
        output = temp / "Setup.exe"
        subprocess.run([
            str(compiler), "/nologo", "/noconfig", "/target:winexe", "/platform:x64",
            "/optimize+", "/debug-", "/warnaserror+", "/reference:System.dll",
            "/reference:System.Windows.Forms.dll", "/out:" + str(output),
            "/win32icon:" + str(WINDOWS / "routebar_win/routebar.ico"),
            "/win32manifest:" + str(WINDOWS / "Setup.manifest"),
            "/resource:" + str(msi) + ",RouteBar.msi,private",
            str(meta), str(WINDOWS / "Setup.cs"),
        ], check=True, cwd=temp)
        if output.stat().st_size < msi.stat().st_size or sha256(msi) != digest:
            raise SystemExit("Unexpected setup payload")
        exe = DIST / "Setup.exe"
        output.replace(exe)
    line = sha256(exe) + "  " + exe.name
    (DIST / "Setup.exe.sha256").write_text(line + "\n", "ascii", newline="\n")
    print(line)


if __name__ == "__main__":
    build()
