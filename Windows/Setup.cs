// Offline launcher for the unchanged, per-user Windows Installer package.
// This program never accepts an external installer path or forwards arbitrary arguments.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Windows.Forms;

internal static class Setup
{
    private const string Title = "RouteBar for Windows";
    private const string Resource = "RouteBar.msi";

    private static void Report(string message)
    {
        MessageBox.Show(message, Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }

    private static int Install(string folder, string package, bool quiet)
    {
        using (Stream embedded = Assembly.GetExecutingAssembly().GetManifestResourceStream(Resource))
        {
            if (embedded == null || embedded.Length != Payload.Bytes)
                throw new InvalidDataException();
            using (FileStream output = new FileStream(package, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                embedded.CopyTo(output);
        }

        // Keep the verified package open for reading until Windows Installer exits.
        using (FileStream source = File.Open(package, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (SHA256 sha = SHA256.Create())
        {
            string digest = BitConverter.ToString(sha.ComputeHash(source)).Replace("-", "");
            if (!String.Equals(digest, Payload.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                if (!quiet) Report("安装包完整性校验失败，请从 RouteBar 发布页重新下载 Setup.exe。");
                return 1620;
            }
            ProcessStartInfo info = new ProcessStartInfo();
            info.FileName = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
            info.WorkingDirectory = folder;
            info.UseShellExecute = false;
            info.Arguments = "/i \"" + package + "\" /norestart" + (quiet ? " /quiet" : "");
            using (Process process = Process.Start(info))
            {
                process.WaitForExit();
                return process.ExitCode;
            }
        }
    }

    [STAThread]
    private static int Main(string[] args)
    {
        bool quiet = args.Length == 1 && String.Equals(args[0], "/quiet", StringComparison.OrdinalIgnoreCase);
        if (args.Length != 0 && !quiet) return 87;

        string folder = null;
        string package = null;
        try
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (String.IsNullOrEmpty(home) || !Path.IsPathRooted(home)) throw new IOException();
            folder = Path.Combine(home, "Temp", "RouteBarSetup-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            package = Path.Combine(folder, Resource);
            return Install(folder, package, quiet);
        }
        catch (Exception)
        {
            if (!quiet)
                Report("无法准备安装文件或启动 Windows Installer。请检查磁盘空间，或改用发布页中的 MSI 安装包。");
            return 1603;
        }
        finally
        {
            try
            {
                if (package != null) File.Delete(package);
                if (folder != null) Directory.Delete(folder, false);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
