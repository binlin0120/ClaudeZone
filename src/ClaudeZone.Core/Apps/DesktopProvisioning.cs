using Microsoft.Win32;
using System.Security.Principal;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using ClaudeZone.Core.Environment;
using Microsoft.Win32.SafeHandles;

namespace ClaudeZone.Core.Apps;

// Only the administrator UI starts DISM. Never accept a path or command from another account.
public static class DesktopProvisioning
{
    private const string ReceiptKey = @"SOFTWARE\ClaudeZone\DesktopProvisioning";
    public static string PackagePath => Path.Combine(System.Environment.GetFolderPath(
        System.Environment.SpecialFolder.LocalApplicationData), ProductConstants.InternalId, "DesktopInstaller", "Claude.msix");

    internal static string BoundPackage(string sid)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var work = new SecurityIdentifier(sid);
        if (!work.IsAccountSid() || work == identity.User || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidDataException("请在主账户以管理员身份打开 Claude Zone。");
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + work.Value);
        if (key?.GetValue("ProfileImagePath") is not string profile || !Path.IsPathFullyQualified(profile) ||
            profile.StartsWith(@"\\", StringComparison.Ordinal) || profile.AsSpan(2).Contains(':') || profile.Contains('"'))
            throw new InvalidDataException("请先登录专用账户，在 Zone 里下载 Claude 官网版。");
        return Path.Combine(profile, "AppData", "Local", ProductConstants.InternalId, "DesktopInstaller", "Claude.msix");
    }

    public static long Receipt()
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var key = Registry.LocalMachine.OpenSubKey(ReceiptKey);
        return key?.GetValue(identity.User!.Value) is long time ? time : 0;
    }

    internal static ProcessStartInfo Command(string path, string expected)
    {
        if (!string.Equals(path, expected, StringComparison.OrdinalIgnoreCase) || !Path.IsPathFullyQualified(path) ||
            path.StartsWith(@"\\", StringComparison.Ordinal) || path.AsSpan(2).Contains(':') || path.Contains('"') ||
            !path.EndsWith(@"\DesktopInstaller\Claude.msix", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("请选择本机专用账户的官网安装包。");
        var system = System.Environment.SystemDirectory;
        return new ProcessStartInfo(Path.Combine(system, "Dism.exe"))
        {
            WorkingDirectory = system, UseShellExecute = false, CreateNoWindow = true,
            ArgumentList = { "/Online", "/Quiet", "/NoRestart", "/Add-ProvisionedAppxPackage", "/PackagePath:" + path, "/SkipLicense", "/Region:all" }
        };
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
        FileMode disposition, uint flags, IntPtr template);

    // Keep ancestors and the package stable between signature verification, confirmation and DISM reading the file.
    internal sealed class LockedPackage : IDisposable
    {
        private readonly List<IDisposable> _handles = [];
        internal Version Version { get; }
        internal LockedPackage(string path)
        {
            try
            {
                var root = Path.GetPathRoot(path)!;
                if (new DriveInfo(root).DriveType != DriveType.Fixed) throw new InvalidDataException("安装包必须保存在本机固定磁盘。");
                var current = root;
                foreach (var part in Path.GetDirectoryName(path)![root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
                {
                    current = Path.Combine(current, part);
                    var handle = CreateFileW(current, 0, FileShare.ReadWrite, IntPtr.Zero, FileMode.Open,
                        0x02000000 | 0x00200000, IntPtr.Zero); // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
                    _handles.Add(handle);
                    if (handle.IsInvalid || File.GetAttributes(current).HasFlag(FileAttributes.ReparsePoint))
                        throw new InvalidDataException("无法锁定安装目录。请使用本机账户的普通目录，避免目录链接。");
                }
                _handles.Add(File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read));
                if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("安装包不能是文件链接。");
                Version = DesktopInstaller.Verify(path);
            }
            catch { Dispose(); throw; }
        }
        public void Dispose()
        {
            for (var i = _handles.Count - 1; i >= 0; --i) _handles[i].Dispose();
            _handles.Clear();
        }
    }

    public enum Step { Preflight, Start, Deploy, Verify, Complete, Restart }
    public readonly record struct Result(Step Stage, int Code)
    {
        public string Message => Stage switch
        {
            Step.Preflight => "无法查询 Windows 的整机安装记录，尚未开始安装。" + ErrorCode(Code),
            Step.Start => $"Windows 部署工具没有启动。请检查主账户权限和系统工具。{ErrorCode(Code)}",
            Step.Deploy => Describe(Code) + ErrorCode(Code),
            Step.Verify => "部署工具已返回成功，但未能核实官网版整机记录。请先检查部署记录，不要重复安装。" + (Code == 0 ? "" : ErrorCode(Code)),
            Step.Restart => "Windows 要求重启电脑才能完成部署。请保存工作后自行重启。",
            Step.Complete => "已确认官网版整机部署。请切换到专用账户并打开 Zone。若还没有官网版入口，请保存工作，按 Ctrl + Alt + Delete → 注销，再登录专用账户并打开 Zone。",
            _ => "无法确认部署状态。"
        };
    }

    private static string ErrorCode(int code) => $"（0x{(code is > 0 and <= 65535 ? 0x80070000u | (uint)code : unchecked((uint)code)):X8}）";

    internal static bool HasOfficialPackage(string output, Version minimum) => output.Split('\n').Any(line =>
    {
        var fields = line.Split(':', 2);
        return fields.Length == 2 && fields[0].Trim() == "PackageName" &&
            fields[1].Trim().Split('_') is ["Claude", var version, "x64", "", "pzs8sxrjxfjjc"] && Version.TryParse(version, out var actual) && actual >= minimum;
    });

    internal static async Task<Result> InspectAsync(Version minimum)
    {
        var system = System.Environment.SystemDirectory;
        var query = new ProcessStartInfo(Path.Combine(system, "Dism.exe"))
        {
            WorkingDirectory = system, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            ArgumentList = { "/English", "/Online", "/Get-ProvisionedAppxPackages" }
        };
        try
        {
            using var process = Process.Start(query);
            if (process == null) return new(Step.Verify, 2);
            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            return new(process.ExitCode == 0 && HasOfficialPackage(output, minimum) ? Step.Complete : Step.Verify, process.ExitCode);
        }
        catch (Win32Exception e) { return new(Step.Verify, e.NativeErrorCode); }
        catch (IOException e) { return new(Step.Verify, e.HResult); }
    }

    public static async Task<Result> RunAsync(string sid, Func<Task<bool>> confirm, CancellationToken token)
    {
        var path = BoundPackage(sid);
        if (!File.Exists(path)) throw new FileNotFoundException();
        using var locked = await Task.Run(() => new LockedPackage(path), token);
        token.ThrowIfCancellationRequested();
        var existing = await InspectAsync(locked.Version);
        token.ThrowIfCancellationRequested();
        if (existing.Code != 0) return new(Step.Preflight, existing.Code);
        if (existing.Stage == Step.Complete) return existing;
        if (!await confirm()) throw new OperationCanceledException();
        token.ThrowIfCancellationRequested();
        var command = Command(path, BoundPackage(sid));
        // Once started, wait for servicing even when a route or session changes.
        Process? process;
        try { process = Process.Start(command); }
        catch (Win32Exception e) { return new(Step.Start, e.NativeErrorCode); }
        if (process == null) return new(Step.Start, 2);
        using (process)
        {
            await process.WaitForExitAsync();
            if (process.ExitCode == 3010) return new(Step.Restart, 3010);
            if (process.ExitCode != 0) return new(Step.Deploy, process.ExitCode);
        }
        var result = await InspectAsync(locked.Version);
        if (result.Stage == Step.Complete)
        {
            try
            {
                using var key = Registry.LocalMachine.CreateSubKey(ReceiptKey);
                key.SetValue(sid, DateTimeOffset.UtcNow.ToFileTime(), RegistryValueKind.QWord);
            }
            catch (Exception) { /* Optional logon hint; never evidence of user registration. */ }
        }
        return result;
    }

    private static string Describe(int code) => unchecked((uint)code) switch
    {
        1223 or 0x800704C7 => "Windows 取消了部署请求，已保留安装包。",
        1312 or 0x80070520 => "Windows 找不到管理员登录会话。请重新登录主账户后在 Zone 中确认安装。",
        5 or 740 or 0x80070005 => "Windows 没有授予部署权限。请使用管理员账户授权。",
        112 or 0x80070070 => "系统盘空间不足，请清理空间后再试。",
        0x80073D28 => "Windows 未授予安装 Cowork 服务所需的权限，官网完整包未注册。",
        0x80073CF6 => "Windows 注册失败。请查看 AppXDeploymentServer 部署日志，保留原有 Claude 数据。",
        0x80073D02 => "应用正在使用中，请保存工作并退出所有账户中的 Claude 后重试。",
        0x80073D06 => "电脑上已有更新版本，请重新检查官网版本。",
        0x80073CFF or 0x80073D01 => "这台电脑的安装策略阻止了官网包，请联系电脑管理员。",
        _ => "Windows 部署工具已启动，但安装失败。请查看 DISM 日志。"
    };

    public static bool RequiresSignOut(long deployedAt, long? currentLogon) =>
        deployedAt > 0 && currentLogon is > 0 && currentLogon <= deployedAt;

    public static string CoworkStatus() => WindowsEnvironmentInspector.ReadService("CoworkVMService") switch
    {
        { Running: true } => "官网版 Cowork 服务正在运行。",
        { Pid: > 0 } => "官网版 Cowork 服务正在切换状态。",
        _ => "尚未确认官网版 Cowork 服务正在运行。"
    };
}
