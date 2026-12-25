using System.Diagnostics;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace ClaudeZone.Core.Apps;

public static class DesktopPackage
{
    // Official Windows download and Microsoft Store are distinct per-user registrations.
    internal const string DirectFamily = "Claude_pzs8sxrjxfjjc";
    internal const string Family = "AnthropicPBC.Claude_fnn82j28hfe8t";

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetPackagesByPackageFamily(string packageFamilyName, ref uint count,
        IntPtr names, ref uint length, IntPtr buffer);

    public static AppDetectionResult Inspect()
    {
        var direct = InspectFamily(DirectFamily);
        if (direct.Installed) return direct;
        var store = InspectFamily(Family);
        return store.Installed ? store : direct;
    }

    private static AppDetectionResult InspectFamily(string family)
    {
        var dataRoot = Path.Combine(System.Environment.GetFolderPath(
            System.Environment.SpecialFolder.LocalApplicationData), "Packages", family);
        try
        {
            uint count = 0, length = 0;
            int status = GetPackagesByPackageFamily(family, ref count, IntPtr.Zero, ref length, IntPtr.Zero);
            if (status == 0 && count == 0) return Classify([], Directory.Exists(dataRoot));
            if (status != 122 || count is 0 or > 1024 || length is 0 or > 1048576) return Classify(null, false);
            var names = Marshal.AllocHGlobal(checked((int)count * IntPtr.Size));
            try
            {
                var buffer = Marshal.AllocHGlobal(checked((int)length * 2));
                try
                {
                    if (GetPackagesByPackageFamily(family, ref count, names, ref length, buffer) != 0)
                        return Classify(null, false);
                    var fullNames = Enumerable.Range(0, (int)count)
                        .Select(i => Marshal.PtrToStringUni(Marshal.ReadIntPtr(names, i * IntPtr.Size)) ?? "").ToArray();
                    var result = Classify(fullNames, Directory.Exists(dataRoot));
                    if (!result.Installed) return result;
                    var main = fullNames.SingleOrDefault(p => p.Split('_') is [_, var v, _, "", _] && v == result.Version);
                    return result with { ApplicationId = main == null ? null : ResolveEntry(main, family) };
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { Marshal.FreeHGlobal(names); }
        }
        catch (Exception e) when (e is EntryPointNotFoundException or DllNotFoundException or InvalidOperationException)
        {
            return Classify(null, false);
        }
    }

    public static AppDetectionResult Classify(string[]? packages, bool hasData)
    {
        foreach (var family in new[] { DirectFamily, Family })
        {
            var version = packages?.Select(p => p.Split('_'))
                .Where(p => p.Length == 5 && p[3].Length == 0 &&
                    string.Equals(p[0] + "_" + p[4], family, StringComparison.OrdinalIgnoreCase))
                .Select(p => Version.TryParse(p[1], out var v) ? v : null).Max();
            if (version != null)
                return new("Claude Desktop", true, null, version.ToString(),
                    family == DirectFamily ? "官网版已注册。" : "商店版已注册。") { PackageFamily = family };
        }
        return new("Claude Desktop", false, null, null,
            packages == null || packages.Length > 0 ? "无法确认当前用户的 MSIX 注册状态。" :
            hasData ? "仅发现 MSIX 数据目录，未发现当前用户注册。" : "未检测到 Claude Desktop。");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int OpenPackageInfoByFullName(string name, uint reserved, out IntPtr reference);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern int GetPackageApplicationIds(IntPtr reference, ref uint bytes, IntPtr buffer, out uint count);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern int ClosePackageInfo(IntPtr reference);

    // Windows supplies the registered AUMID. Never execute an arbitrary WindowsApps path.
    private static string? ResolveEntry(string name, string family)
    {
        if (OpenPackageInfoByFullName(name, 0, out var reference) != 0) return null;
        try
        {
            uint bytes = 0;
            if (GetPackageApplicationIds(reference, ref bytes, IntPtr.Zero, out _) != 122 || bytes is 0 or > 65536) return null;
            var data = Marshal.AllocHGlobal((int)bytes);
            try
            {
                if (GetPackageApplicationIds(reference, ref bytes, data, out var count) != 0 || count == 0 || count > bytes / IntPtr.Size) return null;
                var ids = Enumerable.Range(0, (int)count).Select(i => Marshal.PtrToStringUni(Marshal.ReadIntPtr(data, i * IntPtr.Size)))
                    .Where(id => id?.StartsWith(family + "!", StringComparison.OrdinalIgnoreCase) == true).ToArray();
                return ids.Length == 1 ? ids[0] : ids.FirstOrDefault(id => id!.Equals(family + "!Claude", StringComparison.OrdinalIgnoreCase));
            }
            finally { Marshal.FreeHGlobal(data); }
        }
        finally { ClosePackageInfo(reference); }
    }

    [ComImport, Guid("2e941141-7f97-4756-ba1d-9decde894a3d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IApplicationActivationManager
    {
        [PreserveSig] int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string appId,
            [MarshalAs(UnmanagedType.LPWStr)] string arguments, uint options, out uint pid);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetPackageFamilyName(SafeProcessHandle process, ref uint length, StringBuilder family);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int processId);

    public static (bool Running, bool Window) DirectState()
    {
        using var self = Process.GetCurrentProcess();
        bool running = false, window = false;
        foreach (var process in Process.GetProcessesByName("claude"))
        {
            using (process)
            try
            {
                if (process.SessionId != self.SessionId) continue;
                var family = new StringBuilder(128);
                uint size = (uint)family.Capacity;
                using var handle = OpenProcess(0x1000, false, process.Id); // PROCESS_QUERY_LIMITED_INFORMATION
                if (handle.IsInvalid || GetPackageFamilyName(handle, ref size, family) != 0 ||
                    !family.ToString().Equals(DirectFamily, StringComparison.OrdinalIgnoreCase)) continue;
                running = true;
                window |= process.MainWindowHandle != IntPtr.Zero;
            }
            catch (SystemException) { /* Process exited during enumeration. */ }
        }
        return (running, window);
    }

    public static async Task<bool> WaitForWindowAsync(CancellationToken token)
    {
        for (int i = 0; i < 40; ++i)
        {
            await Task.Delay(400, token).ConfigureAwait(false);
            if (DirectState().Window)
            {
                await Task.Delay(800, token).ConfigureAwait(false);
                if (DirectState().Window) return true;
            }
        }
        return false;
    }

    public static void ActivateDirect(ushort port)
    {
        var app = InspectFamily(DirectFamily);
        if (!app.DirectReady || port == 0) throw new InvalidOperationException();
        using var policy = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Policies\Claude");
        if (!Equals(policy?.GetValue("egressProxyUrl"), $"http://127.0.0.1:{port}") || policy.GetValue("egressProxyPacUrl") != null)
            throw new InvalidDataException("未能确认当前账户的 Claude 代理，请重新连接线路。");
        Activate(app.ApplicationId!);
    }

    public static void ActivateRegistered(InstalledApp app)
    {
        if (app.AppId == null || !app.AppId.Contains('!')) throw new InvalidDataException();
        Activate(app.AppId);
    }

    private static void Activate(string appId)
    {
        var type = Type.GetTypeFromCLSID(new Guid("45ba127d-10a8-46ea-8ab7-56ea9078943c"), true)!;
        var manager = (IApplicationActivationManager)Activator.CreateInstance(type)!;
        try
        {
            int result = manager.ActivateApplication(appId, string.Empty, 0, out var pid);
            Marshal.ThrowExceptionForHR(result);
            if (pid == 0) throw new InvalidOperationException();
        }
        finally { Marshal.ReleaseComObject(manager); }
    }
}
