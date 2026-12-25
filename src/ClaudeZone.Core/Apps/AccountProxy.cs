using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Wfp;
using Microsoft.Win32;

namespace ClaudeZone.Core.Apps;

public static class AccountProxy
{
    internal sealed record Settings(int Flags, string? Server, string? Bypass);
    internal sealed record Ownership(Settings Original, Settings Applied);
    private const string Store = @"Software\ClaudeZone\Network";
    private const string Managed = "WinInetLease";
    private const string Policy = @"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";

    public static bool Enabled
    {
        get { using var key = Registry.CurrentUser.OpenSubKey(Store); return key?.GetValue("Disabled") is not 1; }
        set { using var key = Registry.CurrentUser.CreateSubKey(Store); key.SetValue("Disabled", value ? 0 : 1); }
    }

    public static bool Authorized(ServiceStatusSnapshot? s)
    {
        using var id = WindowsIdentity.GetCurrent();
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        return !new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator) &&
            s is { CallerElevated: false, WorkspaceBound: true, AuthorizedWorkSid: { Length: > 0 } sid } &&
            sid == id.User?.Value && s.AuthorizedWorkSessionId == self.SessionId && s.CallerSessionId == self.SessionId &&
            s.Version == BuildInfo.CandidateVersion && s.Commit == BuildInfo.CommitSha && s.WfpAudit.HasActivePersistentDualStackBlockForSid(sid);
    }

    internal static bool Eligible(Settings s) => (s.Flags & ~9) == 0;
    internal static Settings Target(ushort port) => port >= 1024 ? new(3, $"127.0.0.1:{port}", "localhost;127.0.0.1") : throw new ArgumentOutOfRangeException(nameof(port));

    internal static string Sync(ushort? port, Func<Settings> read, Action<Settings> write, Func<Ownership?> load, Action<Ownership?> save, bool storeDirect = false)
    {
        var saved = load();
        if (saved == null && port == null) return "未接管";
        var current = read();
        if (saved != null && current != saved.Applied)
        {
            save(null);
            return "代理已被手动修改，已停止接管";
        }
        if (saved == null && !Eligible(current)) return "已保留现有代理或配置脚本";
        var original = saved?.Original ?? current;
        var desired = port.HasValue ? Target(port.Value) : original;
        if (port.HasValue && storeDirect)
            desired = desired with { Bypass = desired.Bypass + ";storeedge.microsoft.com;da.xboxservices.com;displaycatalog.mp.microsoft.com;storeedgefd.dsx.mp.microsoft.com" };
        if (current != desired)
        {
            if (port.HasValue) save(new(original, desired));
            try
            {
                write(desired);
                if (read() != desired) throw new IOException("系统代理回读不一致");
            }
            catch
            {
                if (read() == desired) write(current);
                if (read() == current) save(saved);
                throw;
            }
        }
        if (!port.HasValue) save(null);
        return port.HasValue ? $"已设置本账户代理 · {desired.Server}" : "已恢复原代理";
    }

    public static string Update(ServiceStatusSnapshot? status, bool current)
    {
        using var id = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)) return "仅专用账户可用";
        using var machine = Registry.LocalMachine.OpenSubKey(Policy);
        if (machine?.GetValue("ProxySettingsPerUser") is 0) return "系统统一管理代理，未修改";
        using var mutex = new Mutex(false, @"Local\ClaudeZone.UserProxy." + id.User!.Value);
        try { if (!mutex.WaitOne(0)) return "正在更新代理"; } catch (AbandonedMutexException) { }
        try
        {
            var now = DateTimeOffset.UtcNow;
            var use = current && Authorized(status) && status!.CapturedUtc <= now && status.CapturedUtc.AddSeconds(12) > now &&
                status.LiveRoute is { Active: true, IsLeaseCurrentlyValid: true, GatewayRunning: true, ListenPort: >= 1024 } r &&
                r.LeaseExpiresUtc > now && !string.IsNullOrEmpty(r.MeasuredExitIPv4) && r.MeasuredExitIPv4 == r.ExpectedExitIPv4 && Enabled;
            using var key = Registry.CurrentUser.OpenSubKey(Store, true) ?? (use ? Registry.CurrentUser.CreateSubKey(Store) : null);
            if (key == null) return "未接管";
            var result = Sync(use ? status!.LiveRoute.ListenPort : null, () => Access(null), s => Access(s),
                () => key.GetValue(Managed) is string json ? JsonSerializer.Deserialize<Ownership>(json) : null,
                value => { if (value != null) key.SetValue(Managed, JsonSerializer.Serialize(value)); else key.DeleteValue(Managed, false); },
                use && status!.ApplicationRules?.Any(rule => rule.Mode == AppMode.Direct && AppImageLease.StoreImage(rule.Image)) == true);
            if (result.StartsWith("代理已被手动修改",StringComparison.Ordinal)) Enabled=false;
            return result;
        }
        finally { mutex.ReleaseMutex(); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct ListHeader { public int Size; public IntPtr Name; public int Count, Error; public IntPtr Options; }
    [StructLayout(LayoutKind.Explicit, Size = 16)] private struct Option { [FieldOffset(0)] public int Id; [FieldOffset(8)] public IntPtr Value; }
    [DllImport("wininet.dll", SetLastError = true)] private static extern bool InternetQueryOptionW(IntPtr handle, int option, ref ListHeader list, ref int size);
    [DllImport("wininet.dll", SetLastError = true)] private static extern bool InternetSetOptionW(IntPtr handle, int option, IntPtr data, int size);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalFree(IntPtr ptr);

    // Per-connection LAN settings in the caller's own WinINet profile. FLAGS_UI preserves automatic discovery.
    private static unsafe Settings Access(Settings? desired)
    {
        Option* opts = stackalloc Option[3];
        opts[0] = new() { Id = desired == null ? 10 : 1, Value = desired?.Flags ?? 0 };
        opts[1] = new() { Id = 2 }; opts[2] = new() { Id = 3 };
        var list = new ListHeader { Size = sizeof(ListHeader), Count = 3, Options = (IntPtr)opts };
        var size = list.Size;
        try
        {
            if (desired == null)
            {
                if (!InternetQueryOptionW(0, 75, ref list, ref size)) throw new Win32Exception(Marshal.GetLastWin32Error());
                static string? Text(IntPtr value) => Marshal.PtrToStringUni(value) is { Length: > 0 } s ? s : null;
                return new((int)opts[0].Value, Text(opts[1].Value), Text(opts[2].Value));
            }
            opts[1].Value = Marshal.StringToHGlobalUni(desired.Server ?? "");
            opts[2].Value = Marshal.StringToHGlobalUni(desired.Bypass ?? "");
            if (!InternetSetOptionW(0, 75, (IntPtr)(&list), size) || !InternetSetOptionW(0, 39, 0, 0) || !InternetSetOptionW(0, 37, 0, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return desired;
        }
        finally
        {
            for (int i = 1; i <= 2; i++)
                if (desired == null) GlobalFree(opts[i].Value); else Marshal.FreeHGlobal(opts[i].Value);
        }
    }
}
