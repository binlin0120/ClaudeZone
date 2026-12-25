using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using ClaudeZone.Core.Environment;
using Microsoft.Win32.SafeHandles;

namespace ClaudeZone.Core.Apps;

public sealed record AppTraffic(string Desktop, string Embedded, string Code, string Cowork)
{
    private const string Unknown = "暂时无法核实";
    private const string Idle = "运行中，暂未看到连接";
    private const string Unidentified = "有进程无法识别，暂不能确认";
    private enum Role { Desktop, Embedded, Code }
    private sealed record Client(int Id, DateTime Started, Role Kind);

    internal static bool BundledCode(string image, string local, string roaming)
    {
        if (!Path.GetFileName(image).Equals("claude.exe", StringComparison.OrdinalIgnoreCase)) return false;
        var roots = new List<string> { Path.Combine(roaming, @"Claude\claude-code") };
        foreach (var family in new[] { DesktopPackage.DirectFamily, DesktopPackage.Family })
        {
            roots.Add(Path.Combine(local, "Claude-Data", family, "claude-code"));
            roots.Add(Path.Combine(local, "Packages", family, @"LocalCache\Roaming\Claude\claude-code"));
        }
        foreach (var root in roots)
        {
            if (!image.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase)) continue;
            var parts = image[(root.Length+1)..].Split('\\');
            if (parts.Length is 2 or 3 && Version.TryParse(parts[0], out _) &&
                (parts.Length == 2 || parts[1].Length > 0 && parts[1].All(char.IsAsciiHexDigit))) return true;
        }
        return false;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    public static string Observe(string image, string sid, int gatewayPid, int port)
    {
        HashSet<(int Id, long Started)> Find()
        {
            HashSet<(int,long)> ids = [];
            foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(image)))
            using (p)
            try
            {
                if (!OpenProcessToken(p.SafeHandle,8,out var token)) continue;
                using (token)
                using (var owner = new WindowsIdentity(token.DangerousGetHandle()))
                    if (owner.User?.Value == sid && image.Equals(p.MainModule?.FileName,StringComparison.OrdinalIgnoreCase))
                        ids.Add((p.Id,p.StartTime.ToFileTimeUtc()));
            }
            catch (SystemException) { }
            return ids;
        }
        var first = Find();
        if (first.Count == 0) return "未检测到专用账户正在运行该应用";
        var owners = first.Select(x => x.Id).ToHashSet();
        var rows = AppTcpTable.Read(owners.Append(gatewayPid).ToHashSet());
        return first.SetEquals(Find()) ? Describe(rows,owners,gatewayPid,port) : Unknown;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetPackageFamilyName(SafeProcessHandle process, ref uint length, StringBuilder family);

    // Identify each matching Electron process independently, including its network subprocess.
    // Never attribute PowerShell, arbitrary node.exe processes or another login's clients to Code.
    private static (HashSet<Client> Clients, bool Partial) ClientsInSession(string? desktop, string? code)
    {
        HashSet<Client> clients = [];
        bool partial = false;
        using var self = Process.GetCurrentProcess();
        using var account = WindowsIdentity.GetCurrent();
        foreach (var p in Process.GetProcessesByName("claude"))
        {
            using (p)
            try
            {
                if (p.SessionId != self.SessionId) continue;
                if (!OpenProcessToken(p.SafeHandle, 8, out var token)) { partial = true; continue; }
                using (token)
                using (var owner = new WindowsIdentity(token.DangerousGetHandle()))
                    if (account.User == null || owner.User != account.User) continue;
                string? image = p.MainModule?.FileName;
                if (string.IsNullOrEmpty(image)) { partial = true; continue; }
                var family = new StringBuilder(128);
                uint capacity = (uint)family.Capacity;
                bool packaged = GetPackageFamilyName(p.SafeHandle, ref capacity, family) == 0 &&
                    (family.ToString().Equals(DesktopPackage.Family, StringComparison.OrdinalIgnoreCase) ||
                     family.ToString().Equals(DesktopPackage.DirectFamily, StringComparison.OrdinalIgnoreCase)) &&
                    image.EndsWith(@"\app\Claude.exe", StringComparison.OrdinalIgnoreCase);
                Role? kind = packaged || image.Equals(desktop, StringComparison.OrdinalIgnoreCase) ? Role.Desktop :
                    BundledCode(image, System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData),
                        System.Environment.GetFolderPath(System.Environment.SpecialFolder.ApplicationData)) ? Role.Embedded :
                    image.Equals(code, StringComparison.OrdinalIgnoreCase) ? Role.Code : null;
                if (kind == null) { partial = true; continue; }
                clients.Add(new(p.Id, p.StartTime.ToUniversalTime(), kind.Value));
            }
            catch (Exception e) when (e is SystemException) { partial = true; }
        }
        return (clients, partial);
    }

    private static (HashSet<int> Pids, bool Partial, bool Store) Services()
    {
        HashSet<int> pids = [];
        bool partial = false;
        bool store = false;
        foreach (var name in new[] { "CoworkVMServiceStore", "CoworkVMService" })
        {
            var status = WindowsEnvironmentInspector.ReadService(name);
            if (status is { Running: true, Pid: > 0 } running)
            {
                pids.Add(running.Pid);
                if (name == "CoworkVMServiceStore") store = true;
            }
            else if (status is not { Running: false, Pid: 0 }) partial = true;
        }
        return (pids, partial, store);
    }

    public static AppTraffic Read(int gatewayPid, int port)
    {
        var desktop = ClaudeAppsManager.DetectClaudeDesktop();
        var code = ClaudeAppsManager.DetectClaudeCodeCli();
        var before = ClientsInSession(desktop.ExecutablePath, code.ExecutablePath);
        var services = Services();
        var owners = before.Clients.Select(c => c.Id).Concat(services.Pids).ToHashSet();
        if (gatewayPid > 0 && owners.Count > 0) owners.Add(gatewayPid);
        var rows = AppTcpTable.Read(owners);
        var after = ClientsInSession(desktop.ExecutablePath, code.ExecutablePath);
        var latest = Services();
        string ClientStatus(Role kind, AppDetectionResult app)
        {
            var clients = before.Clients.Where(c => c.Kind == kind).ToHashSet();
            if (!clients.SetEquals(after.Clients.Where(c => c.Kind == kind))) return "应用状态变化，正在复查";
            if (clients.Count > 0) return Describe(rows, clients.Select(c => c.Id).ToHashSet(), gatewayPid, port) +
                (before.Partial || after.Partial ? "（仅已识别进程）" : "");
            if (before.Partial || after.Partial) return Unidentified;
            if (!app.Installed) return "当前账户未检测到";
            if (kind == Role.Embedded) return "未检测到本地组件运行";
            if (kind == Role.Code && !string.Equals(Path.GetExtension(app.ExecutablePath), ".exe", StringComparison.OrdinalIgnoreCase))
                return "脚本版，无法单独识别连接";
            return "未检测到运行中的应用";
        }
        return new(ClientStatus(Role.Desktop, desktop), ClientStatus(Role.Embedded, desktop), ClientStatus(Role.Code, code),
            (services.Store && latest.Store && latest.Pids.Count == 1 ? "商店版 · " : "") +
            ServiceStatus((services.Pids, services.Partial), (latest.Pids, latest.Partial), rows, gatewayPid, port));
    }

    internal static string ServiceStatus((HashSet<int> Pids, bool Partial) services, (HashSet<int> Pids, bool Partial) latest,
        List<AppSocket> rows, int gatewayPid, int port) => services.Partial || latest.Partial || !services.Pids.SetEquals(latest.Pids) ? Unknown :
            services.Pids.Count == 0 ? "未发现运行中的已知服务" :
            services.Pids.Count > 1 ? "多个版本在运行，无法单独确认" : Describe(rows, services.Pids, gatewayPid, port);

    internal static string Describe(List<AppSocket> rows, HashSet<int> owners, int gatewayPid, int port)
    {
        bool gateway = false, external = false, local = false;
        foreach (var row in rows.Where(row => owners.Contains(row.Pid)))
        {
            if (row.NonLoopback) external = true;
            else if (row.LocalPair && gatewayPid > 0 && port > 0 && !owners.Contains(gatewayPid) && row.PeerPort == port &&
                rows.Contains(new(gatewayPid, port, row.LocalPort, true, false))) gateway = true;
            else local = true;
        }
        if (external) return gateway ? "连到 Zone，也有其他非本机连接" : "发现非本机连接，未确认经过 Zone";
        if (gateway) return local ? "连到 Zone，也有其他本机连接" : "观察到连接 Zone 网关";
        return local ? "有本机连接，未确认通往 Zone" : Idle;
    }
}
