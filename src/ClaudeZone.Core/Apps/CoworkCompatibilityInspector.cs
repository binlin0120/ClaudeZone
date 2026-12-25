using Microsoft.Win32;
using ClaudeZone.Core.Environment;

namespace ClaudeZone.Core.Apps;

public sealed record CoworkServiceEntry(
    string ServiceName,
    string DisplayName,
    string AccountIdentity,
    bool RunsAsLocalSystem,
    int StartType,
    bool IsCurrentlyRunning = false);

public sealed record CoworkCompatibilityReport(
    bool ClaudeDesktopDetected,
    bool VirtualMachinePlatformPresent,
    bool VirtualMachinePlatformRunning,
    CoworkServiceEntry[] DetectedCoworkServices,
    bool HasLocalSystemServiceRisk,
    string LocalDesktopConclusion,
    string SystemServiceConclusion,
    string VirtualNetworkConclusion,
    string CloudTaskConclusion,
    string BoundaryAdvisory,
    bool ScanComplete = false)
{
    public string LocalSummary => !ScanComplete ? "无法完整读取后台服务，稍后自动复查。" :
        DetectedCoworkServices.Any(s => s.IsCurrentlyRunning && s.RunsAsLocalSystem) ?
            "Cowork 使用系统账户。尚未核实其独立网络规则。" :
        DetectedCoworkServices.Length > 0 ? "检测到独立后台服务，无法确认其连接是否经过专用线路。" :
        ClaudeDesktopDetected ? "未发现独立后台服务。云端任务不受本机网络设置控制。" :
        "未检测到 Claude Desktop 或相关后台服务，无需配置 Cowork。";

    public string DescribeRules(int? verified) => ScanComplete && verified is > 0 && verified==DetectedCoworkServices.Length &&
        DetectedCoworkServices.All(s=>s.RunsAsLocalSystem && s.ServiceName is "CoworkVMService" or "CoworkVMServiceStore")
        ? $"已禁止 {verified} 个 Cowork 系统服务直连，仅允许连接当前 Zone 网关。规则影响整机，实际连接见应用联网。云端任务除外。"
        : LocalSummary;
}

/// <summary>
/// Read-only Cowork compatibility &amp; security boundary inspector (V1.1 Ch.11.3 &amp; CZ-30).
/// Separates conclusions into four explicit layers: LocalDesktop, SystemService (live SCM status),
/// VirtualNetwork (vmcompute/HCS live status), and CloudTask boundary.
/// NEVER weakens WFP or opens LocalSystem outbound rules to appease Cowork!
/// </summary>
public static class CoworkCompatibilityInspector
{
    public static CoworkCompatibilityReport InspectCurrentHost()
    {
        var desktop = ClaudeAppsManager.DetectClaudeDesktop();
        var (vmpPresent, vmpRunning) = CheckVirtualMachinePlatform();
        var services = ScanCoworkRelatedServices(out var complete);
        var hasLocalSystem = services.Any(s => s.RunsAsLocalSystem);

        var desktopConclusion = desktop.Installed
            ? $"已检测到本机桌面客户端（{desktop.Version ?? "未知版本"}），须在专用标准账户下独立实测登录回调与更新。"
            : "当前账户未检测到 Claude Desktop，本机客户端层不可用。";

        var serviceConclusion = hasLocalSystem
            ? $"检测到 {services.Count(s => s.RunsAsLocalSystem)} 个系统服务，需单独核对服务网络规则和实际连接。"
            : services.Length > 0
                ? $"检测到 {services.Length} 个非 SYSTEM Cowork 相关服务（运行中 {services.Count(s => s.IsCurrentlyRunning)} 个），需在隔离机单独抓包确认联网路径。"
                : "未检测到本机常驻 Cowork 系统服务。";

        var vnetConclusion = vmpPresent
            ? (vmpRunning
                ? "Virtual Machine Platform (vmcompute) 已安装且 SCM 状态为运行中；本地沙箱虚拟网卡流量需在隔离机单独确认不旁路受控网关。"
                : "Virtual Machine Platform (vmcompute) 注册项存在但当前未运行，本地沙箱型虚拟网络能力尚未激活。")
            : "未检测到 Virtual Machine Platform (vmcompute) 组件，本地沙箱虚拟网络不可用。";

        const string cloudConclusion =
            "云端任务在 Anthropic 远端基础设施执行，不受本机代理、WFP 或 Windows 时区/地区设置控制；建议默认关闭非必要“电脑操作”权限。";

        var advisory = BuildAdvisory(desktop.Installed, vmpPresent, vmpRunning, services, hasLocalSystem);
        return new CoworkCompatibilityReport(
            ClaudeDesktopDetected: desktop.Installed,
            VirtualMachinePlatformPresent: vmpPresent,
            VirtualMachinePlatformRunning: vmpRunning,
            DetectedCoworkServices: services,
            HasLocalSystemServiceRisk: hasLocalSystem,
            LocalDesktopConclusion: desktopConclusion,
            SystemServiceConclusion: serviceConclusion,
            VirtualNetworkConclusion: vnetConclusion,
            CloudTaskConclusion: cloudConclusion,
            BoundaryAdvisory: advisory, ScanComplete: complete);
    }

    public static string BuildAdvisory(
        bool desktopInstalled,
        bool vmpPresent,
        bool vmpRunning,
        CoworkServiceEntry[] services,
        bool hasLocalSystem)
    {
        var notes = new List<string>();
        if (!desktopInstalled)
            notes.Add("未检测到 Claude Desktop，Cowork 不可用。");
        if (hasLocalSystem)
            notes.Add($"警告：检测到 Cowork 相关系统服务以 LocalSystem（S-1-5-18）身份运行（运行中 {services.Count(s => s.RunsAsLocalSystem && s.IsCurrentlyRunning)} 个），其联网不受专用账户 SID 的 WFP 规则直接管辖，绝不会为此放开全机 LocalSystem 出站规则。");
        else if (services.Length > 0)
            notes.Add($"检测到 {services.Length} 个 Cowork 相关服务（运行中 {services.Count(s => s.IsCurrentlyRunning)} 个），隔离实机核验时需单独抓包确认联网路径。");
        else
            notes.Add("当前未检测到本机常驻 Cowork 系统服务。");

        if (!vmpPresent)
            notes.Add("未检测到 Virtual Machine Platform / HCS 服务组件，本地沙箱型 Cowork 可能受限。");
        else if (!vmpRunning)
            notes.Add("Virtual Machine Platform 已安装但 vmcompute 服务当前未运行。");

        notes.Add("边界提醒：部分套餐的 Cowork 云端任务在 Anthropic 远端服务器执行，不受本机代理或 Windows 时区/地区设置控制。");
        return string.Join(" ", notes);
    }

    private static (bool Present, bool Running) CheckVirtualMachinePlatform()
    {
        var present = false;
        try
        {
            using var hcs = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\vmcompute");
            present = hcs is not null;
        }
        catch { }
        var running = present && WindowsEnvironmentInspector.IsWindowsServiceRunning("vmcompute");
        return (present, running);
    }

    private static CoworkServiceEntry[] ScanCoworkRelatedServices(out bool complete)
    {
        complete = true;
        var results = new List<CoworkServiceEntry>();
        try
        {
            using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesKey is null) { complete = false; return []; }

            foreach (var subName in servicesKey.GetSubKeyNames())
            {
                if (!subName.Contains("cowork", StringComparison.OrdinalIgnoreCase) &&
                    !subName.Contains("claude", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (subName.StartsWith("ClaudeZone", StringComparison.OrdinalIgnoreCase))
                    continue;

                try
                {
                    using var sk = servicesKey.OpenSubKey(subName);
                    if (sk is null) { complete = false; continue; }
                    var display = sk.GetValue("DisplayName")?.ToString() ?? subName;
                    var objName = sk.GetValue("ObjectName")?.ToString() ?? "";
                    var start = Convert.ToInt32(sk.GetValue("Start") ?? 3);
                    var isLocalSystem = objName.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase) ||
                                        objName.Contains("NT AUTHORITY\\SYSTEM", StringComparison.OrdinalIgnoreCase);
                    var running = WindowsEnvironmentInspector.IsWindowsServiceRunning(subName);

                    results.Add(new CoworkServiceEntry(subName, display, objName, isLocalSystem, start, running));
                }
                catch { complete = false; }
            }
        }
        catch { complete = false; }

        return [.. results];
    }
}
