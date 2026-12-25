using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Win32;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.Core.SystemCheck;

public sealed record AdapterSnapshot(
    uint IfIndex,
    string Name,
    string Description,
    string InterfaceType,
    bool IsUp,
    bool IsTunnelOrVirtual,
    string[] IPv4Addresses,
    string[] GatewayIPv4s,
    string[] DnsIPv4s);

public sealed record HostNetworkReport(
    AdapterSnapshot[] PhysicalAdapters,
    AdapterSnapshot[] VirtualOrTunnelAdapters,
    uint? RecommendedPhysicalIfIndex,
    string? RecommendedPhysicalName,
    bool SystemProxyEnabled,
    string SystemProxyServer,
    bool HostTunnelDetected,
    bool FakeIpDetected,
    string CoexistenceSummary);

public static class HostNetworkInspector
{
    private static readonly string[] VirtualKeywords =
    [
        "wintun", "clash", "mihomo", "sing-box", "tun", "tap-windows", "tap ",
        "wireguard", "tailscale", "zerotier", "openvpn", "hyper-v", "vethernet",
        "vmware", "virtualbox", "loopback", "teredo", "isatap", "npcap", "nordlynx",
        "mullvad", "surfshark", "expressvpn", "nekoray", "v2ray"
    ];

    public static HostNetworkReport InspectCurrentHost()
    {
        var physical = new List<AdapterSnapshot>();
        var virtuals = new List<AdapterSnapshot>();
        var fakeIpDetected = false;

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            if (nic.OperationalStatus != OperationalStatus.Up) continue;

            var ipProps = nic.GetIPProperties();
            IPv4InterfaceProperties? v4Props = null;
            try { v4Props = ipProps.GetIPv4Properties(); } catch { }
            if (v4Props is null) continue;

            var ipv4s = ipProps.UnicastAddresses
                .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(u => u.Address)
                .ToArray();
            if (ipv4s.Length == 0) continue;

            var gateways = ipProps.GatewayAddresses
                .Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(g.Address))
                .Select(g => g.Address)
                .ToArray();

            var dnsServers = ipProps.DnsAddresses
                .Where(d => d.AddressFamily == AddressFamily.InterNetwork)
                .ToArray();

            if (ipv4s.Any(IsolationPolicy.IsFakeIpRange) ||
                gateways.Any(IsolationPolicy.IsFakeIpRange) ||
                dnsServers.Any(IsolationPolicy.IsFakeIpRange))
            {
                fakeIpDetected = true;
            }

            var isVirtual = IsVirtualAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType);
            var snapshot = new AdapterSnapshot(
                IfIndex: unchecked((uint)v4Props.Index),
                Name: nic.Name,
                Description: nic.Description,
                InterfaceType: nic.NetworkInterfaceType.ToString(),
                IsUp: true,
                IsTunnelOrVirtual: isVirtual,
                IPv4Addresses: ipv4s.Select(a => a.ToString()).ToArray(),
                GatewayIPv4s: gateways.Select(a => a.ToString()).ToArray(),
                DnsIPv4s: dnsServers.Select(a => a.ToString()).ToArray());

            if (isVirtual) virtuals.Add(snapshot);
            else physical.Add(snapshot);
        }

        // CZ-13: Strictly require a physical adapter that has a real default IPv4 gateway and non-APIPA address.
        // NEVER fall back to a gateway-less adapter!
        var recommended = physical
            .Where(a => a.GatewayIPv4s.Length > 0 && a.IPv4Addresses.Any(ip => !ip.StartsWith("169.254.", StringComparison.Ordinal)))
            .OrderByDescending(a => a.InterfaceType.Contains("Ethernet", StringComparison.OrdinalIgnoreCase))
            .ThenBy(a => a.IfIndex)
            .FirstOrDefault();

        var (proxyEnabled, proxyServer) = ReadCurrentUserSystemProxy();
        var tunDetected = virtuals.Any(v =>
            v.Name.Contains("tun", StringComparison.OrdinalIgnoreCase) ||
            v.Description.Contains("wintun", StringComparison.OrdinalIgnoreCase) ||
            v.Description.Contains("tunnel", StringComparison.OrdinalIgnoreCase) ||
            v.Description.Contains("wireguard", StringComparison.OrdinalIgnoreCase) ||
            v.Description.Contains("tailscale", StringComparison.OrdinalIgnoreCase) ||
            v.Description.Contains("clash", StringComparison.OrdinalIgnoreCase) ||
            v.Description.Contains("tap", StringComparison.OrdinalIgnoreCase) ||
            v.GatewayIPv4s.Length > 0);

        var summary = BuildSummary(recommended, proxyEnabled, tunDetected, fakeIpDetected);

        return new HostNetworkReport(
            PhysicalAdapters: [.. physical],
            VirtualOrTunnelAdapters: [.. virtuals],
            RecommendedPhysicalIfIndex: recommended?.IfIndex,
            RecommendedPhysicalName: recommended is null ? null : $"{recommended.Name} ({recommended.Description})",
            SystemProxyEnabled: proxyEnabled,
            SystemProxyServer: proxyServer,
            HostTunnelDetected: tunDetected,
            FakeIpDetected: fakeIpDetected,
            CoexistenceSummary: summary);
    }

    public static bool IsVirtualAdapter(string name, string description, NetworkInterfaceType type)
    {
        if (type is NetworkInterfaceType.Tunnel or NetworkInterfaceType.Loopback) return true;
        var combined = $"{name} {description}";
        return VirtualKeywords.Any(k => combined.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    private static (bool enabled, string server) ReadCurrentUserSystemProxy()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            var enabled = Convert.ToInt32(key?.GetValue("ProxyEnable") ?? 0) != 0;
            var server = key?.GetValue("ProxyServer")?.ToString() ?? "";
            return (enabled, server);
        }
        catch
        {
            return (false, "");
        }
    }

    private static string BuildSummary(AdapterSnapshot? recommended, bool proxyEnabled, bool tunDetected, bool fakeIpDetected)
    {
        if (recommended is null)
            return "未检测到带有默认网关的活跃物理 IPv4 网卡（若在虚拟机来宾系统中仅存在 Hyper-V/VMware/VirtualBox 虚拟网卡，则不满足物理网卡直出绑定前提，仅可执行 Phase 1A 离线生命周期与静态隔离验证；受管网络链路需使用具备物理网卡或直通网卡的隔离测试机）。";

        var notes = new List<string> { $"已识别物理出站网卡：{recommended.Name} (IfIndex={recommended.IfIndex})" };
        if (proxyEnabled) notes.Add("主账户已开启系统代理（独立网关将绕过系统代理直接绑定物理网卡）");
        if (tunDetected) notes.Add("检测到宿主虚拟网卡/TUN（启动前需实测物理网卡直出连通性与 WFP 冲突）");
        if (fakeIpDetected) notes.Add("检测到 Fake-IP 网段（198.18.0.0/15），网关第一跳域名将使用物理网卡独立引导解析");
        return string.Join("；", notes) + "。";
    }
}
