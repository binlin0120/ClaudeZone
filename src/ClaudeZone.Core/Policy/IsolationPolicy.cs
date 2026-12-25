using System.Net;
using System.Net.Sockets;

namespace ClaudeZone.Core.Policy;

public enum WorkspaceMode
{
    SingleAccountSoft,
    DualAccountStandard,
    DualAccountDeep
}

public enum NetworkIsolationTier
{
    ExplicitProxySoft,
    KernelWfpSidStrong
}

public static class IsolationPolicy
{
    public static NetworkIsolationTier GetIsolationTier(WorkspaceMode mode) => mode switch
    {
        WorkspaceMode.SingleAccountSoft => NetworkIsolationTier.ExplicitProxySoft,
        WorkspaceMode.DualAccountStandard => NetworkIsolationTier.KernelWfpSidStrong,
        WorkspaceMode.DualAccountDeep => NetworkIsolationTier.KernelWfpSidStrong,
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown workspace mode.")
    };

    public static string GetIsolationTierDisplayName(WorkspaceMode mode) => GetIsolationTier(mode) switch
    {
        NetworkIsolationTier.ExplicitProxySoft => "显式代理级软隔离（不承诺同路径浏览器/公共命令行工具的内核级 WFP 兜底）",
        NetworkIsolationTier.KernelWfpSidStrong => "WFP 账户级内核强隔离（按专用账户 SID 持久阻断 + 动态放行）",
        _ => "未知"
    };

    /// <summary>
    /// Detects Clash / Mihomo / Sing-box Fake-IP benchmark range (198.18.0.0/15, RFC 2544).
    /// </summary>
    public static bool IsFakeIpRange(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = address.GetAddressBytes();
        return b[0] == 198 && b[1] is 18 or 19;
    }

    /// <summary>
    /// Strict public unicast IPv4 validator. Rejects IPv6, loopback, RFC1918, CGNAT,
    /// link-local, documentation ranges, multicast, reserved, and Fake-IP (198.18.0.0/15).
    /// </summary>
    public static bool IsPublicIPv4(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = address.GetAddressBytes();
        if (b[0] is 0 or 10 or 127 || b[0] >= 224) return false;
        if (b[0] == 100 && b[1] is >= 64 and <= 127) return false; // RFC 6598 CGNAT
        if (b[0] == 169 && b[1] == 254) return false;              // Link-local
        if (b[0] == 172 && b[1] is >= 16 and <= 31) return false;  // RFC 1918
        if (b[0] == 192 && (b[1] == 168 || (b[1] == 0 && b[2] is 0 or 2))) return false;
        if (b[0] == 198 && (b[1] is 18 or 19 || (b[1] == 51 && b[2] == 100))) return false; // Fake-IP & TEST-NET-2
        if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false; // TEST-NET-3
        return true;
    }

    public static bool TryParsePublicIPv4(string? text, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(text)) return false;
        if (!IPAddress.TryParse(text.Trim(), out var parsed)) return false;
        if (!IsPublicIPv4(parsed)) return false;
        address = parsed;
        return true;
    }

    public static string[] ValidatePublicIPv4Endpoints(IEnumerable<string> values)
    {
        var list = values
            .Select(v => v?.Trim() ?? "")
            .Where(v => v.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        if (list.Length == 0 || list.Any(v => !TryParsePublicIPv4(v, out _)))
        {
            throw new ArgumentException(
                "隔离模式仅接受经过核验的公网 IPv4 地址；回环、局域网、链路本地、IPv6 及 Fake-IP（198.18.0.0/15）不可作为固定出口或第一跳公网地址。");
        }

        return list;
    }
}
