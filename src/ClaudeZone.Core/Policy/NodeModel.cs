using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ClaudeZone.Core.Security;

namespace ClaudeZone.Core.Policy;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProxyProtocol
{
    Http,
    Https,
    Socks5,
    Ss, Vmess, Vless, Trojan
}

public sealed record ProxyEndpoint(
    string Name,
    ProxyProtocol Protocol,
    string Host,
    int Port,
    string? Username = null,
    string? Password = null)
{
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Host) || Host.Length > 253 ||
            Host.IndexOfAny(['\r', '\n', '\0', ' ', '/', '\\', '@']) >= 0)
        {
            throw new ArgumentException("节点主机地址包含非法字符或为空。");
        }
        if (Port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(Port), "节点端口必须在 1-65535 之间。");
        }
        if (IPAddress.TryParse(Host, out var ip))
        {
            if (IsolationPolicy.IsFakeIpRange(ip))
                throw new ArgumentException("节点主机地址位于 Fake-IP 网段（198.18.0.0/15），拒绝使用。");
            if (!IsolationPolicy.IsPublicIPv4(ip))
                throw new ArgumentException("IP 形式的上游节点必须为公网 IPv4，禁止指向本机回环或私网代理。");
        }
    }

    public bool SameConnection(ProxyEndpoint other) => Protocol == other.Protocol && Port == other.Port &&
        string.Equals(Host, other.Host, StringComparison.OrdinalIgnoreCase) &&
        (Username ?? "") == (other.Username ?? "") && (Password ?? "") == (other.Password ?? "");

    public string RedactedSummary()
    {
        var authFlag = !string.IsNullOrEmpty(Username) || !string.IsNullOrEmpty(Password) ? " (含认证)" : "";
        return $"{Name} [{Protocol.ToString().ToUpperInvariant()}://{Host}:{Port}{authFlag}]";
    }
}

public sealed record ChainRoute(
    string RouteId,
    string Name,
    ProxyEndpoint FirstHop,
    ProxyEndpoint? FinalHop,
    string ExpectedExitIPv4,
    string? ExpectedCountry = null,
    string? ExpectedCity = null,
    string? ExpectedWindowsTimeZone = null)
{
    public bool IsChained => FinalHop is not null;

    public string CredentialKey()
    {
        // Match route IDs case-insensitively without stripping punctuation. Never hash password fields.
        static object? Identity(ProxyEndpoint? hop) => hop is null ? null :
            new { hop.Protocol, Host = hop.Host.ToUpperInvariant(), hop.Port, hop.Username };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            Id = RouteId.ToUpperInvariant(), First = Identity(FirstHop), Last = Identity(FinalHop)
        });
        return "cz73-" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes))[..48];
    }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(RouteId))
            throw new ArgumentException("线路 RouteId 不能为空。");
        FirstHop.Validate();
        FinalHop?.Validate();
        if (!IsolationPolicy.TryParsePublicIPv4(ExpectedExitIPv4, out _))
            throw new ArgumentException("预期固定出口必须是合法公网 IPv4 地址。");
    }
}

public sealed record BatchNodeParseResult(
    ProxyEndpoint[] ParsedEndpoints,
    string[] RejectedLines)
{
    public Dictionary<int, ProxyEndpoint> Upstream { get; } = [];
}

/// <summary>
/// Persisted route definition storing NO plaintext passwords; credentials live strictly in DpapiSecretVault (CZ-06 / CZ-29).
/// </summary>
public sealed record SavedRouteRecord(
    string RouteId,
    string DisplayName,
    ProxyProtocol FirstHopProtocol,
    string FirstHopHost,
    int FirstHopPort,
    string? FirstHopUsername,
    ProxyProtocol? FinalHopProtocol,
    string? FinalHopHost,
    int FinalHopPort,
    string? FinalHopUsername,
    string ExpectedExitIPv4,
    string? ExpectedCountry,
    string? ExpectedCity,
    string? ExpectedWindowsTimeZone,
    bool IsBackupRoute,
    int? LastLatencyMs,
    DateTimeOffset? LastVerifiedUtc,
    string? LastVerifiedExitIPv4,
    string? SecretVaultId);

public static partial class NodeUriParser
{
    /// <summary>
    /// Parses explicit proxy URI: http://, https://, socks5:// (with optional user:pass@ and #name).
    /// </summary>
    public static ProxyEndpoint Parse(string uriText, string? fallbackName = null)
    {
        if (string.IsNullOrWhiteSpace(uriText))
            throw new ArgumentException("节点链接为空。");

        var trimmed = uriText.Trim();
        if (!trimmed.Contains("://") && trimmed.Count(c => c == ':') >= 3)
        {
            var plainProtocol = ProxyProtocol.Http;
            var labelEnd = trimmed.IndexOfAny([':', '：']);
            var label = trimmed[..labelEnd].Trim().ToLowerInvariant();
            if (label is "http/https" or "http" or "https" or "socks5")
            {
                plainProtocol = label switch { "https" => ProxyProtocol.Https, "socks5" => ProxyProtocol.Socks5, _ => ProxyProtocol.Http };
                trimmed = trimmed[(labelEnd + 1)..].Trim();
            }
            var fields = trimmed.Split(':', 4);
            if (fields.Length != 4 || Uri.CheckHostName(fields[0]) is not (UriHostNameType.Dns or UriHostNameType.IPv4) ||
                !int.TryParse(fields[1], out var plainPort) || fields[2].Length == 0 || fields[3].Length == 0 || trimmed.Any(char.IsControl))
                throw new InvalidDataException("请使用 服务器:端口:账号:密码 的格式。");
            var node = new ProxyEndpoint(fallbackName ?? fields[0], plainProtocol, fields[0], plainPort, fields[2], fields[3]);
            node.Validate();
            return node;
        }
        if (trimmed.Split("://", 2)[0].ToLowerInvariant() is "vmess" or "vless" or "ss" or "trojan")
            return ParseShare(trimmed, fallbackName);
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            throw new ArgumentException("节点链接格式无效。");

        if (uri.AbsolutePath is not ("" or "/") || !string.IsNullOrEmpty(uri.Query))
            throw new ArgumentException("请在“订阅链接”中读取订阅。");

        var protocol = uri.Scheme.ToLowerInvariant() switch
        {
            "http" => ProxyProtocol.Http,
            "https" => ProxyProtocol.Https,
            "socks5" or "socks5h" => ProxyProtocol.Socks5,
            _ => throw new NotSupportedException($"暂不支持该节点协议：{uri.Scheme}（请检查节点类型）。")
        };

        string? user = null;
        string? pass = null;
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            var idx = uri.UserInfo.IndexOf(':');
            if (idx >= 0)
            {
                user = Uri.UnescapeDataString(uri.UserInfo[..idx]);
                pass = Uri.UnescapeDataString(uri.UserInfo[(idx + 1)..]);
            }
            else
            {
                user = Uri.UnescapeDataString(uri.UserInfo);
            }
        }

        var fragmentName = !string.IsNullOrEmpty(uri.Fragment)
            ? Uri.UnescapeDataString(uri.Fragment.TrimStart('#')).Trim()
            : "";
        var name = !string.IsNullOrWhiteSpace(fragmentName)
            ? fragmentName
            : (!string.IsNullOrWhiteSpace(fallbackName) ? fallbackName : $"{uri.Host}:{uri.Port}");

        if (name.Length > 150 || name.Any(char.IsControl) || name.Contains("://") || name.Contains("token=",StringComparison.OrdinalIgnoreCase)) name = fallbackName ?? uri.Host;
        var port = uri.IsDefaultPort
            ? protocol switch
            {
                ProxyProtocol.Http => 80,
                ProxyProtocol.Https => 443,
                ProxyProtocol.Socks5 => 1080,
                _ => -1
            }
            : uri.Port;

        var endpoint = new ProxyEndpoint(name, protocol, uri.Host, port, user, pass);
        endpoint.Validate();
        return endpoint;
    }


}

public sealed class SavedRouteStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly string _routesPath;

    public SavedRouteStore(string routesPath)
    {
        _routesPath = Path.GetFullPath(routesPath);
    }

    public List<SavedRouteRecord> LoadAll()
    {
        if (!File.Exists(_routesPath)) return [];
        var json = File.ReadAllText(_routesPath, Encoding.UTF8);
        return JsonSerializer.Deserialize<List<SavedRouteRecord>>(json, JsonOpts) ?? [];
    }

    // An upstream address does not identify the observed egress. Validate before touching the vault.
    public async Task ImportAsync(string id, ProxyEndpoint endpoint, string expectedExit, bool backup,
        Func<string, Task<string>> storeSecret)
    {
        var route = new ChainRoute(id, id, endpoint, null, expectedExit);
        route.Validate();
        string? key = null;
        if (!string.IsNullOrEmpty(endpoint.Password) || !string.IsNullOrEmpty(endpoint.Username))
        {
            key = route.CredentialKey();
            if (string.IsNullOrWhiteSpace(await storeSecret(key)))
                throw new IOException("凭据未写入，线路未保存。");
        }
        Save(new SavedRouteRecord(id, string.IsNullOrWhiteSpace(endpoint.Name) ? id : endpoint.Name,
            endpoint.Protocol, endpoint.Host, endpoint.Port, null, null, null, 0, null,
            expectedExit, null, null, null, backup, null, null, null, key));
    }

    public void Save(SavedRouteRecord route)
    {
        if (string.IsNullOrWhiteSpace(route.RouteId))
            throw new ArgumentException("RouteId 不能为空。");
        var list = LoadAll();
        list.RemoveAll(r => string.Equals(r.RouteId, route.RouteId, StringComparison.OrdinalIgnoreCase));
        list.Add(route);
        WriteAtomic(list);
    }

    public bool Delete(string routeId)
    {
        var list = LoadAll();
        var removed = list.RemoveAll(r => string.Equals(r.RouteId, routeId, StringComparison.OrdinalIgnoreCase));
        if (removed > 0) WriteAtomic(list);
        return removed > 0;
    }

    private void WriteAtomic(List<SavedRouteRecord> list)
    {
        var dir = Path.GetDirectoryName(_routesPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = _routesPath + ".tmp";
        var json = JsonSerializer.Serialize(list, JsonOpts);
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        using (var sw = new StreamWriter(fs, new UTF8Encoding(false)))
        {
            sw.Write(json);
            sw.Flush();
            fs.Flush(true);
        }
        File.Move(tmp, _routesPath, overwrite: true);
    }
}
