using System.Text.RegularExpressions;

namespace ClaudeZone.Core.Security;

/// <summary>
/// Comprehensive credential, header, cookie, token, SID, and user-path redactor (CZ-06).
/// </summary>
public static partial class Redaction
{
    // Matches http://user:pass@, socks5://:pass@ (empty username!), https://token@
    [GeneratedRegex(@"(?i)(https?|socks5h?)://([^@\s/]*):([^@\s/]+)@", RegexOptions.Compiled)]
    private static partial Regex ProxyCredentialRegex();

    [GeneratedRegex(@"(?i)(https?|socks5h?)://([^:@\s/]+)@", RegexOptions.Compiled)]
    private static partial Regex ProxyUserOnlyRegex();

    // Matches Authorization, Proxy-Authorization, Cookie, Set-Cookie, x-api-key headers
    [GeneratedRegex(@"(?im)^(\s*(?:Proxy-Authorization|Authorization|Cookie|Set-Cookie|X-Api-Key|Api-Key)\s*:\s*).+$", RegexOptions.Compiled)]
    private static partial Regex SensitiveHeaderLineRegex();

    [GeneratedRegex(@"(?i)((?:Proxy-Authorization|Authorization)\s*:\s*(?:Basic|Bearer|Digest)\s+)[^\s""',;]+", RegexOptions.Compiled)]
    private static partial Regex InlineAuthHeaderRegex();

    [GeneratedRegex(@"(?i)((?:Cookie|Set-Cookie|x-api-key)\s*[:=]\s*)[^\r\n""]+", RegexOptions.Compiled)]
    private static partial Regex InlineCookieOrApiKeyRegex();

    [GeneratedRegex(@"(?i)([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|key|password|pass|pwd|secret|auth|session)=)[^&\s""']+", RegexOptions.Compiled)]
    private static partial Regex QuerySecretRegex();

    [GeneratedRegex(@"(?i)(""(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|x-api-key|cookie|proxyPassword|accountPassword|encryptedSecretsBase64)""\s*:\s*"")[^""]*("")", RegexOptions.Compiled)]
    private static partial Regex JsonSecretRegex();

    [GeneratedRegex(@"(?i)\b(access_token|refresh_token|x-api-key|api_key|password|cookie)\s*=\s*[^\s;,&""']+", RegexOptions.Compiled)]
    private static partial Regex KeyValueSecretRegex();

    // Redact real Windows user SIDs (S-1-5-21-...) and user profile paths (C:\Users\<name>) in exported diagnostics
    [GeneratedRegex(@"S-1-5-21-\d+-\d+-\d+-\d+", RegexOptions.Compiled)]
    private static partial Regex DomainOrMachineSidRegex();

    [GeneratedRegex(@"(?i)([A-Z]:\\Users\\)([^\\/:*?""<>|\r\n]+)", RegexOptions.Compiled)]
    private static partial Regex WindowsUserProfilePathRegex();

    public static string SanitizeText(string? input, bool redactIdentityPaths = false)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        var text = ProxyCredentialRegex().Replace(input, "$1://***:***@");
        text = ProxyUserOnlyRegex().Replace(text, "$1://***@");
        text = SensitiveHeaderLineRegex().Replace(text, "$1***");
        text = InlineAuthHeaderRegex().Replace(text, "$1***");
        text = InlineCookieOrApiKeyRegex().Replace(text, "$1***");
        text = QuerySecretRegex().Replace(text, "$1***");
        text = JsonSecretRegex().Replace(text, "$1***$2");
        text = KeyValueSecretRegex().Replace(text, "$1=***");

        if (redactIdentityPaths)
        {
            text = DomainOrMachineSidRegex().Replace(text, "S-1-5-21-[REDACTED]");
            text = WindowsUserProfilePathRegex().Replace(text, "$1<USER>");
        }
        return text;
    }

    public static string SafeError(Exception error)
    {
        return error switch
        {
            UnauthorizedAccessException =>
                "权限不足或访问被系统拒绝。请确认是否已以管理员身份运行，且目标路径未被安全软件锁定。",
            System.Net.Sockets.SocketException sock =>
                $"网络套接字操作失败（SOCKET_{sock.NativeErrorCode} · {sock.SocketErrorCode}）。请检查端口是否被占用或是否与本机 VPN/防火墙策略冲突。",
            System.ComponentModel.Win32Exception w32 =>
                $"系统底层调用失败（Windows 0x{unchecked((uint)w32.NativeErrorCode):X8} · {SanitizeText(w32.Message)}）。请核对管理员权限与系统策略状态。",
            TimeoutException =>
                "等待策略服务或网关响应超时。请检查服务状态及链路连通性后重试。",
            ArgumentException arg =>
                $"参数或路径校验未通过：{SanitizeText(arg.Message)}",
            InvalidOperationException inv =>
                $"前置条件未满足：{SanitizeText(inv.Message)}",
            _ =>
                $"执行中断（{error.GetType().Name}）：{SanitizeText(error.Message)}"
        };
    }
}
