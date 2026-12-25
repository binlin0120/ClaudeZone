using System.Diagnostics;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.Core.Apps;

public sealed record ChromeInstallationInfo(
    bool Installed,
    string? ExecutablePath,
    string? Version,
    string InstallScope);

public sealed record BrowserExitConfirmationEvidence(
    string ConfirmedExitIPv4,
    string? MeasuredGatewayExitIPv4,
    string BrowserLanguage,
    string BrowserTimeZone,
    DateTimeOffset ConfirmedUtc,
    bool MatchesMeasuredExit,
    VerificationStatus Status,
    string StatusNote,
    string? BoundRouteId = null,
    long BoundEpoch = 0);

/// <summary>
/// Manages dedicated Google Chrome profile with DNS pre-resolution leak protection (V1.1 Ch.12 &amp; R06).
/// NEVER modifies user's daily Chrome profile or imports daily cookies/history.
/// Rectified for CZ-25 &amp; CZ-26:
/// - Rejects confirmation when measuredGatewayExitIp is null/empty/invalid (NEVER substitutes ExpectedExitBox!).
/// - Binds confirmation to RouteId &amp; EvidenceEpoch so config/route changes immediately invalidate it.
/// </summary>
public static class ChromeWorkspaceManager
{
    public static ChromeInstallationInfo DetectChrome() => DetectBrowser(false);

    public static ChromeInstallationInfo DetectBrowser(bool edge)
    {
        var relative = edge ? @"Microsoft\Edge\Application\msedge.exe" : @"Google\Chrome\Application\chrome.exe";
        var candidates = new (string Path, string Scope)[]
        {
            (Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ProgramFiles), relative), "系统级 (Program Files)"),
            (Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ProgramFilesX86), relative), "系统级 (Program Files x86)"),
            (Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData), relative), "当前用户级 (LocalAppData)")
        };

        foreach (var (path, scope) in candidates)
        {
            if (!File.Exists(path)) continue;
            string? ver = null;
            try { ver = FileVersionInfo.GetVersionInfo(path).ProductVersion; } catch { }
            return new ChromeInstallationInfo(true, path, ver, scope);
        }

        return new ChromeInstallationInfo(false, null, null, "未安装");
    }

    public static string BuildHardenedLaunchArguments(
        string isolatedProfileDir,
        ushort gatewayLoopbackPort,
        string languageTag,
        string? initialUrl = null)
    {
        if (string.IsNullOrWhiteSpace(isolatedProfileDir))
            throw new ArgumentException("专用 Chrome 用户目录不能为空。");
        if (gatewayLoopbackPort == 0)
            throw new ArgumentOutOfRangeException(nameof(gatewayLoopbackPort));

        var safeLang = string.IsNullOrWhiteSpace(languageTag) ? "en-US" : languageTag.Trim();
        if (!System.Text.RegularExpressions.Regex.IsMatch(safeLang, @"\A[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8}){0,3}\z"))
            throw new ArgumentException("无法识别浏览器语言。", nameof(languageTag));
        var menuLanguage = safeLang switch { "ja-JP" => "ja", "de-DE" => "de", "en-SG" => "en-US", _ => safeLang };
        var args = new List<string>
        {
            $"--user-data-dir=\"{Path.GetFullPath(isolatedProfileDir)}\"",
            $"--proxy-server=\"http://127.0.0.1:{gatewayLoopbackPort}\"",
            "--host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\"",
            $"--lang={menuLanguage}",
            $"--accept-lang={safeLang}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-features=AsyncDns",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp"
        };

        if (!string.IsNullOrWhiteSpace(initialUrl))
            args.Add($"\"{initialUrl}\"");

        return string.Join(" ", args);
    }

    public static BrowserExitConfirmationEvidence CompareBrowserExit(
        string observedBrowserIp,
        string? measuredGatewayExitIp,
        string browserLanguage,
        string browserTimeZone,
        string? boundRouteId = null,
        long boundEpoch = 0)
    {
        var obsTrimmed = (observedBrowserIp ?? "").Trim();
        var measTrimmed = (measuredGatewayExitIp ?? "").Trim();

        if (string.IsNullOrWhiteSpace(measTrimmed) || !IsolationPolicy.TryParsePublicIPv4(measTrimmed, out var measIp))
        {
            return new BrowserExitConfirmationEvidence(
                ConfirmedExitIPv4: obsTrimmed,
                MeasuredGatewayExitIPv4: null,
                BrowserLanguage: browserLanguage,
                BrowserTimeZone: browserTimeZone,
                ConfirmedUtc: DateTimeOffset.UtcNow,
                MatchesMeasuredExit: false,
                Status: VerificationStatus.PendingConfirmation,
                StatusNote: "拒绝确认：尚无受管服务/网关实测的固定出口 IP，禁止用预期值或默认框内容伪造一致！",
                BoundRouteId: boundRouteId,
                BoundEpoch: boundEpoch);
        }

        if (!IsolationPolicy.TryParsePublicIPv4(obsTrimmed, out var obsIp))
        {
            return new BrowserExitConfirmationEvidence(
                ConfirmedExitIPv4: obsTrimmed,
                MeasuredGatewayExitIPv4: measTrimmed,
                BrowserLanguage: browserLanguage,
                BrowserTimeZone: browserTimeZone,
                ConfirmedUtc: DateTimeOffset.UtcNow,
                MatchesMeasuredExit: false,
                Status: VerificationStatus.Failed,
                StatusNote: $"拦截：浏览器观测 IP（{obsTrimmed}）不是合法公网 IPv4。",
                BoundRouteId: boundRouteId,
                BoundEpoch: boundEpoch);
        }

        var matches = obsIp.Equals(measIp);
        var note = matches
            ? $"浏览器出口 IP（{obsTrimmed}）与受管网关独立实测固定出口（{measTrimmed}）一致。"
            : $"拦截：浏览器出口（{obsTrimmed}）与网关实测出口（{measTrimmed}）不一致。";

        return new BrowserExitConfirmationEvidence(
            ConfirmedExitIPv4: obsTrimmed,
            MeasuredGatewayExitIPv4: measTrimmed,
            BrowserLanguage: browserLanguage,
            BrowserTimeZone: browserTimeZone,
            ConfirmedUtc: DateTimeOffset.UtcNow,
            MatchesMeasuredExit: matches,
            Status: matches ? VerificationStatus.Passed : VerificationStatus.Failed,
            StatusNote: note,
            BoundRouteId: boundRouteId,
            BoundEpoch: boundEpoch);
    }
}
