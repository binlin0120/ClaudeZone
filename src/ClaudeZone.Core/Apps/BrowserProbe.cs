using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.Core.Apps;

public sealed record BrowserObservation(string Ip, string Language, string Zone)
{
    private bool ZoneMatches(RegionEnvironmentTemplate template) =>
        Zone.Equals(template.IanaTimeZoneId, StringComparison.OrdinalIgnoreCase) ||
        SystemRegions.MapsTo(Zone, template.WindowsTimeZoneId);

    public string Summary(RegionEnvironmentTemplate template, BrowserExitConfirmationEvidence evidence) =>
        !evidence.MatchesMeasuredExit ? "出口不符" :
        !ZoneMatches(template) ? "时区不符" :
        evidence.Status == VerificationStatus.Passed ? "三项一致" : "网页语言不符";

    public BrowserExitConfirmationEvidence Compare(string measured, RegionEnvironmentTemplate template, string route, long epoch)
    {
        var evidence = ChromeWorkspaceManager.CompareBrowserExit(Ip, measured, Language, Zone, route, epoch);
        var expected = template.DisplayLanguageTag;
        var languageMatches = Language.Equals(expected, StringComparison.OrdinalIgnoreCase) ||
            Language.Equals(expected.Split('-')[0], StringComparison.OrdinalIgnoreCase);
        var differences = new List<string>();
        if (!evidence.MatchesMeasuredExit) differences.Add($"出口应为 {measured}");
        if (!languageMatches) differences.Add($"语言应为 {expected}");
        if (!ZoneMatches(template)) differences.Add($"时区应为 {template.IanaTimeZoneId}。请在主账户的「环境切换」应用所选城市的时间规则，再回到这里重新检查");
        var summary = $"{Ip} · {Language} · {Zone}";
        return evidence with {
            Status = differences.Count == 0 ? VerificationStatus.Passed : VerificationStatus.Failed,
            StatusNote = differences.Count == 0 ? $"三项一致 · {summary}" : $"实测 {summary}。{string.Join("，", differences)}。"
        };
    }
}

public static class BrowserProbe
{
    // Read the IP as a plain-text page so verification does not depend on CORS.
    private const string Page = """
        <body><script>
        document.body.textContent=['CZ1',navigator.language,Intl.DateTimeFormat().resolvedOptions().timeZone,'END'].join('|');
        </script>
        """;

    internal static BrowserObservation Parse(string addressDom, string localeDom)
    {
        var address = Regex.Match(addressDom, @"\A\s*<html><head>(?:<meta [^<>]*>)?</head><body><pre(?: style=""[^""<>]*"")?>\s*([0-9.]{7,15})\s*</pre></body></html>\s*\z",
            RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
        var locale = Regex.Match(localeDom, @"\A\s*<html><head></head><body>CZ1\|([a-zA-Z0-9-]{2,35})\|([a-zA-Z0-9_+/-]{1,70})\|END\s*</body></html>\s*\z",
            RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
        if (!address.Success || !locale.Success || !IsolationPolicy.TryParsePublicIPv4(address.Groups[1].Value, out var ip) || ip.ToString() != address.Groups[1].Value)
            throw new InvalidDataException("浏览器未返回完整的公网出口和环境信息。");
        return new(ip.ToString(), locale.Groups[1].Value, locale.Groups[2].Value);
    }

    public static async Task<BrowserObservation> RunAsync(ushort port, RegionEnvironmentTemplate template, bool alternate, CancellationToken ct, bool edge = false)
    {
        var exe = ChromeWorkspaceManager.DetectBrowser(edge).ExecutablePath ?? throw new FileNotFoundException("未找到所选浏览器。");
        var target = alternate ? "https://ipv4.icanhazip.com/" : "https://api.ipify.org/";
        var url = "data:text/html;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(Page));
        var address = await DumpAsync(exe, port, template.DisplayLanguageTag, target, ct);
        var locale = await DumpAsync(exe, port, template.DisplayLanguageTag, url, ct);
        return Parse(address, locale);
    }

    internal static async Task<string> DumpAsync(string exe, ushort port, string language, string url, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var folder = Directory.CreateTempSubdirectory("ClaudeZone-Probe-");
        try
        {
            var args = "--headless --disable-gpu --disable-extensions --disable-sync --dump-dom " +
                ChromeWorkspaceManager.BuildHardenedLaunchArguments(folder.FullName, port, language, url);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(16));
            using var child = Process.Start(new ProcessStartInfo(exe, args) {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8
            }) ?? throw new IOException();
            try
            {
                var buffer = new char[4096];
                var n = await child.StandardOutput.ReadBlockAsync(buffer.AsMemory(), deadline.Token).AsTask().WaitAsync(deadline.Token);
                if (n == buffer.Length) throw new InvalidDataException();
                await child.WaitForExitAsync(deadline.Token);
                if (child.ExitCode != 0) throw new IOException();
                return new string(buffer, 0, n);
            }
            finally
            {
                if (!child.HasExited)
                {
                    try { child.Kill(entireProcessTree: true); await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2)); }
                    catch (Exception e) { Debug.WriteLine(e.GetType().Name); }
                }
            }
        }
        finally
        {
            for (var attempt = 0; attempt < 4; attempt++)
            {
                try { folder.Delete(true); break; }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                { Debug.WriteLine(e.GetType().Name); await Task.Delay(150); }
            }
        }
    }
}
