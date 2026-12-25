using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace ClaudeZone.Core.Environment;

/// <summary>Read-only local W32Time status. Never change or contact a time peer from the app.</summary>
public sealed record WindowsTimeSample(double? OffsetSeconds, string Detail)
{
    private const int MaxAgeSeconds = 3600;

    [DllImport("kernel32.dll")]
    private static extern uint GetOEMCP();

    public static async Task<WindowsTimeSample> ReadAsync()
    {
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(System.Environment.SystemDirectory, "w32tm.exe"),
                "/query /status /verbose")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
                StandardOutputEncoding = CodePagesEncodingProvider.Instance.GetEncoding((int)GetOEMCP()) ?? Encoding.UTF8
            };
            using var process = Process.Start(psi);
            if (process is null) return new(null, "无法启动本机时间查询");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            var text = process.StandardOutput.ReadToEndAsync(timeout.Token);
            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                var output = await text.ConfigureAwait(false);
                return process.ExitCode == 0 ? Parse(output) : new(null, $"W32Time 查询失败 ({process.ExitCode})");
            }
            catch (OperationCanceledException)
            {
                if (!process.HasExited) process.Kill();
                return new(null, "W32Time 查询超时");
            }
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or System.ComponentModel.Win32Exception
                                  or UnauthorizedAccessException or ArgumentException)
        {
            return new(null, "W32Time 状态不可读");
        }
    }

    public static WindowsTimeSample Parse(string status)
    {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in status.Split('\n'))
        {
            var i = line.IndexOfAny([':', '：']);
            if (i > 0 && !fields.TryAdd(line[..i].Trim(), line[(i + 1)..].Trim()))
                return new(null, "W32Time 重复字段");
        }
        string Value(string en, string zh, string ja)
        {
            var matches = new[] { en, zh, ja }.Where(fields.ContainsKey).ToArray();
            return matches.Length == 1 ? fields[matches[0]] : "";
        }
        int Number(string en, string zh, string ja) =>
            int.TryParse(Value(en, zh, ja).Split([' ', '(', '（'])[0], out var n) ? n : -1;
        static double Seconds(string s) => s.EndsWith('s') &&
            double.TryParse(s[..^1].Replace(',', '.'), NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint,
                CultureInfo.InvariantCulture, out var n) && double.IsFinite(n) ? n : double.NaN;

        var source = Value("Source", "源", "ソース").Split(',')[0].Trim();
        if (Number("Leap Indicator", "Leap 指示符", "閏インジケーター") is not (0 or 1 or 2) ||
            Number("Stratum", "层次", "階層") is < 1 or > 15 || Number("Last Sync Error", "上次同步错误", "最終同期エラー") != 0 ||
            Uri.CheckHostName(source) == UriHostNameType.Unknown ||
            source.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            source.Equals(System.Environment.MachineName, StringComparison.OrdinalIgnoreCase) ||
            (System.Net.IPAddress.TryParse(source, out var ip) && System.Net.IPAddress.IsLoopback(ip)))
            return new(null, "Windows 尚未确认外部时间同步");

        var age = Seconds(Value("Time since Last Good Sync Time", "上次成功同步时间后的时间", "最終正常同期時刻からの時間"));
        var offset = Seconds(Value("Phase Offset", "相位偏移", "フェーズ オフセット"));
        if (!double.IsFinite(age) || age < 0 || age > MaxAgeSeconds)
            return new(null, "上次同步时间未知或已超过 1 小时");
        if (!double.IsFinite(offset)) return new(null, "无法读取时间偏差");
        return new(offset, $"时间偏差 {offset:F3} 秒，{age:F0} 秒前同步");
    }
}
