using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace ClaudeZone.Core.Environment;

public sealed record TimeZoneComplianceReport(
    bool IsCompliant,
    string CurrentWindowsTimeZoneId,
    string ExpectedWindowsTimeZoneId,
    bool AutoTimeZoneServiceDisabled,
    bool W32TimeRunning,
    bool DstSettingMatches,
    double? ClockDriftSeconds,
    TimeSpan ExpectedCurrentOffset,
    TimeSpan ActualCurrentOffset,
    string Detail);

/// <summary>
/// Read-only Windows environment inspector and safe explicit writers (CZ-20, CZ-22, CZ-24).
/// - CZ-22: Records real existence & read errors instead of silently fabricating defaults;
/// - CZ-24: Compliance checks TimeZoneID + AutoTzDisabled + actual W32Time running state + DST toggle + UTC clock drift!
/// </summary>
public static class WindowsEnvironmentInspector
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceRunning = 0x00000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceProcessStatus status, int size, out int needed);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceProcessStatus
    {
        public ServiceStatus Status;
        public int ProcessId;
        public uint Flags;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    public static bool? HasDisplayLanguage(string language)
    {
        // User language preferences and typing features alone do not provide Windows UI resources.
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\MUI\UILanguages");
            return key?.GetSubKeyNames().Contains(language, StringComparer.OrdinalIgnoreCase);
        }
        catch (SystemException) { return null; }
    }

    public static EnvironmentSnapshot ReadCurrentSnapshotReadOnly(string? browserLanguage = null)
    {
        var existed = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var errors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        TimeZoneInfo.ClearCachedData();
        var tz = TimeZoneInfo.Local;
        var dynDstDisabled = ReadDynamicDstDisabled(existed, errors);
        var (tzAutoStart, tzAutoExisted) = ReadServiceStartType("tzautoupdate", errors);
        existed["tzautoupdate"] = tzAutoExisted;
        var w32TimeRunning = IsWindowsServiceRunning("W32Time");

        CultureInfo.CurrentCulture.ClearCachedData();
        var currentCulture = CultureInfo.CurrentCulture;
        var uiCulture = CultureInfo.CurrentUICulture;
        var geoId = ReadCurrentUserGeoId(existed, errors);
        var nonUnicode = ReadSystemNonUnicodeLocale(errors);
        var sysUi = ReadSystemPreferredUiLanguage(errors);
        var sid = WindowsIdentity.GetCurrent().User?.Value ?? "";
        var preloads = ReadAllKeyboardPreloads(existed, errors);
        var primaryKbd = preloads.Length > 0 ? preloads[0] : "";
        var prefLangs = ReadCurrentPreferredLanguages(uiCulture.Name, existed, errors);
        var measurement = ReadMeasurementSystem(currentCulture);
        var (proxyEn, proxySrv) = ReadCurrentUserProxy(existed);
        var uiOverride = ReadCurrentUserUiLanguageOverride(existed, errors);

        return new EnvironmentSnapshot(
            CapturedUtc: DateTimeOffset.UtcNow,
            SnapshotLabel: "LiveReadback",
            SystemTimeZoneId: tz.Id,
            DynamicDaylightTimeDisabled: dynDstDisabled,
            AutoTimeZoneDisabled: tzAutoStart == 4,
            TzAutoUpdateOriginalStart: tzAutoStart,
            TzAutoUpdateKeyExisted: tzAutoExisted,
            W32TimeRunning: w32TimeRunning,
            SystemNonUnicodeLocale: nonUnicode,
            SystemPreferredUiLanguage: sysUi,
            AccountSid: sid,
            AccountDisplayLanguage: uiCulture.Name,
            AccountPreferredLanguages: prefLangs,
            AccountCultureName: currentCulture.Name,
            AccountGeoId: geoId,
            AccountKeyboardLayout: primaryKbd,
            AccountKeyboardPreloadList: preloads,
            KeepUsLoginKeyboard: preloads.Any(k => EnvironmentSteps.NormalizeLayout(k) == "00000409"),
            AccountShortDate: currentCulture.DateTimeFormat.ShortDatePattern,
            AccountUses24HourClock: currentCulture.DateTimeFormat.ShortTimePattern.Contains('H'),
            AccountCurrencySymbol: currentCulture.NumberFormat.CurrencySymbol,
            AccountMeasurementSystem: measurement,
            BrowserLanguage: browserLanguage ?? "", // Only a browser observation can supply this.
            OriginalProxyEnabled: proxyEn,
            OriginalProxyServer: proxySrv,
            FieldExistedMap: existed,
            ReadErrors: errors,
            PreferredUiLanguageOverride: uiOverride);
    }

    /// <summary>
    /// Strict CZ-24 compliance check:
    /// Requires TimeZoneID match AND AutoTimeZoneDisabled AND W32TimeRunning AND DST toggle match AND |ClockDrift| <= 30s!
    /// </summary>
    public static TimeZoneComplianceReport CheckTimeZoneCompliance(
        string currentWindowsTzId,
        string expectedWindowsTzId,
        bool autoTzDisabled,
        bool w32TimeRunning,
        DateTimeOffset utcNow,
        bool? dynamicDstDisabled = null,
        bool? expectedObservesDst = null,
        double? observedClockDriftSeconds = null,
        double maxAllowedDriftSeconds = 30.0)
    {
        var expectedTz = TimeZoneInfo.FindSystemTimeZoneById(expectedWindowsTzId);
        var actualTz = TimeZoneInfo.FindSystemTimeZoneById(currentWindowsTzId);
        var expectedOffset = expectedTz.GetUtcOffset(utcNow);
        var actualOffset = actualTz.GetUtcOffset(utcNow);

        var idMatches = string.Equals(actualTz.Id, expectedTz.Id, StringComparison.OrdinalIgnoreCase);
        // A city with no DST still needs its native rules. Forcing DST off can turn
        // the city's IANA identifier into a fixed-offset zone in Chromium.
        var dstMatches = dynamicDstDisabled == false;
        // CZ-24: Unmeasured clock drift (null) MUST NEVER pass as compliant!
        var driftMeasured = observedClockDriftSeconds.HasValue;
        var driftOk = driftMeasured && Math.Abs(observedClockDriftSeconds!.Value) <= maxAllowedDriftSeconds;

        var issues = new List<string>();
        if (!idMatches)
            issues.Add($"系统时区不一致（当前 {actualTz.Id} / UTC{FormatOffset(actualOffset)} ≠ 目标 {expectedTz.Id} / UTC{FormatOffset(expectedOffset)}）");
        if (!autoTzDisabled)
            issues.Add("Windows 自动设置时区（tzautoupdate）未关闭，运行中可能漂移");
        if (!w32TimeRunning)
            issues.Add("Windows 时间同步服务（W32Time）未运行，无法保证 UTC 准确度");
        if (!dstMatches)
            issues.Add("请在主账户的「环境切换」中应用所选城市的时间规则");
        if (!driftMeasured)
            issues.Add("尚未实测系统 UTC 时钟偏差（缺少外部授时源实测值，不能判定合规）");
        else if (!driftOk)
            issues.Add($"系统 UTC 时钟偏差过大（{observedClockDriftSeconds:F1}s > ±{maxAllowedDriftSeconds:F0}s）");

        var compliant = issues.Count == 0;
        var detail = compliant
            ? $"系统时区与时间合规（{actualTz.Id}，按当地规则核算 UTC{FormatOffset(actualOffset)}，自动时区已关且 W32Time 正常）。"
            : "时区与时间未就绪：" + string.Join("；", issues) + "。";

        return new TimeZoneComplianceReport(
            IsCompliant: compliant,
            CurrentWindowsTimeZoneId: actualTz.Id,
            ExpectedWindowsTimeZoneId: expectedTz.Id,
            AutoTimeZoneServiceDisabled: autoTzDisabled,
            W32TimeRunning: w32TimeRunning,
            DstSettingMatches: dstMatches,
            ClockDriftSeconds: observedClockDriftSeconds,
            ExpectedCurrentOffset: expectedOffset,
            ActualCurrentOffset: actualOffset,
            Detail: detail);
    }

    public static FieldWriteOutcome ApplySystemTimeZone(string windowsTimeZoneId)
    {
        // Preserve the independent rule setting on both apply and rollback.
        var errors = new Dictionary<string, string>();
        var disabled = ReadDynamicDstDisabled(new(), errors);
        if (errors.Count != 0) return new(FieldExecutionStatus.Failed, null, "无法读取城市时间规则。");
        return SetTimeZone(windowsTimeZoneId, disabled);
    }

    private static FieldWriteOutcome SetTimeZone(string windowsTimeZoneId, bool disabled)
    {
        _ = TimeZoneInfo.FindSystemTimeZoneById(windowsTimeZoneId);
        var psi = new ProcessStartInfo(Path.Combine(System.Environment.SystemDirectory, "tzutil.exe"))
        {
            ArgumentList = { "/s", disabled ? windowsTimeZoneId + "_dstoff" : windowsTimeZoneId }, UseShellExecute = false, CreateNoWindow = true
        };
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("无法启动 tzutil.exe。");
        if (!proc.WaitForExit(5000))
        {
            TimeZoneInfo.ClearCachedData();
            return new FieldWriteOutcome(FieldExecutionStatus.Failed, null, "等待系统响应超时，时区可能仍在更改，请稍后重新检查。");
        }
        if (proc.ExitCode != 0)
            return new FieldWriteOutcome(FieldExecutionStatus.Failed, null, $"更改时区失败（Windows {proc.ExitCode}）。");

        TimeZoneInfo.ClearCachedData();
        var readback = TimeZoneInfo.Local.Id;
        var errors = new Dictionary<string, string>();
        if (ReadDynamicDstDisabled(new(), errors) != disabled || errors.Count != 0)
            return new(FieldExecutionStatus.Failed, readback, "Windows 未能应用城市时间规则，请重新检查。");
        var ok = string.Equals(readback, windowsTimeZoneId, StringComparison.OrdinalIgnoreCase);
        return new FieldWriteOutcome(ok ? FieldExecutionStatus.AppliedAndVerified : FieldExecutionStatus.Failed, readback,
            ok ? null : $"回读时区 '{readback}' 与目标 '{windowsTimeZoneId}' 不符。");
    }

    public static FieldWriteOutcome SetAutoTimeZoneStartType(int startValue)
    {
        if (startValue is not (2 or 3 or 4))
            return new FieldWriteOutcome(FieldExecutionStatus.Failed, null, "无效的 tzautoupdate 启动类型值。");

        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\tzautoupdate", writable: true);
        if (key is null)
            return new FieldWriteOutcome(FieldExecutionStatus.Failed, null, "未找到 tzautoupdate 服务注册表项。");

        key.SetValue("Start", startValue, RegistryValueKind.DWord);
        var (rb, _) = ReadServiceStartType("tzautoupdate", new Dictionary<string, string>());
        var ok = rb == startValue;
        return new FieldWriteOutcome(ok ? FieldExecutionStatus.AppliedAndVerified : FieldExecutionStatus.Failed,
            rb == 4 ? "已关闭" : "自动", ok ? null : "tzautoupdate 回读不符。");
    }

    public static FieldWriteOutcome ApplyDynamicDaylightTimeDisabled(bool disableDst)
    {
        TimeZoneInfo.ClearCachedData();
        var result = SetTimeZone(TimeZoneInfo.Local.Id, disableDst);
        return result.Status == FieldExecutionStatus.AppliedAndVerified
            ? new(FieldExecutionStatus.AppliedAndVerified, disableDst ? "已关闭" : "已启用", null)
            : new(FieldExecutionStatus.Failed, null, result.Error);
    }

    public static FieldWriteOutcome RestoreAutoTimeZoneKey(int? originalStart, bool keyExisted)
    {
        if (!keyExisted)
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\tzautoupdate", writable: true);
            if (key is null)
                return new FieldWriteOutcome(FieldExecutionStatus.AppliedAndVerified, "自动", null);
            if (key.GetValue("Start") is not null)
                key.DeleteValue("Start", throwOnMissingValue: false);
            return new FieldWriteOutcome(FieldExecutionStatus.AppliedAndVerified, "自动", null);
        }
        return SetAutoTimeZoneStartType(originalStart ?? 3);
    }

    public static bool IsWindowsServiceRunning(string serviceName) => ReadService(serviceName)?.Running == true;

    // Absent or stopped is different from an unreadable service. Never infer a PID from the image name.
    internal static (bool Running, int Pid)? ReadService(string serviceName)
    {
        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero) return null;
        try
        {
            var svc = OpenServiceW(scm, serviceName, ServiceQueryStatus);
            if (svc == IntPtr.Zero) return Marshal.GetLastWin32Error() == 1060 ? (false, 0) : null;
            try
            {
                if (!QueryServiceStatusEx(svc, 0, out var info, Marshal.SizeOf<ServiceProcessStatus>(), out _)) return null;
                return (info.Status.dwCurrentState == ServiceRunning, info.ProcessId);
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    private static bool ReadDynamicDstDisabled(Dictionary<string, bool> existed, Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\TimeZoneInformation");
            var val = key?.GetValue("DynamicDaylightTimeDisabled");
            existed["DynamicDaylightTimeDisabled"] = val is not null;
            return val is not null && Convert.ToInt32(val) != 0;
        }
        catch (Exception ex) { errors["DynamicDaylightTimeDisabled"] = ex.Message; return false; }
    }

    private static (int? Start, bool Existed) ReadServiceStartType(string serviceName, Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}");
            if (key is null) return (null, false);
            var v = key.GetValue("Start");
            return v is null ? (null, true) : (Convert.ToInt32(v), true);
        }
        catch (Exception ex) { errors[serviceName] = ex.Message; return (null, false); }
    }

    private static int? ReadCurrentUserGeoId(Dictionary<string, bool> existed, Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\International\Geo");
            var v = key?.GetValue("Nation")?.ToString();
            existed["AccountGeoId"] = !string.IsNullOrEmpty(v);
            return int.TryParse(v, out var id) ? id : null;
        }
        catch (Exception ex) { errors["AccountGeoId"] = ex.Message; return null; }
    }

    private static string ReadSystemNonUnicodeLocale(Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Nls\Language");
            var hex = key?.GetValue("Default")?.ToString();
            if (!string.IsNullOrEmpty(hex) && int.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var lcid))
                return CultureInfo.GetCultureInfo(lcid).Name;
        }
        catch (Exception ex) { errors["SystemNonUnicodeLocale"] = ex.Message; }
        return "";
    }

    private static string ReadSystemPreferredUiLanguage(Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\MUI\Settings");
            if (key?.GetValue("PreferredUILanguages") is string[] arr && arr.Length > 0)
                return arr[0];
        }
        catch (Exception ex) { errors["SystemPreferredUiLanguage"] = ex.Message; }
        return "";
    }

    private static string[] ReadAllKeyboardPreloads(Dictionary<string, bool> existed, Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Keyboard Layout\Preload");
            if (key is null) { existed["KeyboardPreload"] = false; return []; }
            existed["KeyboardPreload"] = true;
            return key.GetValueNames()
                .OrderBy(n => int.TryParse(n, out var i) ? i : 999)
                .Select(n => key.GetValue(n)?.ToString() ?? "")
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .ToArray();
        }
        catch (Exception ex) { errors["KeyboardPreload"] = ex.Message; return []; }
    }

    private static string[] ReadCurrentPreferredLanguages(string fallback, Dictionary<string, bool> existed, Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\International\User Profile");
            if (key?.GetValue("Languages") is string[] langs && langs.Length > 0)
            {
                existed["AccountPreferredLanguages"] = true;
                return langs;
            }
            existed["AccountPreferredLanguages"] = false;
        }
        catch (Exception ex) { errors["AccountPreferredLanguages"] = ex.Message; }
        return [fallback];
    }

    private static string ReadMeasurementSystem(CultureInfo culture)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\International");
            var v = key?.GetValue("iMeasure")?.ToString();
            if (v == "0") return "Metric";
            if (v == "1") return "US";
        }
        catch { }
        return new RegionInfo(culture.Name).IsMetric ? "Metric" : "US";
    }

    private static (bool Enabled, string Server) ReadCurrentUserProxy(Dictionary<string, bool> existed)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            var en = key?.GetValue("ProxyEnable");
            existed["OriginalProxy"] = en is not null;
            return (en is not null && Convert.ToInt32(en) != 0, key?.GetValue("ProxyServer")?.ToString() ?? "");
        }
        catch { return (false, ""); }
    }

    private static string? ReadCurrentUserUiLanguageOverride(Dictionary<string, bool> existed, Dictionary<string, string> errors)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\Desktop");
            if (key?.GetValue("PreferredUILanguagesPending") is string[] pending && pending.Length > 0 && !string.IsNullOrWhiteSpace(pending[0]))
            {
                existed["PreferredUILanguagesPending"] = true;
                return pending[0].Trim();
            }
            if (key?.GetValue("PreferredUILanguages") is string[] active && active.Length > 0 && !string.IsNullOrWhiteSpace(active[0]))
            {
                existed["PreferredUILanguages"] = true;
                return active[0].Trim();
            }
            existed["PreferredUILanguagesPending"] = false;
            return null;
        }
        catch (Exception ex) { errors["PreferredUILanguagesPending"] = ex.Message; return null; }
    }

    private static string FormatOffset(TimeSpan offset) =>
        (offset >= TimeSpan.Zero ? "+" : "-") + offset.Duration().ToString(@"hh\:mm");
}
