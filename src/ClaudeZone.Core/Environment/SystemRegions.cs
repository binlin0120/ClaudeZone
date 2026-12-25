using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace ClaudeZone.Core.Environment;

// Read country membership and aliases from the same Windows ICU data used by
// TimeZoneInfo. A shared UTC offset alone never establishes zone identity.
internal static class SystemRegions
{
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ucal_openTimeZoneIDEnumeration(int type, string region, IntPtr offset, ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr uenum_next(IntPtr zones, IntPtr length, ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern void uenum_close(IntPtr zones);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int uloc_addLikelySubtags(string locale, StringBuilder result, int capacity, ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int uloc_getDisplayCountry(string locale, string display,
        [MarshalAs(UnmanagedType.LPWStr)] StringBuilder result, int capacity, ref int error);

    private static IEnumerable<string> Zones(string country, int type = 2)
    {
        int error = 0;
        var zones = ucal_openTimeZoneIDEnumeration(type, country, IntPtr.Zero, ref error); // canonical locations
        if (zones == IntPtr.Zero) yield break;
        try
        {
            while (error <= 0 && Marshal.PtrToStringAnsi(uenum_next(zones, IntPtr.Zero, ref error)) is { } id)
                if (error <= 0) yield return id;
        }
        finally { uenum_close(zones); }
    }

    internal static bool BelongsTo(string zone, string country)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try { return Zones(country, 0).Contains(zone, StringComparer.OrdinalIgnoreCase); }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; }
    }

    internal static bool MapsTo(string zone, string windowsId) => zone.Length is > 2 and <= 70 && zone.Contains('/') &&
        !zone.StartsWith("Etc/", StringComparison.OrdinalIgnoreCase) &&
        TimeZoneInfo.TryConvertIanaIdToWindowsId(zone, out var result) && result.Equals(windowsId, StringComparison.OrdinalIgnoreCase);

    internal static IReadOnlyList<RegionEnvironmentTemplate> Load()
    {
        var all = LocaleTemplateCatalog.BuiltInTemplates.ToList();
        if (!OperatingSystem.IsWindows()) return all;
        try
        {
            var zones = TimeZoneInfo.GetSystemTimeZones().ToDictionary(x => x.Id, StringComparer.OrdinalIgnoreCase);
            foreach (var cc in CultureInfo.GetCultures(CultureTypes.SpecificCultures).Select(c => c.Name.Split('-')[^1])
                .Where(c => c.Length == 2 && c.All(char.IsAsciiLetterUpper)).Distinct().Order(StringComparer.Ordinal))
            {
                try
                {
                    var area = new RegionInfo(cc);
                    var text = new StringBuilder(128);
                    int err = 0;
                    uloc_addLikelySubtags("und_" + cc, text, text.Capacity, ref err);
                    if (err > 0 || area.GeoId <= 0) continue;
                    var tag = text.ToString().Split('_')[0] + "-" + cc;
                    var culture = new CultureInfo(tag, false);
                    text.Clear();
                    uloc_getDisplayCountry("und_" + cc, "zh_CN", text, text.Capacity, ref err);
                    var name = err > 0 || text.Length == 0 ? cc : text.ToString();
                    foreach (var zone in Zones(cc))
                    {
                        if (!TimeZoneInfo.TryConvertIanaIdToWindowsId(zone, out var win) || !zones.TryGetValue(win, out var tz) ||
                            all.Any(t => t.CountryCode == cc && t.WindowsTimeZoneId == win)) continue;
                        // Windows maps several locations to a single rule set. Use its regional representative.
                        var local = TimeZoneInfo.TryConvertWindowsIdToIanaId(win, cc, out var preferred) && MapsTo(preferred, win)
                            ? preferred : zone;
                        var city = local.Split('/')[^1].Replace('_', ' ');
                        var key = "win-" + cc + "-" + string.Concat(win.Where(char.IsAsciiLetterOrDigit));
                        var fmt = culture.DateTimeFormat;
                        all.Add(new(key, $"{name} · {city} ({cc})", cc, area.GeoId, city, win, local, tz.SupportsDaylightSavingTime,
                            tag, [tag], culture.Name, "", "保留现有输入法", false, fmt.ShortDatePattern, fmt.LongDatePattern,
                            fmt.ShortTimePattern.Contains('H'), culture.NumberFormat.CurrencySymbol, area.IsMetric ? "Metric" : "US", culture.Name));
                    }
                }
                catch (ArgumentException) { /* Skip cultures without Windows region data. */ }
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        { return LocaleTemplateCatalog.BuiltInTemplates; }
        return all;
    }
}
