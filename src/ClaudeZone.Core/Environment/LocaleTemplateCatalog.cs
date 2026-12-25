namespace ClaudeZone.Core.Environment;

public sealed record RegionEnvironmentTemplate(
    string TemplateId,
    string DisplayName,
    string CountryCode,
    int WindowsGeoId,
    string City,
    string WindowsTimeZoneId,
    string IanaTimeZoneId,
    bool ObservesDaylightSaving,
    string DisplayLanguageTag,
    string[] PreferredLanguages,
    string CultureName,
    string KeyboardLayoutId,
    string KeyboardDisplayName,
    bool IsNonUsPhysicalKeyboard,
    string ShortDatePattern,
    string LongDatePattern,
    bool Uses24HourClock,
    string CurrencySymbol,
    string MeasurementSystem,
    string SystemLocaleForNonUnicode)
{
    // Region-specific formatting and browser tags need not have their own Windows UI pack.
    public bool SystemRegion => TemplateId.StartsWith("win-", StringComparison.Ordinal);
    public string WindowsDisplayLanguage => DisplayLanguageTag switch
    {
        "en-GB" or "en-AU" or "en-NZ" or "en-IE" => "en-GB",
        "zh-HK" or "zh-MO" => "zh-TW",
        "fr-CA" or "pt-PT" or "es-MX" => DisplayLanguageTag,
        _ => DisplayLanguageTag.Split('-')[0] switch
        {
            "en" => "en-US", "de" => "de-DE", "fr" => "fr-FR", "it" => "it-IT", "nl" => "nl-NL",
            "pt" => "pt-BR", "es" => "es-ES", "ar" => "ar-SA", _ => DisplayLanguageTag
        }
    };
}

public sealed record RegionMatchResult(
    RegionEnvironmentTemplate? Matched,
    bool IsAmbiguousMultiTimezone,
    RegionEnvironmentTemplate[] Candidates,
    string Advisory);

/// <summary>
/// Authoritative city/region-level Windows environment templates (V1.1 Ch.4, CZ-24).
/// NEVER guesses a city/timezone from a multi-timezone country code alone (e.g. "US" returns Ambiguous!).
/// </summary>
public static class LocaleTemplateCatalog
{
    private static readonly HashSet<string> MultiTimezoneCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "US", "CA", "AU", "RU", "BR", "MX", "ID", "KZ"
    };

    public static readonly IReadOnlyList<RegionEnvironmentTemplate> BuiltInTemplates =
    [
        new("us-los-angeles", "美国 · 洛杉矶（太平洋时间）", "US", 244, "Los Angeles", "Pacific Standard Time", "America/Los_Angeles", true, "en-US", ["en-US"], "en-US", "0409:00000409", "美式键盘 (US QWERTY)", false, "M/d/yyyy", "dddd, MMMM d, yyyy", false, "$", "US", "en-US"),
        new("us-new-york", "美国 · 纽约（东部时间）", "US", 244, "New York", "Eastern Standard Time", "America/New_York", true, "en-US", ["en-US"], "en-US", "0409:00000409", "美式键盘 (US QWERTY)", false, "M/d/yyyy", "dddd, MMMM d, yyyy", false, "$", "US", "en-US"),
        new("us-chicago", "美国 · 芝加哥（中部时间）", "US", 244, "Chicago", "Central Standard Time", "America/Chicago", true, "en-US", ["en-US"], "en-US", "0409:00000409", "美式键盘 (US QWERTY)", false, "M/d/yyyy", "dddd, MMMM d, yyyy", false, "$", "US", "en-US"),
        new("us-phoenix", "美国 · 凤凰城（无夏令时）", "US", 244, "Phoenix", "US Mountain Standard Time", "America/Phoenix", false, "en-US", ["en-US"], "en-US", "0409:00000409", "美式键盘 (US QWERTY)", false, "M/d/yyyy", "dddd, MMMM d, yyyy", false, "$", "US", "en-US"),
        new("us-honolulu", "美国 · 夏威夷（无夏令时）", "US", 244, "Honolulu", "Hawaiian Standard Time", "Pacific/Honolulu", false, "en-US", ["en-US"], "en-US", "0409:00000409", "美式键盘 (US QWERTY)", false, "M/d/yyyy", "dddd, MMMM d, yyyy", false, "$", "US", "en-US"),
        new("jp-tokyo", "日本 · 东京（无夏令时）", "JP", 122, "Tokyo", "Tokyo Standard Time", "Asia/Tokyo", false, "ja-JP", ["ja-JP", "en-US"], "ja-JP", "0411:00000411", "日语键盘（建议保留美式登录键盘）", true, "yyyy/MM/dd", "yyyy年M月d日", true, "¥", "Metric", "ja-JP"),
        new("gb-london", "英国 · 伦敦（格林威治/夏令时）", "GB", 242, "London", "GMT Standard Time", "Europe/London", true, "en-GB", ["en-GB", "en-US"], "en-GB", "0809:00000809", "英式键盘（建议保留美式登录键盘）", true, "dd/MM/yyyy", "dd MMMM yyyy", true, "£", "Metric", "en-GB"),
        new("sg-singapore", "新加坡（无夏令时）", "SG", 215, "Singapore", "Singapore Standard Time", "Asia/Singapore", false, "en-SG", ["en-SG", "en-US"], "en-SG", "0409:00000409", "美式键盘 (US QWERTY)", false, "d/M/yyyy", "dddd, d MMMM yyyy", false, "$", "Metric", "en-US"),
        new("de-frankfurt", "德国 · 法兰克福（中欧时间）", "DE", 94, "Frankfurt", "W. Europe Standard Time", "Europe/Berlin", true, "de-DE", ["de-DE", "en-US"], "de-DE", "0407:00000407", "德式键盘（建议保留美式登录键盘）", true, "dd.MM.yyyy", "dddd, d. MMMM yyyy", true, "€", "Metric", "de-DE")
    ];

    private static readonly Lazy<IReadOnlyList<RegionEnvironmentTemplate>> Catalog = new(SystemRegions.Load);
    public static IReadOnlyList<RegionEnvironmentTemplate> All => Catalog.Value;

    public static RegionEnvironmentTemplate? FindById(string templateId) =>
        All.FirstOrDefault(t => string.Equals(t.TemplateId, templateId, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// CZ-24 compliant region matching:
    /// 1) Exact IANA timezone or City match returns deterministic template;
    /// 2) Multi-timezone country code WITHOUT city/IANA returns IsAmbiguousMultiTimezone=true & Matched=null!
    /// </summary>
    public static RegionMatchResult MatchStrict(string? ianaTimeZone, string? countryCode, string? city)
    {
        var cc = countryCode?.Trim().ToUpperInvariant();
        var items = All.Where(t => string.IsNullOrEmpty(cc) || t.CountryCode == cc).ToArray();
        var zone = ianaTimeZone?.Trim();
        var name = city?.Trim().Replace('_', ' ');
        if (!string.IsNullOrEmpty(zone) || !string.IsNullOrEmpty(name))
        {
            var exact = items.Where(t => !string.IsNullOrEmpty(zone)
                ? t.IanaTimeZoneId.Equals(zone, StringComparison.OrdinalIgnoreCase) ||
                  (!string.IsNullOrEmpty(cc) && SystemRegions.MapsTo(zone, t.WindowsTimeZoneId) && SystemRegions.BelongsTo(zone, cc))
                : t.City.Equals(name, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (exact.Length == 1) return new(exact[0], false, exact, $"已匹配 {exact[0].DisplayName}。");
            return new(null, items.Length > 1, items, "时区与地区无法对应，请选择所在城市。");
        }
        if (string.IsNullOrEmpty(cc) || items.Length == 0) return new(null, false, [], "没有可用的地区信息，请手动选择。");
        if (MultiTimezoneCountries.Contains(cc) || items.Length > 1)
            return new(null, true, items, "该地区有多个时区，请选择所在城市。");
        return new(items[0], false, items, $"已匹配 {items[0].DisplayName}。");
    }

    public static TimeSpan ComputeExpectedOffsetAtUtc(string windowsTimeZoneId, DateTimeOffset utcInstant)
    {
        var tz = TimeZoneInfo.FindSystemTimeZoneById(windowsTimeZoneId);
        return tz.GetUtcOffset(utcInstant);
    }
}
