using Microsoft.Win32;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.Core.SystemCheck;

public sealed record WindowsEditionReport(
    string ProductName,
    string EditionId,
    string DisplayVersion,
    string BuildNumber,
    bool IsSingleLanguageLocked,
    bool SupportsCompleteMode,
    string AdvisoryMessage);

public static class WindowsEditionChecker
{
    private static readonly HashSet<string> SingleLanguageEditionIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "CoreCountrySpecific",
        "CoreSingleLanguage",
        "CoreConnectedCountrySpecific",
        "CoreConnectedSingleLanguage",
        "Starter",
        "StarterN"
    };

    public static WindowsEditionReport InspectCurrentHost()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var productName = key?.GetValue("ProductName")?.ToString() ?? "Unknown Windows";
        var editionId = key?.GetValue("EditionID")?.ToString() ?? "Unknown";
        var displayVersion = key?.GetValue("DisplayVersion")?.ToString() ?? "";
        var buildNumber = key?.GetValue("CurrentBuildNumber")?.ToString() ?? "";

        // Windows 11 keeps "Windows 10 ..." in registry ProductName for app-compat; normalize display for Build >= 22000.
        if (int.TryParse(buildNumber, out var build) && build >= 22000 &&
            productName.StartsWith("Windows 10", StringComparison.OrdinalIgnoreCase))
        {
            productName = "Windows 11" + productName["Windows 10".Length..];
        }

        return Evaluate(productName, editionId, displayVersion, buildNumber);
    }

    public static WindowsEditionReport Evaluate(
        string productName,
        string editionId,
        string displayVersion,
        string buildNumber)
    {
        var isSingleLanguage = SingleLanguageEditionIds.Contains(editionId)
            || editionId.Contains("SingleLanguage", StringComparison.OrdinalIgnoreCase)
            || editionId.Contains("CountrySpecific", StringComparison.OrdinalIgnoreCase)
            || productName.Contains("Single Language", StringComparison.OrdinalIgnoreCase)
            || productName.Contains("家庭中文版", StringComparison.OrdinalIgnoreCase);

        // V1.1 R02 (User confirmed A2): Single Language editions do NOT support Complete Mode; advise OS upgrade directly.
        if (isSingleLanguage)
        {
            return new WindowsEditionReport(
                productName,
                editionId,
                displayVersion,
                buildNumber,
                IsSingleLanguageLocked: true,
                SupportsCompleteMode: false,
                AdvisoryMessage:
                    $"检测到当前系统为单语言锁定版（EditionID={editionId}），Windows 许可层不支持切换系统显示语言。" +
                    "本产品不支持在单语言版上运行完整模式，建议先升级 Windows 系统版本（如 Windows 11 专业版），绝不强行篡改系统语言组件。");
        }

        return new WindowsEditionReport(
            productName,
            editionId,
            displayVersion,
            buildNumber,
            IsSingleLanguageLocked: false,
            SupportsCompleteMode: true,
            AdvisoryMessage: $"当前系统版本（EditionID={editionId}，Build {buildNumber}）支持完整双账户模式与多语言环境配置。");
    }

    public static bool IsModeSupportedOnEdition(WorkspaceMode mode, WindowsEditionReport edition)
    {
        if (!edition.IsSingleLanguageLocked) return true;
        // Single-language Windows cannot run DualAccountStandard/DualAccountDeep complete modes (V1.1 R02).
        return mode == WorkspaceMode.SingleAccountSoft && false; // Explicitly blocks complete mode; caller displays upgrade guidance.
    }
}
