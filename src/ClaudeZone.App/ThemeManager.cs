using System.Windows;
using System.Windows.Media;

namespace ClaudeZone.App;

public static class ThemeManager
{
    public static bool IsDark { get; private set; }
    private static readonly Dictionary<string, Brush> Day = new();
    private static readonly Dictionary<string, string> Night = new()
    {
        ["AppBgBrush"] = "#191412",
        ["SidebarBgBrush"] = "#201A17",
        ["CardBgBrush"] = "#29211E",
        ["CardAltBgBrush"] = "#342A25",
        ["InputBgBrush"] = "#1E1917",
        ["HoverBgBrush"] = "#4D382C",
        ["BorderBrushTheme"] = "#4B3C34",
        ["TextPrimaryBrush"] = "#FFF7ED",
        ["TextSecondaryBrush"] = "#CEBDB1",
        ["ActionTextBrush"] = "#24160F",
        ["AccentBrush"] = "#FFAF77",
        ["AccentSoftBrush"] = "#493124",
        ["SuccessBrush"] = "#87D9AF",
        ["SuccessSoftBrush"] = "#17372B",
        ["WarnBrush"] = "#FFD08B",
        ["WarnSoftBrush"] = "#412E1D",
        ["DangerBrush"] = "#FF9994",
        ["DangerSoftBrush"] = "#40191D",
    };

    public static void ApplyTheme(bool dark)
    {
        var resources = Application.Current.Resources;
        foreach (var (key, hex) in Night)
        {
            Day.TryAdd(key, (Brush)resources[key]);
            resources[key] = dark ? new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)) : Day[key];
        }
        IsDark = dark;
    }
}
