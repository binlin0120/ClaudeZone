using System.Reflection;

namespace ClaudeZone.Core;

/// <summary>
/// Single unified version &amp; build-traceability source across Core, CLI, Service, SessionHelper, and WPF App (CZ-41).
/// </summary>
public static class BuildInfo
{
    public const string CandidateVersion = "0.1.2";
    public const string AssemblyVersionString = "0.1.2.0";

    public static string InformationalVersion
    {
        get
        {
            var attr = typeof(BuildInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
            return string.IsNullOrWhiteSpace(attr?.InformationalVersion)
                ? CandidateVersion
                : attr.InformationalVersion;
        }
    }

    public static string SourceRevision
    {
        get
        {
            var info = InformationalVersion;
            var plus = info.IndexOf('+');
            return plus >= 0 && plus + 1 < info.Length ? info[(plus + 1)..] : "local";
        }
    }

    public static string CommitSha => SourceRevision;

    public static string Banner(string componentName) =>
        $"{ProductConstants.ProductDisplayName} · {componentName} v{CandidateVersion} (commit: {SourceRevision})";
}
