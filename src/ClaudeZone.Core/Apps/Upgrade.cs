using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using ClaudeZone.Core.Ipc;
using Env = System.Environment;

namespace ClaudeZone.Core.Apps;

public static class Upgrade
{
    public static string Root => Path.Combine(Path.GetPathRoot(Env.SystemDirectory)!, "ClaudeZone");

    public static string? InstalledVersion(string? executable, string relative)
    {
        if (executable == null || !Path.IsPathFullyQualified(executable)) return null;
        var version = Path.GetRelativePath(Root,executable).Split(Path.DirectorySeparatorChar)[0];
        const string prefix = "ClaudeZone-";
        if (!version.StartsWith(prefix,StringComparison.OrdinalIgnoreCase) ||
            !Version.TryParse(version[prefix.Length..], out var number) || number.Revision != -1 || number.Build < 0 ||
            !Path.Combine(Root,prefix+number,relative).Equals(executable,StringComparison.OrdinalIgnoreCase)) return null;
        return number.ToString();
    }

    // Transfer only a comparison value. Route details and credentials stay in the owner's profile.
    public static string Fingerprint(string workspace, string worker, string route, string exit, ushort port) =>
        Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new[]{workspace,worker,route,exit,port.ToString(System.Globalization.CultureInfo.InvariantCulture)})));

    public static string ResumeKey(LiveRouteSnapshot live,string workspace,string worker) =>
        live is { Active:true, GatewayRunning:true, IsLeaseCurrentlyValid:true, RouteId:{Length:>0} route,
            ExpectedExitIPv4:{Length:>0} exit, ListenPort:>=1024, RunId:{Length:>0} } &&
        live.MeasuredExitIPv4 == exit && string.IsNullOrEmpty(live.LastTripReason) && live.LeaseExpiresUtc > DateTimeOffset.UtcNow
            ? Fingerprint(workspace,worker,route,exit,live.ListenPort.Value) : "idle";

    // Run within the user's own Windows session. Never terminate a process or close other apps.
    public static bool CloseLocalWindows()
    {
        using var self=Process.GetCurrentProcess();
        foreach (var app in Process.GetProcessesByName("ClaudeZone.App"))
        using (app)
        {
            try
            {
                if (app.SessionId != self.SessionId || app.HasExited) continue;
                var version = InstalledVersion(app.MainModule?.FileName,@"app\ClaudeZone.App.exe");
                if (version == null) continue;
                if (Version.Parse(version)>Version.Parse(BuildInfo.CandidateVersion) ||
                    !app.CloseMainWindow() || !app.WaitForExit(8000)) return false;
            }
            catch (InvalidOperationException) when (app.HasExited) { }
        }
        return true;
    }
}
