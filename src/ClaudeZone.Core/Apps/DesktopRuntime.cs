using System.Diagnostics;
using System.Reflection.PortableExecutable;
using Env = System.Environment;

namespace ClaudeZone.Core.Apps;

public sealed record DesktopRuntime(string Source, string Root, Version Core, Version Desktop)
{
    // The WPF apphost needs an x64 Core runtime and Desktop in the same installation.
    public static DesktopRuntime? Select(IEnumerable<(string Source, string Root)> candidates)
    {
        foreach (var (source, path) in candidates)
        {
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) continue;
            try
            {
                var root = Path.GetFullPath(path);
                if (!IsX64(Path.Combine(root, "dotnet.exe"))) continue;
                Version? Latest(string folder, Func<string, bool> valid)
                {
                    var dir = Path.Combine(root, folder);
                    if (!Directory.Exists(dir)) return null;
                    return Directory.EnumerateDirectories(dir)
                        .Select(d => Version.TryParse(Path.GetFileName(d), out var v)
                            && v is { Major: 10, Minor: 0, Build: >= 0, Revision: -1 } && valid(d) ? v : null).Max();
                }
                var core = Latest(@"shared\Microsoft.NETCore.App",
                    d => IsX64(Path.Combine(d, "coreclr.dll")) && File.Exists(Path.Combine(d, "System.Private.CoreLib.dll")));
                var desktop = Latest(@"shared\Microsoft.WindowsDesktop.App",
                    d => File.Exists(Path.Combine(d, "PresentationFramework.dll")) &&
                         File.Exists(Path.Combine(d, "Microsoft.WindowsDesktop.App.deps.json")));
                if (core != null && desktop != null && core >= desktop &&
                    Latest(@"host\fxr", d => IsX64(Path.Combine(d, "hostfxr.dll"))) != null)
                    return new(source, root, core, desktop);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { }
        }
        return null;
    }

    private static bool IsX64(string file)
    {
        if (!File.Exists(file)) return false;
        try
        {
            using var stream = File.OpenRead(file);
            using var reader = new PEReader(stream);
            return reader.PEHeaders.CoffHeader.Machine == Machine.Amd64;
        }
        catch (BadImageFormatException) { return false; }
    }

    public static IEnumerable<(string, string)> Candidates(string packageRoot)
    {
        yield return ("portable", Path.Combine(packageRoot, "runtime"));
        yield return ("explicit", Env.GetEnvironmentVariable("CLAUDEZONE_DOTNET_ROOT") ?? "");
        foreach (var dir in (Env.GetEnvironmentVariable("PATH") ?? "").Split(';'))
            yield return ("path", dir.Trim().Trim('"'));
        yield return ("system", Path.Combine(Env.GetFolderPath(Env.SpecialFolder.ProgramFiles), "dotnet"));
    }

    public static int WindowResult(bool exited, bool visible, bool timedOut) =>
        exited ? 11 : visible ? 0 : timedOut ? 12 : -1;

    public static int Launch(string packageRoot, bool checkOnly, string[]? setup = null, string[]? afterUpdate = null)
    {
        var runtime = Select(Candidates(packageRoot));
        if (runtime == null)
        {
            Console.Error.WriteLine("缺少完整的 x64 .NET 10.0 桌面运行时。请检查 runtime 或 CLAUDEZONE_DOTNET_ROOT。");
            return 10;
        }
        Console.WriteLine($"Runtime={runtime.Source} Core={runtime.Core} Desktop={runtime.Desktop} x64");
        var app = Path.Combine(packageRoot, "app", "ClaudeZone.App.exe");
        if (!File.Exists(app) || !File.Exists(Path.ChangeExtension(app, ".dll"))) return 11;
        if (checkOnly) return 0;
        var psi = new ProcessStartInfo(app) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(app)! };
        if (afterUpdate != null)
        {
            psi.ArgumentList.Add("--after-update");
            foreach (var arg in afterUpdate) psi.ArgumentList.Add(arg);
        }
        else if (setup != null)
        {
            psi.ArgumentList.Add("--configure");
            foreach (var arg in setup) psi.ArgumentList.Add(arg);
        }
        psi.Environment["DOTNET_ROOT_X64"] = psi.Environment["DOTNET_ROOT"] = runtime.Root;
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestPatch";
        psi.Environment["DOTNET_DISABLE_GUI_ERRORS"] = "1";
        using var process = Process.Start(psi);
        if (process == null) return 11;
        Console.WriteLine($"AppPid={process.Id}");
        var wait = Stopwatch.StartNew();
        while (true)
        {
            process.Refresh();
            var exited = process.HasExited;
            bool visible = false;
            try { visible = !exited && process.MainWindowHandle != IntPtr.Zero; }
            catch (InvalidOperationException) when (process.HasExited) { exited = true; }
            var code = WindowResult(exited || process.HasExited, visible, wait.Elapsed.TotalSeconds >= 30);
            if (code >= 0)
            {
                Console.WriteLine($"WindowResult={code} ElapsedMs={wait.ElapsedMilliseconds}");
                if (exited) Console.Error.WriteLine($"AppExit={process.ExitCode}");
                if (code == 12) Console.Error.WriteLine("窗口等待超时。进程可能仍在运行，请先检查，不要重复启动。");
                return code;
            }
            process.WaitForExit(150);
        }
    }
}
