using System.Diagnostics;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.Core.Apps;

public sealed record AppDetectionResult(
    string AppName,
    bool Installed,
    string? ExecutablePath,
    string? Version,
    string Notes)
{
    public string? PackageFamily { get; internal init; }
    public string? ApplicationId { get; internal init; }
    public bool DirectReady => Installed && PackageFamily == DesktopPackage.DirectFamily && !string.IsNullOrEmpty(ApplicationId);
    public bool StoreOnly => PackageFamily == DesktopPackage.Family;
}

public enum LaunchPurpose
{
    RestrictedVerification,
    BusinessWork
}

public sealed record LaunchReadinessInput(
    LaunchPurpose Purpose,
    WorkspaceMode Mode,
    bool IsSingleLanguageEdition,
    bool ServiceConnected,
    bool GatewayRunning,
    ushort AuthoritativeGatewayPort,
    string? MeasuredGatewayExitIPv4,
    bool RouteLeaseActive,
    bool TimeZoneCompliant,
    bool RunningAsAdministrator,
    bool RunningAsAuthorizedWorkAccount,
    string? WorkingDirectory);

public sealed record LaunchReadinessResult(
    bool Allowed,
    string[] BlockingReasons,
    string Summary);

/// <summary>
/// Unified pre-launch authorization gate (CZ-25):
/// Prevents launching business Chrome/Desktop/CLI apps when service, gateway, route verification,
/// timezone compliance, Windows edition, or account identity are unready.
/// </summary>
public static class LaunchReadinessGate
{
    public static LaunchReadinessResult Evaluate(LaunchReadinessInput input)
    {
        var blocks = new List<string>();

        var isDualAccountMode = input.Mode != WorkspaceMode.SingleAccountSoft;

        if (isDualAccountMode && input.IsSingleLanguageEdition)
            blocks.Add("当前 Windows 为单语言版，不支持完整双账户模式（R02）。");

        if (!input.ServiceConnected)
            blocks.Add("受管策略服务 ClaudeZone.Service 未连接，无法提供可信端口与保护证据。");

        if (!input.GatewayRunning || input.AuthoritativeGatewayPort == 0)
            blocks.Add("受管专用网关未运行或未返回可信回环监听端口（禁止直接使用文本框手填端口）。");

        if (isDualAccountMode)
        {
            if (input.RunningAsAdministrator)
                blocks.Add("禁止以管理员身份直接启动业务浏览器或终端（须在专用标准账户会话内运行）。");
            else if (!input.RunningAsAuthorizedWorkAccount)
                blocks.Add("当前运行账户并非已绑定的专用标准工作账户，拒绝启动业务应用。");
        }

        if (!input.RouteLeaseActive || !IsolationPolicy.TryParsePublicIPv4(input.MeasuredGatewayExitIPv4, out _))
            blocks.Add("请先连接线路，等待出口验证通过。");

        if (input.Purpose == LaunchPurpose.BusinessWork && !input.TimeZoneCompliant)
            blocks.Add("请在环境设置中检查系统时区和时间同步。");

        if (!string.IsNullOrWhiteSpace(input.WorkingDirectory) && !Directory.Exists(input.WorkingDirectory))
            blocks.Add($"工作目录不存在（{input.WorkingDirectory}），拒绝静默回退到当前用户主目录。");

        var allowed = blocks.Count == 0;
        return new LaunchReadinessResult(
            Allowed: allowed,
            BlockingReasons: [.. blocks],
            Summary: allowed
                ? (input.Purpose == LaunchPurpose.BusinessWork ? "全部业务启动前置门禁已通过。" : "受限验证启动前置条件已满足。")
                : $"启动已拦截（{blocks.Count} 项未满足）：{string.Join("；", blocks)}");
    }
}

/// <summary>
/// Read-only detector and controlled-environment launch builder for Claude Desktop and Claude Code CLI (V1.1 Ch.11 &amp; CZ-25/CZ-30).
/// Never stores or handles customer Claude credentials.
/// </summary>
public static class ClaudeAppsManager
{
    public static AppDetectionResult DetectClaudeDesktop()
    {
        var registered = DesktopPackage.Inspect();
        if (registered.Installed) return registered;
        var localApp = System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData);
        var candidates = new[]
        {
            Path.Combine(localApp, @"AnthropicClaude\claude.exe"),
            Path.Combine(localApp, @"Programs\claude-desktop\Claude.exe"),
            Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ProgramFiles), @"Claude\Claude.exe")
        };

        foreach (var path in candidates)
        {
            if (!File.Exists(path)) continue;
            string? ver = null;
            try { ver = FileVersionInfo.GetVersionInfo(path).ProductVersion; } catch { }
            return new AppDetectionResult("Claude Desktop", true, path, ver,
                "已检测到本机 EXE 安装包（可通过受控代理环境变量与 --proxy-server 参数启动，需在专用标准账户下实测 OAuth 127.0.0.1 回调与更新）。");
        }

        return registered;
    }

    public static AppDetectionResult DetectClaudeCodeCli()
    {
        if (File.Exists(CodeInstaller.LocalPath))
            return new("Claude Code CLI", true, CodeInstaller.LocalPath, null, "当前账户的 Zone 专用版。");
        var pathVar = System.Environment.GetEnvironmentVariable("PATH") ?? "";
        var dirs = pathVar.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var names = new[] { "claude.exe", "claude.cmd" };
        var userNative = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile), @".local\bin\claude.exe");
        if (File.Exists(userNative))
            return new AppDetectionResult("Claude Code CLI", true, userNative, null, "检测到用户目录原生 Claude Code CLI。");

        foreach (var dir in dirs)
        {
            foreach (var name in names)
            {
                var full = Path.Combine(dir, name);
                if (!Path.IsPathFullyQualified(dir) || dir.StartsWith(@"\\", StringComparison.Ordinal)) continue;
                if (dir.TrimEnd('\\').EndsWith(@"\Microsoft\WindowsApps", StringComparison.OrdinalIgnoreCase)) continue;
                if (dir.TrimEnd('\\').EndsWith(@"\AnthropicClaude", StringComparison.OrdinalIgnoreCase) ||
                    dir.TrimEnd('\\').EndsWith(@"\claude-desktop", StringComparison.OrdinalIgnoreCase) ||
                    dir.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
                    File.Exists(Path.Combine(dir, "resources", "app.asar"))) continue;
                if (File.Exists(full))
                {
                    return new AppDetectionResult("Claude Code CLI", true, full, null,
                        "原生支持 HTTP_PROXY / HTTPS_PROXY 环境变量，将接入 Claude Zone 受控本机网关。");
                }
            }
        }

        return new AppDetectionResult("Claude Code CLI", false, null, null, "未检测到 claude CLI（支持官方原生 Windows 安装）。");
    }

    public static AppDetectionResult DetectGit()
    {
        var pathVar = System.Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in pathVar.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var full = Path.Combine(dir, "git.exe");
            if (File.Exists(full))
                return new AppDetectionResult("Git", true, full, null, "工作终端将自动注入受控 HTTP/HTTPS 代理，并禁用未经代理的 SSH 直连旁路。");
        }
        return new AppDetectionResult("Git", false, null, null, "未在 PATH 中检测到 git.exe。");
    }

    public static string ResolvePreferredPowerShellExecutable()
    {
        var bundled = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "pwsh", "pwsh.exe"));
        if (File.Exists(bundled) && File.Exists(Path.Combine(Path.GetDirectoryName(bundled)!, @"Modules\PSReadLine\PSReadLine.psd1"))) return bundled;
        var pathVar = System.Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in pathVar.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var pwsh = Path.Combine(dir, "pwsh.exe");
            if (File.Exists(pwsh)) return pwsh;
        }
        var pfPwsh = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ProgramFiles), @"PowerShell\7\pwsh.exe");
        if (File.Exists(pfPwsh)) return pfPwsh;
        return File.Exists(bundled) ? bundled : "pwsh.exe";
    }

    /// <summary>
    /// Builds strictly controlled environment variables for Claude Code CLI &amp; Desktop child processes.
    /// </summary>
    public static Dictionary<string, string> BuildControlledProxyEnvironment(ushort gatewayLoopbackPort, string? projectDir = null)
    {
        if (gatewayLoopbackPort == 0)
            throw new ArgumentOutOfRangeException(nameof(gatewayLoopbackPort));

        var proxyUrl = $"http://127.0.0.1:{gatewayLoopbackPort}";
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["HTTP_PROXY"] = proxyUrl,
            ["HTTPS_PROXY"] = proxyUrl,
            ["http_proxy"] = proxyUrl,
            ["https_proxy"] = proxyUrl,
            ["NO_PROXY"] = "127.0.0.1,localhost",
            ["no_proxy"] = "127.0.0.1,localhost",
            ["GIT_HTTP_PROXY"] = proxyUrl,
            ["GIT_SSH_COMMAND"] = "cmd /c echo [ClaudeZone安全拦截] 已禁止未经受控代理的直连SSH，请改用HTTPS仓库地址 >&2 && exit 1"
        };

        if (!string.IsNullOrWhiteSpace(projectDir))
            env["CLAUDEZONE_WORKSPACE_DIR"] = Path.GetFullPath(projectDir);

        return env;
    }

    /// <summary>
    /// Builds controlled terminal ProcessStartInfo (CZ-25):
    /// - Prefers PowerShell 7 (pwsh.exe), falls back to package PowerShell 7.
    /// - NEVER silently falls back to current user's profile directory when workingDirectory is missing!
    /// </summary>
    public static ProcessStartInfo BuildControlledTerminalStartInfo(ushort gatewayLoopbackPort, string workingDirectory, string? code = null)
    {
        if (string.IsNullOrWhiteSpace(workingDirectory))
            throw new ArgumentException("受控终端工作目录不能为空。");
        var fullWorkDir = Path.GetFullPath(workingDirectory);
        if (!Directory.Exists(fullWorkDir))
            throw new DirectoryNotFoundException($"受控终端工作目录不存在（拒绝回退到当前用户主目录）：{fullWorkDir}");

        var shellExe = ResolvePreferredPowerShellExecutable();
        var psi = new ProcessStartInfo(shellExe)
        {
            WorkingDirectory = fullWorkDir,
            UseShellExecute = false,
            ArgumentList = { "-NoLogo", "-NoProfile", "-NoExit", "-Command" }
        };
        if (code != null)
        {
            if (!Path.IsPathFullyQualified(code) || !File.Exists(code) ||
                Path.GetFileName(code).ToLowerInvariant() is not ("claude.exe" or "claude.cmd")) throw new FileNotFoundException();
            psi.Environment["CLAUDEZONE_CODE_PATH"] = code;
            psi.ArgumentList.Add("& $env:CLAUDEZONE_CODE_PATH");
        }
        else psi.ArgumentList.Add("Write-Host 'Claude Zone · 工作终端' -ForegroundColor Cyan");
        foreach (var kv in BuildControlledProxyEnvironment(gatewayLoopbackPort, fullWorkDir))
        {
            psi.Environment[kv.Key] = kv.Value;
        }
        return psi;
    }

    /// <summary>
    /// Builds controlled launch ProcessStartInfo for EXE-installed Claude Desktop (CZ-30).
    /// Injects --proxy-server, --host-resolver-rules, and HTTP(S)_PROXY env vars without touching user credentials.
    /// </summary>
    public static ProcessStartInfo BuildControlledClaudeDesktopStartInfo(string desktopExePath, ushort gatewayLoopbackPort, string workingDirectory)
    {
        if (!File.Exists(desktopExePath))
            throw new FileNotFoundException($"找不到 Claude Desktop 可执行文件：{desktopExePath}");
        if (!Directory.Exists(workingDirectory))
            throw new DirectoryNotFoundException($"工作目录不存在：{workingDirectory}");

        var psi = new ProcessStartInfo(desktopExePath,
            DesktopArguments(gatewayLoopbackPort))
        {
            WorkingDirectory = Path.GetFullPath(workingDirectory),
            UseShellExecute = false
        };
        foreach (var kv in BuildControlledProxyEnvironment(gatewayLoopbackPort, workingDirectory))
        {
            psi.Environment[kv.Key] = kv.Value;
        }
        return psi;
    }

    internal static string DesktopArguments(ushort gatewayLoopbackPort) =>
        $"--proxy-server=\"http://127.0.0.1:{gatewayLoopbackPort}\" --host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\"";
}
