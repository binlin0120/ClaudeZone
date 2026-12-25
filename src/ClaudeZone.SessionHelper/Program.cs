using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.SystemCheck;

namespace ClaudeZone.SessionHelper;

/// <summary>
/// Hardened low-privilege User-Session Helper (R3: CZ-23, CZ-38, CZ-41):
/// - Strictly parses readback / apply-pending / verify-relogin and rejects ANY unknown argument with exit code 2 (CZ-38);
/// - Supports --session-id assertion alongside --store &amp; --confirm;
/// - Rejects admin elevation, WTS Session mismatch, SID mismatch, reparse-point store paths, and Single-Language OS;
/// - Rolls back already-written HKCU values if writing fails midway;
/// - REQUIRES fresh child-process readback AND uses SessionReadbackVerifier (ZERO silent TargetValue substitution!);
/// - Distinguishes AwaitingReloginVerification from Completed when AccountDisplayLanguage requires relogin!
/// </summary>
internal static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    private static int Main(string[] args)
    {
        try { return Execute(args); }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or IOException or JsonException)
        {
            Console.Error.WriteLine($"[失败] 任务读取或状态登记异常 ({ex.GetType().Name})，请核对现场与原任务，勿重复写入。");
            return 8;
        }
    }

    private static int Execute(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length > 0 && args[0] is "--version" or "-v" or "version")
        {
            Console.WriteLine(BuildInfo.Banner("SessionHelper"));
            return 0;
        }
        if (args.Length == 0 || args[0] is "--help" or "-h")
        {
            PrintUsage();
            return 0;
        }

        var cmd = args[0].ToLowerInvariant();
        if (cmd == "readback")
        {
            if (args.Length > 1)
            {
                Console.Error.WriteLine($"[参数错误] readback 不接受额外参数：{args[1]}");
                return 2;
            }
            var snap = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();
            Console.WriteLine(JsonSerializer.Serialize(snap, JsonOpts));
            return 0;
        }

        if (cmd is "apply-pending" or "verify-relogin" or "recheck-pending")
        {
            if (!TryParseTaskArgs(args.Skip(1).ToArray(), requireConfirmFlag: cmd == "apply-pending",
                out var storePath, out var expectedSessionArg, out var expectedTask, out var confirmed, out var parseErr))
            {
                Console.Error.WriteLine($"[参数错误] {parseErr}");
                return 2;
            }

            if (cmd == "apply-pending" && !confirmed)
            {
                Console.Error.WriteLine("[拦截] 安全红线：必须由客户明确确认（--confirm）才允许修改当前会话语言和区域设置。");
                return 3;
            }

            SharedFolderIsolator.AssertNoReparsePointInPath(storePath!);

            var identity = WindowsIdentity.GetCurrent();
            var currentSid = identity.User?.Value ?? "";
            var isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            if (!ProcessIdToSessionId((uint)System.Environment.ProcessId, out var currentSessionId) || currentSessionId == 0)
            {
                Console.Error.WriteLine("[拒绝] 无法确认当前交互会话。");
                return 4;
            }

            if (isAdmin)
            {
                Console.Error.WriteLine("[拒绝] 安全拦截（CZ-23）：SessionHelper 严禁在管理员提权令牌下代写普通用户 HKCU，请在目标标准账户桌面会话中运行。");
                return 4;
            }

            if (expectedSessionArg is { } cliSess && cliSess != currentSessionId)
            {
                Console.Error.WriteLine($"[拒绝] 命令行指定 --session-id={cliSess} 与当前进程 WTS SessionId={currentSessionId} 不匹配！");
                return 4;
            }

            var store = new EnvironmentBaselineStore(storePath!);
            var task = store.GetPendingTaskForSid(currentSid);
            if (expectedTask != null && task?.TaskId != expectedTask)
            {
                Console.Error.WriteLine("待办已变化，请重新确认。");
                return 4;
            }
            if (task is null)
            {
                if (cmd == "verify-relogin")
                {
                    Console.Error.WriteLine("[拒绝] 当前账户未找到待复核任务，不能认定重登已通过。");
                    return 4;
                }
                Console.WriteLine($"[跳过] 当前会话 SID ({currentSid}) 没有待执行的账户级环境任务。");
                return 0;
            }

            if (!string.Equals(task.TargetAccountSid, currentSid, StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine($"[拒绝] 会话 SID 不匹配：当前={currentSid}，任务目标={task.TargetAccountSid}。");
                return 4;
            }

            var login = InteractiveLogon.Read(currentSessionId);
            var recheck = cmd == "recheck-pending";
            if (login is null || !(recheck ? expectedTask != null && login.AllowsRecheck(task, currentSid)
                : login.Allows(task, currentSid, cmd == "verify-relogin")))
            {
                Console.Error.WriteLine("[拒绝] 登录身份、会话或任务状态不匹配。写入须在原会话，复核须为待复核任务且已注销重登。旧版缺少登录记录时请重新预览确认。");
                return 4;
            }

            if (cmd == "verify-relogin")
                return RunVerifyRelogin(store, task, currentSessionId);

            if (recheck)
            {
                var observed = ReadbackFromFreshProcessStrict();
                if (observed is null) { Console.Error.WriteLine("暂时无法读取账户设置，请稍后重试。"); return 6; }
                return FinishReadback(store, task, login, observed);
            }

            var edition = WindowsEditionChecker.InspectCurrentHost();
            if (edition.IsSingleLanguageLocked && task.AccountFields.Any(f => f.FieldKey == "AccountDisplayLanguage"))
            {
                Console.Error.WriteLine($"[拦截] {edition.AdvisoryMessage}");
                return 5;
            }

            var preSnap = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();
            Console.WriteLine($"[执行] 正在目标会话 Session={currentSessionId} (SID={currentSid}) 应用 {task.AccountFields.Length} 项账户级设置...");
            if (task.AccountFields.Length == 0 || task.AccountFields.Any(f =>
                f.Scope != EnvironmentFieldScope.DedicatedAccount || f.TargetAccountSid != currentSid ||
                f.FieldKey == "BrowserLanguage" || !EnvironmentSteps.SameValue(f.FieldKey, EnvironmentPreviewEngine.ExtractSnapshotFieldValue(preSnap, f.FieldKey), f.OriginalValue)))
            {
                Console.Error.WriteLine("待办字段或现场已变化，请检查现值，撤销旧待办再重新预览。");
                return 4;
            }
            var display = task.AccountFields.FirstOrDefault(f => f.FieldKey == "AccountDisplayLanguage");
            if (display != null && WindowsEnvironmentInspector.HasDisplayLanguage(display.TargetValue) != true)
            {
                Console.Error.WriteLine($"请先在管理员账户安装 {display.TargetValue} 显示语言包，当前账户设置尚未写入。");
                return 5;
            }
            var writeErrors = ApplyAllAccountFieldsWithRollback(task, preSnap);
            if (writeErrors.Count > 0)
            {
                foreach (var e in writeErrors) Console.Error.WriteLine($"  - {e}");
                return 1;
            }

            var freshSnap = ReadbackFromFreshProcessStrict();
            if (freshSnap is null)
            {
                Console.Error.WriteLine("[失败] 无法启动独立新进程执行环境回读验证，拒绝标记任务完成。");
                return 6;
            }

            var changed = task.AccountFields.Select(f => f.FieldKey).ToHashSet();
            if (changed.Contains("AccountCultureName") || changed.Any(EnvironmentSteps.IsLanguageListField))
            {
                foreach (var field in new[] { "AccountShortDate", "AccountCurrencySymbol", "AccountMeasurementSystem",
                    "AccountUses24HourClock", "AccountCultureName", "AccountDisplayLanguage", "AccountGeoId" })
                    if (!changed.Contains(field) && EnvironmentPreviewEngine.ExtractSnapshotFieldValue(preSnap, field) !=
                        EnvironmentPreviewEngine.ExtractSnapshotFieldValue(freshSnap, field))
                    {
                        Console.Error.WriteLine($"未勾选的项目发生了变化：{field}。请复查账户设置。");
                        return 7;
                    }
            }
            return FinishReadback(store, task, login, freshSnap);
        }

        Console.Error.WriteLine($"未知命令：{cmd}");
        PrintUsage();
        return 2;
    }

    private static int FinishReadback(EnvironmentBaselineStore store, PendingSessionTask task,
        InteractiveLogon login, EnvironmentSnapshot freshSnap)
    {
        var currentSessionId = login.SessionId;
        var verify = SessionReadbackVerifier.Verify(task, freshSnap);
        if (verify.Mismatches.Length > 0 || verify.UnknownFieldKeys.Length > 0)
        {
            Console.Error.WriteLine("以下设置还没有生效，请核对后再操作：");
            foreach (var m in verify.Mismatches) Console.Error.WriteLine($"  - {m}");
            return 7;
        }

        if (verify.RequiresReloginVerification)
        {
            store.MarkPendingTaskAwaitingRelogin(task.TaskId, login.LogonFileTime, $"Session={currentSessionId} 立即项回读通过；DisplayLanguage 待重新登录后复核 ({DateTimeOffset.UtcNow:O})");
            Console.WriteLine("[待重新登录复核] 立即生效字段已全部通过新进程回读；显示语言需重新登录专用账户后执行 verify-relogin 完成最终闭环。");
            Console.WriteLine(JsonSerializer.Serialize(new { state = "AwaitingReloginVerification", completed = false, readback = freshSnap }, JsonOpts));
            return 0;
        }

        store.MarkPendingTaskCompleted(task.TaskId, freshSnap, $"Session={currentSessionId} 新进程逐字段回读 100% 通过 ({DateTimeOffset.UtcNow:O})");
        Console.WriteLine("[完成] 目标会话全部账户级设置已写入并通过独立新进程逐字段回读验证！");
        Console.WriteLine(JsonSerializer.Serialize(new { state = "Completed", completed = true, readback = freshSnap }, JsonOpts));
        return 0;
    }

    private static int RunVerifyRelogin(EnvironmentBaselineStore store, PendingSessionTask task, uint currentSessionId)
    {
        var freshSnap = ReadbackFromFreshProcessStrict();
        if (freshSnap is null)
        {
            Console.Error.WriteLine("[失败] 无法启动独立新进程执行重新登录后回读。");
            return 6;
        }
        var verify = SessionReadbackVerifier.Verify(task, freshSnap);
        if (!verify.AllVerifiedImmediate)
        {
            Console.Error.WriteLine("[未完成] 重新登录后仍有未生效或不符项：");
            foreach (var m in verify.Mismatches) Console.Error.WriteLine($"  - {m}");
            if (verify.RequiresReloginVerification)
                Console.Error.WriteLine("  - AccountDisplayLanguage 仍未在当前登录会话 UI 中生效（请确认已注销并重新登录目标专用账户）。");
            return 7;
        }

        store.MarkPendingTaskCompleted(task.TaskId, freshSnap, $"Session={currentSessionId} 重新登录后全量逐字段回读 100% 通过 ({DateTimeOffset.UtcNow:O})", PendingSessionTaskState.AwaitingReloginVerification);
        Console.WriteLine("[完成] 重新登录后全部账户级字段（含显示语言）回读验证通过！");
        Console.WriteLine(JsonSerializer.Serialize(new { state = "Completed", completed = true, readback = freshSnap }, JsonOpts));
        return 0;
    }

    private static bool TryParseTaskArgs(
        string[] args,
        bool requireConfirmFlag,
        out string? storePath,
        out uint? sessionId,
        out string? expectedTask,
        out bool confirmed,
        out string? error)
    {
        storePath = null;
        sessionId = null;
        expectedTask = null;
        confirmed = false;
        error = null;

        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (a == "--store")
            {
                if (i + 1 >= args.Length) { error = "参数 --store 缺少文件路径。"; return false; }
                storePath = args[++i];
            }
            else if (a == "--task-id")
            {
                if (++i >= args.Length || string.IsNullOrWhiteSpace(args[i])) { error = "任务标识缺失"; return false; }
                expectedTask = args[i];
            }
            else if (a == "--session-id")
            {
                if (i + 1 >= args.Length || !uint.TryParse(args[++i], out var sid))
                {
                    error = "参数 --session-id 需要无符号整数。";
                    return false;
                }
                sessionId = sid;
            }
            else if (a == "--confirm")
            {
                confirmed = true;
            }
            else
            {
                error = $"未知参数：{a}。";
                return false;
            }
        }

        if (string.IsNullOrWhiteSpace(storePath))
        {
            error = "缺少必需参数 --store <环境状态文件路径>。";
            return false;
        }
        _ = requireConfirmFlag;
        return true;
    }

    private static void PrintUsage()
    {
        Console.WriteLine(BuildInfo.Banner("SessionHelper"));
        Console.WriteLine("用法:");
        Console.WriteLine("  readback                                                                 只读回读当前会话语言/区域/键盘/时区状态 (JSON)");
        Console.WriteLine("  apply-pending --store <path> [--session-id <WTS会话ID>] --confirm        核验低权身份与WTS会话，写入账户级字段并经新进程逐项比对");
        Console.WriteLine("  recheck-pending --store <path> --task-id <id>                           仅复查已写入的账户设置，不修改系统设置");
        Console.WriteLine("  verify-relogin --store <path> [--session-id <WTS会话ID>]                 重新登录后复核 DisplayLanguage 并闭合任务状态");
    }

    private static List<string> ApplyAllAccountFieldsWithRollback(PendingSessionTask task, EnvironmentSnapshot preSnap)
    {
        var errors = new List<string>();
        var psLines = new List<string> { "$ErrorActionPreference = 'Stop'" };
        var writtenHkcu = new List<(string Name, string OldValue)>();
        var overrides = new List<(string Name, string Value, string Old)>();

        var needsIntl = task.AccountFields.Any(f => f.FieldKey is "AccountPreferredLanguages" or
            "AccountKeyboardLayout" or "AccountDisplayLanguage" or "AccountCultureName" or "AccountGeoId");
        var pwsh = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ProgramFiles),
            @"PowerShell\7\pwsh.exe");
        var bundled = Path.Combine(AppContext.BaseDirectory, "pwsh", "pwsh.exe");
        if (File.Exists(bundled)) pwsh = bundled;
        if (needsIntl && !File.Exists(pwsh))
            return ["需要 PowerShell 7 国际化接口。请检查标准安装目录或包内 pwsh 目录，本次未写入。"];
        var keyboard = task.AccountFields.FirstOrDefault(f => f.FieldKey == "AccountKeyboardLayout");
        var languages = task.AccountFields.FirstOrDefault(f => f.FieldKey == "AccountPreferredLanguages");
        bool Selected(string field) => task.AccountFields.Any(f => f.FieldKey == field);
        var writeList = keyboard != null || languages != null;
        if (writeList)
        {
            var tags = languages?.TargetValue.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                ?? preSnap.AccountPreferredLanguages;
            if (tags.Length == 0) return ["语言列表为空，未写入。"];
            psLines.Add($"$langs = New-WinUserLanguageList -Language '{EscapePs(tags[0])}'");
            foreach (var tag in tags.Skip(1)) psLines.Add($"$langs.Add('{EscapePs(tag)}')");
            if (keyboard != null)
            {
                var targets = keyboard.TargetValue.Split('+');
                var cleared = new HashSet<int>();
                foreach (var target in targets)
                {
                    var parts = target.Split(':');
                    var layout = parts[^1];
                    if (parts.Length > 2 || layout.Length != 8 || !layout.All(Uri.IsHexDigit))
                        return ["不支持该键盘布局，未写入。"];
                    var language = parts.Length == 2 ? parts[0] : layout[^4..];
                    if (language.Length != 4 || !language.All(Uri.IsHexDigit)) return ["无效输入语言，未写入。"];
                    var index = Array.FindIndex(tags, tag => System.Globalization.CultureInfo.GetCultureInfo(EnvironmentSteps.PreferredTag(tag)).LCID
                        .ToString("X4").Equals(language, StringComparison.OrdinalIgnoreCase));
                    if (index < 0) return ["目标输入语言未在首选列表中，未写入。"];
                    // A plain preload KLID can represent a text service (Japanese IME, Chinese Pinyin).
                    // Keep the Windows defaults instead of replacing those TIPs with a bare keyboard.
                    if (layout.Equals("0000" + language, StringComparison.OrdinalIgnoreCase) && language is "0411" or "0804" or "0412" or "0404" or "0C04" or "042A")
                        continue;
                    if (cleared.Add(index)) psLines.Add($"$langs[{index}].InputMethodTips.Clear()");
                    psLines.Add($"$langs[{index}].InputMethodTips.Add('{language}:{layout}')");
                }
            }
            psLines.Add("Set-WinUserLanguageList -LanguageList $langs -Force");
            // Windows otherwise derives UI and regional format from the first preferred language.
            if (!Selected("AccountDisplayLanguage"))
            {
                var keepUi = preSnap.PreferredUiLanguageOverride ?? preSnap.AccountDisplayLanguage;
                psLines.Add($"Set-WinUILanguageOverride -Language '{EscapePs(keepUi)}'");
            }
            if (!Selected("AccountCultureName"))
                psLines.Add($"Set-Culture -CultureInfo '{EscapePs(preSnap.AccountCultureName)}'");
        }
        foreach (var f in task.AccountFields)
        {
            if (f.Scope != EnvironmentFieldScope.DedicatedAccount) continue;
            switch (f.FieldKey)
            {
                case "AccountCultureName":
                    psLines.Add($"Set-Culture -CultureInfo '{EscapePs(f.TargetValue)}'");
                    break;
                case "AccountGeoId":
                    if (int.TryParse(f.TargetValue, out var geo))
                        psLines.Add($"Set-WinHomeLocation -GeoId {geo}");
                    else
                        errors.Add($"无效的 GeoID 值：{f.TargetValue}");
                    break;
                case "AccountDisplayLanguage":
                    psLines.Add($"Set-WinUILanguageOverride -Language '{EscapePs(f.TargetValue)}'");
                    break;
                case "AccountPreferredLanguages":
                case "AccountKeyboardLayout":
                    break; // One combined WinUserLanguageList operation above.
                case "AccountShortDate":
                    overrides.Add(("sShortDate", f.TargetValue, preSnap.AccountShortDate));
                    break;
                case "AccountUses24HourClock":
                    overrides.Add(("sShortTime", f.TargetValue == "24小时制" ? "HH:mm" : "h:mm tt",
                        preSnap.AccountUses24HourClock ? "HH:mm" : "h:mm tt"));
                    break;
                case "AccountCurrencySymbol":
                    overrides.Add(("sCurrency", f.TargetValue, preSnap.AccountCurrencySymbol));
                    break;
                case "AccountMeasurementSystem":
                    overrides.Add(("iMeasure", f.TargetValue.Equals("Metric", StringComparison.OrdinalIgnoreCase) ? "0" : "1",
                        preSnap.AccountMeasurementSystem.Equals("Metric", StringComparison.OrdinalIgnoreCase) ? "0" : "1"));
                    break;
                default:
                    errors.Add($"不支持的账户级字段 '{f.FieldKey}'，拒绝静默忽略。");
                    break;
            }
        }

        if (writeList || Selected("AccountCultureName"))
        {
            // Preserve exact custom formats (including separators and AM/PM conventions), not inferred defaults.
            using var intl = Registry.CurrentUser.OpenSubKey(@"Control Panel\International");
            foreach (var (key, name) in new[] {
                ("AccountShortDate", "sShortDate"), ("AccountCurrencySymbol", "sCurrency"),
                ("AccountMeasurementSystem", "iMeasure"), ("AccountUses24HourClock", "sShortTime"),
                ("AccountUses24HourClock", "sTimeFormat"), ("AccountUses24HourClock", "iTime") })
            {
                if (!Selected(key) && intl?.GetValue(name) is string saved)
                    overrides.Add((name, saved, saved));
            }
        }

        if (errors.Count == 0 && psLines.Count > 1)
        {
            var script = string.Join("; ", psLines);
            var psi = new ProcessStartInfo(pwsh)
            {
                ArgumentList = { "-NoProfile", "-NonInteractive", "-Command", script },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            psi.Environment["POWERSHELL_TELEMETRY_OPTOUT"] = "1";
            using var p = Process.Start(psi);
            if (p is null)
            {
                errors.Add("无法启动 pwsh.exe 执行账户级国际化接口。");
            }
            else
            {
                _ = p.StandardOutput.ReadToEndAsync();
                var errTask = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(15000))
                {
                    try { p.Kill(true); } catch { }
                    errors.Add("执行账户级国际化接口超时。");
                }
                else if (p.ExitCode != 0)
                {
                    errors.Add($"国际化接口返回失败（ExitCode={p.ExitCode}）：{errTask.GetAwaiter().GetResult().Trim()}");
                }
            }
        }

        // Set-Culture may reset formats. Apply explicit per-user overrides last.
        foreach (var field in overrides)
        {
            if (errors.Count != 0) break;
            if (field.Old == field.Value)
            {
                using var intl = Registry.CurrentUser.OpenSubKey(@"Control Panel\International");
                if (intl?.GetValue(field.Name) as string == field.Value) continue;
            }
            SetHkcuInternational(field.Name, field.Value, field.Old, writtenHkcu, errors);
        }
        if (errors.Count > 0 && writtenHkcu.Count > 0)
        {
            // Best-effort rollback of HKCU keys written in this failed batch (CZ-20, CZ-23)
            for (var i = writtenHkcu.Count - 1; i >= 0; i--)
            {
                try
                {
                    using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\International", writable: true);
                    key?.SetValue(writtenHkcu[i].Name, writtenHkcu[i].OldValue, RegistryValueKind.String);
                }
                catch (Exception ex) { errors.Add($"恢复 {writtenHkcu[i].Name} 失败 {ex.Message}"); }
            }
        }
        return errors;
    }

    private static bool SetHkcuInternational(string valueName, string value, string oldValue, List<(string, string)> written, List<string> errors)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\International", writable: true)
                ?? throw new InvalidOperationException("无法打开 HKCU\\Control Panel\\International。");
            key.SetValue(valueName, value, RegistryValueKind.String);
            written.Add((valueName, oldValue));
            return true;
        }
        catch (Exception ex)
        {
            errors.Add($"写入 {valueName} 失败：{ex.Message}");
            return false;
        }
    }

    private static EnvironmentSnapshot? ReadbackFromFreshProcessStrict()
    {
        var self = System.Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(self) || !File.Exists(self)) return null;

        var psi = new ProcessStartInfo(self, "readback")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            StandardOutputEncoding = Encoding.UTF8
        };
        using var p = Process.Start(psi);
        if (p is null) return null;
        var outTask = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(8000))
        {
            try { p.Kill(true); } catch { }
            return null;
        }
        if (p.ExitCode != 0) return null;
        var stdout = outTask.GetAwaiter().GetResult();
        return string.IsNullOrWhiteSpace(stdout) ? null : JsonSerializer.Deserialize<EnvironmentSnapshot>(stdout, JsonOpts);
    }

    public static List<string> VerifyFieldsAgainstReadback(PendingSessionTask task, EnvironmentSnapshot snap) =>
        [.. SessionReadbackVerifier.Verify(task, snap).Mismatches];

    private static string EscapePs(string s) => s.Replace("'", "''");
}
