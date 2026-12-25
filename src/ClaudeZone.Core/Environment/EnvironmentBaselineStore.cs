using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ClaudeZone.Core.Environment;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EnvironmentFieldScope
{
    MachineSystem,
    DedicatedAccount
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EnvironmentApplyRequirement
{
    Immediate,
    RequiresRelogin,
    RequiresReboot
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FieldExecutionStatus
{
    AppliedAndVerified,
    DeferredToTargetSession,
    SkippedUnchanged,
    RolledBack,
    Failed
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum PendingSessionTaskState
{
    Pending,
    AwaitingReloginVerification,
    Completed,
    Failed
}

public sealed record EnvironmentFieldRecord(
    string FieldKey,
    string DisplayName,
    EnvironmentFieldScope Scope,
    string? TargetAccountSid,
    string OriginalValue,
    bool ExistedOriginally,
    string TargetValue,
    string? LastWrittenValue,
    string? ReadbackValue,
    FieldExecutionStatus Status,
    bool IsRequired,
    bool RequiresAdmin,
    EnvironmentApplyRequirement EffectRequirement,
    string? FailureReason = null);

/// <summary>
/// Full symmetric machine + account snapshot (CZ-22, CZ-23).
/// Records original existence flags, pending UI language override, and explicit read errors.
/// </summary>
public sealed record EnvironmentSnapshot(
    DateTimeOffset CapturedUtc,
    string SnapshotLabel,
    string SystemTimeZoneId,
    bool DynamicDaylightTimeDisabled,
    bool AutoTimeZoneDisabled,
    int? TzAutoUpdateOriginalStart,
    bool TzAutoUpdateKeyExisted,
    bool W32TimeRunning,
    string SystemNonUnicodeLocale,
    string SystemPreferredUiLanguage,
    string AccountSid,
    string AccountDisplayLanguage,
    string[] AccountPreferredLanguages,
    string AccountCultureName,
    int? AccountGeoId,
    string AccountKeyboardLayout,
    string[] AccountKeyboardPreloadList,
    bool KeepUsLoginKeyboard,
    string AccountShortDate,
    bool AccountUses24HourClock,
    string AccountCurrencySymbol,
    string AccountMeasurementSystem,
    string BrowserLanguage,
    bool OriginalProxyEnabled,
    string OriginalProxyServer,
    Dictionary<string, bool>? FieldExistedMap = null,
    Dictionary<string, string>? ReadErrors = null,
    string? PreferredUiLanguageOverride = null);

public sealed record PendingSessionTask(
    string TaskId,
    string TargetAccountSid,
    uint? TargetSessionId,
    DateTimeOffset CreatedUtc,
    string TemplateId,
    EnvironmentFieldRecord[] AccountFields,
    bool KeepUsLoginKeyboard,
    bool Completed,
    string? LastVerificationSummary = null,
    PendingSessionTaskState State = PendingSessionTaskState.Pending,
    long? AppliedLogonFileTime = null,
    DateTimeOffset? AwaitingSinceUtc = null);

/// <summary>
/// Strict per-SID + machine baseline store (CZ-22):
/// - NEVER returns UserA's account baseline when UserB is requested!
/// - Uses process-wide named Mutex + atomic write-and-move to prevent concurrent overwrite races!
/// </summary>
public sealed class EnvironmentStateDocument
{
    public string Version { get; set; } = BuildInfo.CandidateVersion;
    public EnvironmentSnapshot? MachineOriginalBaseline { get; set; }
    public Dictionary<string, EnvironmentSnapshot> PerSidOriginalBaselines { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public EnvironmentSnapshot? FirstOriginalBaseline { get; set; }
    public Dictionary<string, EnvironmentSnapshot> PerSidLastSuccessfulConfigs { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public EnvironmentSnapshot? LastSuccessfulConfig { get; set; }
    public string ActiveProfileMode { get; set; } = "Daily";
    public List<PendingSessionTask> PendingOperations { get; set; } = [];
    public List<EnvironmentFieldRecord> LastTransactionLedger { get; set; } = [];
}

public sealed class EnvironmentBaselineStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly string _filePath;
    private readonly string _mutexName;

    public EnvironmentBaselineStore(string filePath)
    {
        _filePath = Path.GetFullPath(filePath);
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_filePath.ToLowerInvariant())))[..24];
        _mutexName = $"Local\\ClaudeZoneEnvStore_{hash}";
    }

    public string StorePath => _filePath;

    public EnvironmentStateDocument Load() => WithStoreLock(LoadUnlocked);

    public void Save(EnvironmentStateDocument doc) => WithStoreLock(() => SaveUnlocked(doc));

    /// <summary>
    /// Freezes true original baseline ONCE per machine and per account SID. NEVER overwrites once captured!
    /// </summary>
    public bool EnsureFirstBaselineFrozen(EnvironmentSnapshot currentRealState)
    {
        return WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            var changed = false;

            if (doc.MachineOriginalBaseline is null)
            {
                doc.MachineOriginalBaseline = currentRealState with { SnapshotLabel = "MachineOriginalBaseline" };
                doc.FirstOriginalBaseline = doc.MachineOriginalBaseline;
                changed = true;
            }

            if (!string.IsNullOrWhiteSpace(currentRealState.AccountSid) &&
                !doc.PerSidOriginalBaselines.ContainsKey(currentRealState.AccountSid))
            {
                doc.PerSidOriginalBaselines[currentRealState.AccountSid] =
                    currentRealState with { SnapshotLabel = $"AccountOriginal:{currentRealState.AccountSid}" };
                changed = true;
            }

            if (changed) SaveUnlocked(doc);
            return changed;
        });
    }

    /// <summary>
    /// Strict per-SID original baseline lookup (CZ-22).
    /// NEVER falls back to another user's SID baseline! Returns null if the requested SID has never been frozen.
    /// </summary>
    public EnvironmentSnapshot? GetOriginalBaselineForSid(string? accountSid)
    {
        if (string.IsNullOrWhiteSpace(accountSid)) return null;
        return WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            if (!doc.PerSidOriginalBaselines.TryGetValue(accountSid, out var perSid))
                return null; // CZ-22: NEVER return UserA's baseline for UserB!

            var mach = doc.MachineOriginalBaseline ?? perSid;
            return perSid with
            {
                SystemTimeZoneId = mach.SystemTimeZoneId,
                DynamicDaylightTimeDisabled = mach.DynamicDaylightTimeDisabled,
                AutoTimeZoneDisabled = mach.AutoTimeZoneDisabled,
                TzAutoUpdateOriginalStart = mach.TzAutoUpdateOriginalStart,
                TzAutoUpdateKeyExisted = mach.TzAutoUpdateKeyExisted,
                SystemNonUnicodeLocale = mach.SystemNonUnicodeLocale,
                SystemPreferredUiLanguage = mach.SystemPreferredUiLanguage
            };
        });
    }

    public EnvironmentSnapshot? GetMachineOriginalBaseline() =>
        WithStoreLock(() => LoadUnlocked().MachineOriginalBaseline);

    public EnvironmentSnapshot? GetLastSuccessfulConfigForSid(string? accountSid)
    {
        if (string.IsNullOrWhiteSpace(accountSid)) return null;
        return WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            if (doc.PerSidLastSuccessfulConfigs.TryGetValue(accountSid, out var perSid))
                return perSid;
            if (doc.LastSuccessfulConfig is not null &&
                string.Equals(doc.LastSuccessfulConfig.AccountSid, accountSid, StringComparison.OrdinalIgnoreCase))
                return doc.LastSuccessfulConfig;
            return null;
        });
    }

    public void RecordTransactionLedger(IReadOnlyList<EnvironmentFieldRecord> ledger)
    {
        WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            doc.LastTransactionLedger = [.. ledger];
            SaveUnlocked(doc);
        });
    }

    public void RecordSuccessfulApply(
        string activeProfileMode,
        EnvironmentSnapshot appliedSnapshot,
        IReadOnlyList<EnvironmentFieldRecord> ledger)
    {
        WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            if (doc.FirstOriginalBaseline is null && doc.MachineOriginalBaseline is null)
                throw new InvalidOperationException("必须先冻结首次原始基线，才能记录专用环境应用状态。");

            var stamped = appliedSnapshot with { SnapshotLabel = $"Applied:{activeProfileMode}" };
            doc.ActiveProfileMode = activeProfileMode;
            doc.LastSuccessfulConfig = stamped;
            if (!string.IsNullOrWhiteSpace(appliedSnapshot.AccountSid))
                doc.PerSidLastSuccessfulConfigs[appliedSnapshot.AccountSid] = stamped;
            doc.LastTransactionLedger = [.. ledger];
            SaveUnlocked(doc);
        });
    }

    public void EnqueuePendingAccountTask(PendingSessionTask task)
    {
        WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            if (doc.PendingOperations.Any(t => t.TaskId == task.TaskId ||
                (!t.Completed && string.Equals(t.TargetAccountSid, task.TargetAccountSid, StringComparison.OrdinalIgnoreCase))))
                throw new InvalidOperationException("已有未完成任务，请先执行或完成重登复核。");
            doc.PendingOperations.Add(task);
            SaveUnlocked(doc);
        });
    }

    public PendingSessionTask? GetPendingTaskForSid(string accountSid)
    {
        return WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            return doc.PendingOperations.LastOrDefault(t =>
                !t.Completed && string.Equals(t.TargetAccountSid, accountSid, StringComparison.OrdinalIgnoreCase));
        });
    }

    public void CancelPending(string sid, string id)
    {
        WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            if (doc.PendingOperations.RemoveAll(t => t.TargetAccountSid == sid && t.TaskId == id &&
                !t.Completed && t.State == PendingSessionTaskState.Pending) != 1)
                throw new InvalidOperationException("仅可取消当前账户仍处于待执行状态的任务。");
            SaveUnlocked(doc);
        });
    }

    public void MarkPendingTaskAwaitingRelogin(string taskId, long logonFileTime, string verificationSummary)
    {
        WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            var idx = doc.PendingOperations.FindIndex(t => t.TaskId == taskId);
            if (idx < 0 || doc.PendingOperations[idx].State != PendingSessionTaskState.Pending || doc.PendingOperations[idx].Completed)
                throw new InvalidOperationException("任务已被替换或状态已经变化，请重新读取任务。");
            doc.PendingOperations[idx] = doc.PendingOperations[idx] with
            {
                Completed = false,
                State = PendingSessionTaskState.AwaitingReloginVerification,
                AppliedLogonFileTime = logonFileTime,
                AwaitingSinceUtc = DateTimeOffset.UtcNow,
                LastVerificationSummary = verificationSummary
            };
            SaveUnlocked(doc);
        });
    }

    public void MarkPendingTaskCompleted(string taskId, EnvironmentSnapshot verified, string verificationSummary, PendingSessionTaskState expected = PendingSessionTaskState.Pending)
    {
        WithStoreLock(() =>
        {
            var doc = LoadUnlocked();
            var idx = doc.PendingOperations.FindIndex(t => t.TaskId == taskId);
            if (idx < 0 || doc.PendingOperations[idx].State != expected || doc.PendingOperations[idx].Completed)
                throw new InvalidOperationException("任务已被替换或状态已经变化，请重新读取任务。");
            var task = doc.PendingOperations[idx];
            if (!SessionReadbackVerifier.Verify(task, verified).AllVerifiedImmediate ||
                !doc.PerSidOriginalBaselines.TryGetValue(task.TargetAccountSid, out var original))
                throw new InvalidOperationException("缺少目标原始基线或回读未完成。");
            var prior = doc.PerSidLastSuccessfulConfigs.GetValueOrDefault(task.TargetAccountSid) ?? original;
            var snapshot = EnvironmentSteps.MergeAccount(prior, verified, task.AccountFields)
                with { SnapshotLabel = $"Applied:{task.TemplateId}" };
            doc.PerSidLastSuccessfulConfigs[task.TargetAccountSid] = snapshot;
            doc.LastSuccessfulConfig = snapshot;
            doc.ActiveProfileMode = task.TemplateId;
            doc.LastTransactionLedger = task.AccountFields.Select(f => f with
            {
                Status = FieldExecutionStatus.AppliedAndVerified, LastWrittenValue = f.TargetValue,
                ReadbackValue = EnvironmentPreviewEngine.ExtractSnapshotFieldValue(verified, f.FieldKey)
            }).ToList();
            doc.PendingOperations[idx] = task with
            {
                Completed = true,
                State = PendingSessionTaskState.Completed,
                LastVerificationSummary = verificationSummary
            };
            SaveUnlocked(doc);
        });
    }

    private EnvironmentStateDocument LoadUnlocked()
    {
        if (!File.Exists(_filePath))
            return new EnvironmentStateDocument();
        using var fs = new FileStream(_filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var sr = new StreamReader(fs, Encoding.UTF8);
        return JsonSerializer.Deserialize<EnvironmentStateDocument>(sr.ReadToEnd(), JsonOpts) ?? new EnvironmentStateDocument();
    }

    private void SaveUnlocked(EnvironmentStateDocument doc)
    {
        var dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = _filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var sw = new StreamWriter(fs, new UTF8Encoding(false)))
            {
                sw.Write(JsonSerializer.Serialize(doc, JsonOpts));
                sw.Flush();
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, _filePath, overwrite: true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    private T WithStoreLock<T>(Func<T> action)
    {
        using var mutex = new Mutex(false, _mutexName);
        var acquired = false;
        try
        {
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(10)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) throw new TimeoutException($"等待环境状态文件互斥锁超时：{_filePath}");
            return action();
        }
        finally
        {
            if (acquired) { try { mutex.ReleaseMutex(); } catch { } }
        }
    }

    private void WithStoreLock(Action action) => WithStoreLock(() => { action(); return 0; });
}

public sealed record SessionReadbackVerificationResult(
    bool AllVerifiedImmediate,
    bool RequiresReloginVerification,
    string[] Mismatches,
    string[] UnknownFieldKeys,
    string Summary);

/// <summary>
/// Strict field-by-field verifier for SessionHelper fresh child-process readback (CZ-23).
/// NEVER substitutes field.TargetValue for AccountDisplayLanguage or unknown fields!
/// </summary>
public static class SessionReadbackVerifier
{
    public static SessionReadbackVerificationResult Verify(PendingSessionTask task, EnvironmentSnapshot snap)
    {
        var mismatches = new List<string>();
        if (!string.Equals(task.TargetAccountSid, snap.AccountSid, StringComparison.OrdinalIgnoreCase))
            mismatches.Add("回读账户与目标身份不符");
        var unknownKeys = new List<string>();
        var requiresRelogin = false;
        if (task.AccountFields.Length == 0 || task.AccountFields.Select(f => f.FieldKey).Distinct().Count() != task.AccountFields.Length)
            mismatches.Add("待办项目为空或重复，请重新预览。");

        foreach (var f in task.AccountFields)
        {
            if (f.Scope != EnvironmentFieldScope.DedicatedAccount || f.TargetAccountSid != task.TargetAccountSid)
            {
                mismatches.Add($"{f.DisplayName} 的目标账户或范围不符。");
                continue;
            }
            var target = f.TargetValue.Trim();

            switch (f.FieldKey)
            {
                case "AccountCultureName":
                    if (!string.Equals(snap.AccountCultureName.Trim(), target, StringComparison.OrdinalIgnoreCase))
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{target}', 新进程回读='{snap.AccountCultureName}'");
                    break;

                case "AccountGeoId":
                    var actualGeo = snap.AccountGeoId?.ToString() ?? "";
                    if (!string.Equals(actualGeo, target, StringComparison.OrdinalIgnoreCase))
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{target}', 新进程回读='{actualGeo}'");
                    break;

                case "AccountShortDate":
                    if (!EnvironmentSteps.SameValue(f.FieldKey, snap.AccountShortDate.Trim(), target))
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{target}', 新进程回读='{snap.AccountShortDate}'");
                    break;

                case "AccountUses24HourClock":
                    var actualClock = snap.AccountUses24HourClock ? "24小时制" : "12小时制";
                    if (!string.Equals(actualClock, target, StringComparison.OrdinalIgnoreCase))
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{target}', 新进程回读='{actualClock}'");
                    break;

                case "AccountCurrencySymbol":
                    if (!string.Equals(snap.AccountCurrencySymbol.Trim(), target, StringComparison.OrdinalIgnoreCase))
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{target}', 新进程回读='{snap.AccountCurrencySymbol}'");
                    break;

                case "AccountMeasurementSystem":
                    if (!string.Equals(snap.AccountMeasurementSystem.Trim(), target, StringComparison.OrdinalIgnoreCase))
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{target}', 新进程回读='{snap.AccountMeasurementSystem}'");
                    break;

                case "AccountPreferredLanguages":
                    var expectedList = target.Split(',', StringSplitOptions.TrimEntries).ToList();
                    if (task.KeepUsLoginKeyboard && !expectedList.Any(x => x.Equals("en-US", StringComparison.OrdinalIgnoreCase)))
                        expectedList.Add("en-US");
                    var actualList = snap.AccountPreferredLanguages ?? [];
                    var prefMatch = snap.FieldExistedMap?.GetValueOrDefault(f.FieldKey, true) != false &&
                        snap.ReadErrors?.ContainsKey(f.FieldKey) != true && actualList.Length == expectedList.Count &&
                        EnvironmentSteps.SameValue(f.FieldKey, string.Join(",", actualList), string.Join(",", expectedList));
                    if (!prefMatch)
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{string.Join(",", expectedList)}', 新进程回读='{string.Join(",", actualList)}'");
                    break;

                case "AccountKeyboardLayout":
                    if (!EnvironmentSteps.MatchesLayouts(snap, target))
                        mismatches.Add($"键盘布局不符，目标 {target}，回读 {EnvironmentSteps.Layouts(snap)}");
                    break;

                case "AccountDisplayLanguage":
                    // CZ-23: NEVER substitute TargetValue! Must either match live UI OR match persisted UI override (requiring relogin)!
                    if (string.Equals(snap.AccountDisplayLanguage.Trim(), target, StringComparison.OrdinalIgnoreCase))
                    {
                        // Already active in fresh child process!
                    }
                    else if (f.EffectRequirement == EnvironmentApplyRequirement.RequiresRelogin &&
                             !string.IsNullOrWhiteSpace(snap.PreferredUiLanguageOverride) &&
                             string.Equals(snap.PreferredUiLanguageOverride.Trim(), target, StringComparison.OrdinalIgnoreCase))
                    {
                        requiresRelogin = true;
                    }
                    else
                    {
                        mismatches.Add($"{f.DisplayName} ({f.FieldKey}): 期望='{target}', 新进程当前UI='{snap.AccountDisplayLanguage}', 待生效Override='{snap.PreferredUiLanguageOverride ?? "(无)"}'");
                    }
                    break;

                case "BrowserLanguage":
                    mismatches.Add("旧计划包含浏览器启动参数，请重新预览，不能用系统 UI 语言代替浏览器回读。");
                    break;

                default:
                    // CZ-23: Unknown field keys MUST NEVER silently pass!
                    unknownKeys.Add(f.FieldKey);
                    mismatches.Add($"未知账户级字段 '{f.FieldKey}'（{f.DisplayName}），拒绝静默放行。");
                    break;
            }
        }

        if (task.KeepUsLoginKeyboard && !snap.KeepUsLoginKeyboard)
            mismatches.Add("登录键盘保护: 新进程回读未检测到 00000409 (US QWERTY) 预加载项");

        var okImmediate = mismatches.Count == 0 && unknownKeys.Count == 0 && !requiresRelogin;
        var summary = mismatches.Count > 0
            ? $"新进程逐字段回读存在 {mismatches.Count} 项不符或未知字段，拒绝标记完成。"
            : (requiresRelogin
                ? "立即生效字段已全部回读一致；显示语言覆写已落盘，须重新登录该账户并运行 verify-relogin 复核后方可视为完全生效。"
                : "新进程逐字段回读 100% 一致。");

        return new SessionReadbackVerificationResult(okImmediate, requiresRelogin && mismatches.Count == 0, [.. mismatches], [.. unknownKeys], summary);
    }
}
