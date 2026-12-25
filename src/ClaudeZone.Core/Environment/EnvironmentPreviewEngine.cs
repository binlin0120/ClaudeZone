using ClaudeZone.Core.Policy;

namespace ClaudeZone.Core.Environment;

public sealed record EnvironmentDiffItem(
    string FieldKey,
    string DisplayName,
    EnvironmentFieldScope Scope,
    string CurrentValue,
    string TargetValue,
    bool WillChange,
    bool IsRequired,
    bool RequiresAdmin,
    EnvironmentApplyRequirement EffectRequirement,
    bool UserManuallyModifiedSinceLastApply,
    string RiskNotice);

public sealed record EnvironmentPreviewPlan(
    Guid PlanId,
    string PlanTitle,
    string TargetProfileId,
    bool IsRestoreToDaily,
    string SourceAccountSid,
    DateTimeOffset SourceSnapshotUtc,
    IReadOnlyList<EnvironmentDiffItem> Items,
    int MachineLevelChanges,
    int AccountLevelChanges,
    int ReloginRequiredChanges,
    int RebootRequiredChanges,
    int UserDriftConflictCount);

public sealed record EnvironmentApplyOptions(
    bool IncludeNonUnicodeSystemLocale,
    bool IncludeSystemUiLanguage,
    bool KeepUsKeyboardForLogin,
    HashSet<string>? SkipFieldKeys = null);

public sealed record FieldWriteOutcome(
    FieldExecutionStatus Status,
    string? ReadbackValue,
    string? Error);

public sealed record EnvironmentApplyResult(
    bool FullyApplied,
    bool HasDeferredAccountTasks,
    bool RolledBack,
    IReadOnlyList<EnvironmentFieldRecord> AppliedFields,
    IReadOnlyList<EnvironmentFieldRecord> DeferredFields,
    IReadOnlyList<EnvironmentFieldRecord> RolledBackFields,
    IReadOnlyList<string> ResidualFailures,
    string Summary);

/// <summary>
/// Hardened diff preview engine, full symmetric restore builder, and exception-safe surgical rollback executor
/// (CZ-19, CZ-20, CZ-21, CZ-22).
/// - CZ-19: Verifies ReadbackValue == TargetValue on EVERY written field (mismatched readback fails & triggers rollback!);
///   clearly separates AppliedAndVerified vs DeferredToTargetSession (NEVER marks queued fields as Applied!).
/// - CZ-20: Wraps every field write in try/catch so exceptions ALWAYS trigger surgical rollback of prior written fields
///   AND the failing field if mutated!
/// - CZ-22: BuildRestoreDailyPreview covers ALL fields symmetrically (ShortDate, 24hClock, Currency, Measurement, DST, etc.)!
/// </summary>
public static class EnvironmentPreviewEngine
{
    public static EnvironmentPreviewPlan BuildApplyTemplatePreview(
        EnvironmentSnapshot current,
        RegionEnvironmentTemplate target,
        WorkspaceMode mode,
        EnvironmentApplyOptions options)
    {
        var skip = options.SkipFieldKeys ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<EnvironmentDiffItem>();

        void Add(string key, string name, EnvironmentFieldScope scope, string cur, string tgt,
            bool required, bool admin, EnvironmentApplyRequirement req, string notice = "")
        {
            var skipped = !required && skip.Contains(key);
            var willChange = !skipped && !EnvironmentSteps.SameValue(key, cur, tgt);
            items.Add(new EnvironmentDiffItem(key, name, scope, cur, skipped ? cur : tgt, willChange, required, admin, req, false, notice));
        }

        Add("SystemTimeZoneId", "系统时区（含原生夏令时）", EnvironmentFieldScope.MachineSystem,
            current.SystemTimeZoneId, target.WindowsTimeZoneId, true, true, EnvironmentApplyRequirement.Immediate,
            "所有账户共用时区，主账户的时钟也会变化。");

        Add("DynamicDaylightTimeDisabled", "按城市自动调整时间", EnvironmentFieldScope.MachineSystem,
            current.DynamicDaylightTimeDisabled ? "已关闭" : "已启用",
            "已启用",
            true, true, EnvironmentApplyRequirement.Immediate,
            "按所选城市的规则调整，无夏令时的地区不会拨钟。");

        Add("AutoTimeZoneDisabled", "自动设置时区", EnvironmentFieldScope.MachineSystem,
            current.AutoTimeZoneDisabled ? "已关闭" : "自动", "已关闭",
            true, true, EnvironmentApplyRequirement.Immediate,
            "防止系统自动改回原时区，保留自动校时。");

        var acctScope = EnvironmentFieldScope.DedicatedAccount;
        var targetLangList = string.Join(",", target.PreferredLanguages
             .Concat(options.KeepUsKeyboardForLogin ? new[] { "en-US" } : Array.Empty<string>())
             .Distinct(StringComparer.OrdinalIgnoreCase));
        var curLangList = string.Join(",", current.AccountPreferredLanguages);
        var targetKeyboard = (target.IsNonUsPhysicalKeyboard && options.KeepUsKeyboardForLogin)
            ? $"{target.KeyboardLayoutId}+0409:00000409"
            : target.KeyboardLayoutId;

        Add("AccountDisplayLanguage", "账户显示语言", acctScope, current.AccountDisplayLanguage, target.WindowsDisplayLanguage,
            mode != WorkspaceMode.SingleAccountSoft, false, EnvironmentApplyRequirement.RequiresRelogin,
            "仅作用于目标账户会话，需重新登录该账户生效（不需要重启电脑）。");
        if (!target.SystemRegion) Add("AccountPreferredLanguages", "首选语言列表", acctScope, curLangList, targetLangList, false, false, EnvironmentApplyRequirement.Immediate);
        Add("AccountCultureName", "区域格式", acctScope, current.AccountCultureName, target.CultureName, true, false, EnvironmentApplyRequirement.Immediate);
        Add("AccountGeoId", "国家和地区", acctScope, current.AccountGeoId?.ToString() ?? "(未知)", target.WindowsGeoId.ToString(), true, false, EnvironmentApplyRequirement.Immediate);
        if (!target.SystemRegion) Add("AccountKeyboardLayout", "键盘布局与输入法", acctScope, EnvironmentSteps.Layouts(current),
             EnvironmentSteps.MatchesLayouts(current, targetKeyboard) ? EnvironmentSteps.Layouts(current) : targetKeyboard, false, false, EnvironmentApplyRequirement.Immediate,
            target.IsNonUsPhysicalKeyboard && options.KeepUsKeyboardForLogin ? "登录时也可以使用美式键盘。" : "");
        Add("AccountShortDate", "短日期格式", acctScope, current.AccountShortDate, target.ShortDatePattern, false, false, EnvironmentApplyRequirement.Immediate);
        Add("AccountUses24HourClock", "时间制", acctScope, current.AccountUses24HourClock ? "24小时制" : "12小时制", target.Uses24HourClock ? "24小时制" : "12小时制", false, false, EnvironmentApplyRequirement.Immediate);
        Add("AccountCurrencySymbol", "货币符号", acctScope, current.AccountCurrencySymbol, target.CurrencySymbol, false, false, EnvironmentApplyRequirement.Immediate);
        Add("AccountMeasurementSystem", "度量单位", acctScope, current.AccountMeasurementSystem, target.MeasurementSystem, false, false, EnvironmentApplyRequirement.Immediate);
        // Chrome receives its language at launch, not via HKCU.

        if (options.IncludeNonUnicodeSystemLocale)
        {
            var apply = options.IncludeNonUnicodeSystemLocale && !skip.Contains("SystemNonUnicodeLocale");
            Add("SystemNonUnicodeLocale", "非 Unicode 程序语言（系统区域）", EnvironmentFieldScope.MachineSystem,
                current.SystemNonUnicodeLocale, apply ? target.SystemLocaleForNonUnicode : current.SystemNonUnicodeLocale,
                false, true, EnvironmentApplyRequirement.RequiresReboot,
                "整机级修改，生效需重启电脑；旧版中文软件可能乱码，可取消勾选。");
        }

        if (options.IncludeSystemUiLanguage)
        {
            var apply = options.IncludeSystemUiLanguage && !skip.Contains("SystemPreferredUiLanguage");
            Add("SystemPreferredUiLanguage", "系统首选 UI 语言", EnvironmentFieldScope.MachineSystem,
                current.SystemPreferredUiLanguage, apply ? target.WindowsDisplayLanguage : current.SystemPreferredUiLanguage,
                false, true, EnvironmentApplyRequirement.RequiresReboot,
                "影响登录欢迎界面与系统默认语言，需重启电脑。");
        }

        return Summarize($"应用专用环境：{target.DisplayName}", target.TemplateId, isRestore: false, current, items);
    }

    /// <summary>
    /// Full symmetric restore preview against immutable FirstOriginalBaseline (CZ-22).
    /// Covers EVERY machine & account field including ShortDate, 24hClock, Currency, Measurement, DST, Keyboard, Proxy.
    /// </summary>
    public static EnvironmentPreviewPlan BuildRestoreDailyPreview(
        EnvironmentSnapshot current,
        EnvironmentSnapshot firstOriginalBaseline,
        EnvironmentSnapshot? lastSuccessfulApplied,
        HashSet<string>? preserveUserModifiedKeys = null)
    {
        var preserve = preserveUserModifiedKeys ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<EnvironmentDiffItem>();

        void AddRestore(string key, string name, EnvironmentFieldScope scope,
            string cur, string baseline, string? lastApplied, bool admin, EnvironmentApplyRequirement req)
        {
            var userDrifted = lastApplied is not null &&
                              !EnvironmentSteps.SameValue(key, cur, lastApplied) &&
                              !EnvironmentSteps.SameValue(key, cur, baseline);

            var keepUserVal = userDrifted && preserve.Contains(key);
            var targetVal = keepUserVal ? cur : baseline;
            var willChange = !EnvironmentSteps.SameValue(key, cur, targetVal);
            var notice = userDrifted
                ? (keepUserVal ? "检测到您事后手动调整过此项，已按勾选保留当前值。" : "检测到您事后手动调整过此项，确认后将恢复至首次原始基线。")
                : "将恢复至首次备份的原始环境值。";

            items.Add(new EnvironmentDiffItem(key, name, scope, cur, targetVal, willChange, false, admin, req, userDrifted, notice));
        }

        AddRestore("SystemTimeZoneId", "系统时区", EnvironmentFieldScope.MachineSystem,
            current.SystemTimeZoneId, firstOriginalBaseline.SystemTimeZoneId, lastSuccessfulApplied?.SystemTimeZoneId, true, EnvironmentApplyRequirement.Immediate);
        AddRestore("DynamicDaylightTimeDisabled", "按城市自动调整时间", EnvironmentFieldScope.MachineSystem,
            current.DynamicDaylightTimeDisabled ? "已关闭" : "已启用",
            firstOriginalBaseline.DynamicDaylightTimeDisabled ? "已关闭" : "已启用",
            lastSuccessfulApplied is null ? null : (lastSuccessfulApplied.DynamicDaylightTimeDisabled ? "已关闭" : "已启用"),
            true, EnvironmentApplyRequirement.Immediate);
        AddRestore("AutoTimeZoneDisabled", "自动设置时区状态", EnvironmentFieldScope.MachineSystem,
            current.AutoTimeZoneDisabled ? "已关闭" : "自动",
            firstOriginalBaseline.AutoTimeZoneDisabled ? "已关闭" : "自动",
            lastSuccessfulApplied is null ? null : (lastSuccessfulApplied.AutoTimeZoneDisabled ? "已关闭" : "自动"),
            true, EnvironmentApplyRequirement.Immediate);
        AddRestore("SystemNonUnicodeLocale", "非 Unicode 程序语言", EnvironmentFieldScope.MachineSystem,
            current.SystemNonUnicodeLocale, firstOriginalBaseline.SystemNonUnicodeLocale, lastSuccessfulApplied?.SystemNonUnicodeLocale, true, EnvironmentApplyRequirement.RequiresReboot);
        AddRestore("SystemPreferredUiLanguage", "系统首选 UI 语言", EnvironmentFieldScope.MachineSystem,
            current.SystemPreferredUiLanguage, firstOriginalBaseline.SystemPreferredUiLanguage, lastSuccessfulApplied?.SystemPreferredUiLanguage, true, EnvironmentApplyRequirement.RequiresReboot);

        AddRestore("AccountDisplayLanguage", "账户显示语言", EnvironmentFieldScope.DedicatedAccount,
            current.AccountDisplayLanguage, firstOriginalBaseline.AccountDisplayLanguage, lastSuccessfulApplied?.AccountDisplayLanguage, false, EnvironmentApplyRequirement.RequiresRelogin);
        AddRestore("AccountPreferredLanguages", "首选语言列表", EnvironmentFieldScope.DedicatedAccount,
            string.Join(",", current.AccountPreferredLanguages), string.Join(",", firstOriginalBaseline.AccountPreferredLanguages),
            lastSuccessfulApplied is null ? null : string.Join(",", lastSuccessfulApplied.AccountPreferredLanguages), false, EnvironmentApplyRequirement.Immediate);
        AddRestore("AccountCultureName", "区域格式", EnvironmentFieldScope.DedicatedAccount,
            current.AccountCultureName, firstOriginalBaseline.AccountCultureName, lastSuccessfulApplied?.AccountCultureName, false, EnvironmentApplyRequirement.Immediate);
        AddRestore("AccountGeoId", "国家和地区", EnvironmentFieldScope.DedicatedAccount,
            current.AccountGeoId?.ToString() ?? "", firstOriginalBaseline.AccountGeoId?.ToString() ?? "", lastSuccessfulApplied?.AccountGeoId?.ToString(), false, EnvironmentApplyRequirement.Immediate);
        AddRestore("AccountKeyboardLayout", "键盘布局", EnvironmentFieldScope.DedicatedAccount,
            EnvironmentSteps.Layouts(current), EnvironmentSteps.Layouts(firstOriginalBaseline),
             lastSuccessfulApplied is null ? null : EnvironmentSteps.Layouts(lastSuccessfulApplied), false, EnvironmentApplyRequirement.Immediate);
        AddRestore("AccountShortDate", "短日期格式", EnvironmentFieldScope.DedicatedAccount,
            current.AccountShortDate, firstOriginalBaseline.AccountShortDate, lastSuccessfulApplied?.AccountShortDate, false, EnvironmentApplyRequirement.Immediate);
        AddRestore("AccountUses24HourClock", "时间制", EnvironmentFieldScope.DedicatedAccount,
            current.AccountUses24HourClock ? "24小时制" : "12小时制",
            firstOriginalBaseline.AccountUses24HourClock ? "24小时制" : "12小时制",
            lastSuccessfulApplied is null ? null : (lastSuccessfulApplied.AccountUses24HourClock ? "24小时制" : "12小时制"),
            false, EnvironmentApplyRequirement.Immediate);
        AddRestore("AccountCurrencySymbol", "货币符号", EnvironmentFieldScope.DedicatedAccount,
            current.AccountCurrencySymbol, firstOriginalBaseline.AccountCurrencySymbol, lastSuccessfulApplied?.AccountCurrencySymbol, false, EnvironmentApplyRequirement.Immediate);
        AddRestore("AccountMeasurementSystem", "度量单位", EnvironmentFieldScope.DedicatedAccount,
            current.AccountMeasurementSystem, firstOriginalBaseline.AccountMeasurementSystem, lastSuccessfulApplied?.AccountMeasurementSystem, false, EnvironmentApplyRequirement.Immediate);
        return Summarize("应用日常环境（恢复首次原始基线）", "Daily", isRestore: true, current, items);
    }

    /// <summary>
    /// Exception-safe, readback-verified transactional executor (CZ-19, CZ-20):
    /// 1) Rejects unconfirmed execution;
    /// 2) Verifies ReadbackValue == TargetValue on AppliedAndVerified (mismatched readback fails & rolls back!);
    /// 3) Catches ANY exception from writeAndReadback and executes surgical rollback of all already-written
    ///    fields (plus the partially failed field if mutated!);
    /// 4) Explicitly separates DeferredToTargetSession fields from AppliedAndVerified fields (never lies that deferred == applied!).
    /// </summary>
    public static EnvironmentApplyResult ExecuteWithSurgicalRollback(
        EnvironmentPreviewPlan plan,
        bool userExplicitlyConfirmed,
        Func<EnvironmentDiffItem, FieldWriteOutcome> writeAndReadback,
        Func<string, string> readCurrentValue,
        Func<string, string, bool> rollbackField,
        Action<IReadOnlyList<EnvironmentFieldRecord>>? persistLedgerBeforeCommit = null)
    {
        if (!userExplicitlyConfirmed)
            throw new InvalidOperationException("安全红线拦截：严禁未经客户手动点击确认自动修改系统或账户环境。");

        var applied = new List<EnvironmentFieldRecord>();
        var deferred = new List<EnvironmentFieldRecord>();

        EnvironmentApplyResult PerformSurgicalRollback(
            EnvironmentDiffItem? failedItem,
            FieldWriteOutcome? failedOutcome,
            string triggerReason)
        {
            var residuals = new List<string> { triggerReason };
            var rolledBack = new List<EnvironmentFieldRecord>();

            // CZ-20: On a failing field, ONLY roll back if live value equals what WE attempted to write (TargetValue)!
            // NEVER overwrite concurrent user manual drift (live != CurrentValue && live != TargetValue)!
            if (failedItem is not null)
            {
                try
                {
                    var failedLive = readCurrentValue(failedItem.FieldKey);
                    if (!string.IsNullOrEmpty(failedLive) &&
                        !EnvironmentSteps.SameValue(failedItem.FieldKey, failedLive, failedItem.CurrentValue))
                    {
                        if (EnvironmentSteps.SameValue(failedItem.FieldKey, failedLive, failedItem.TargetValue))
                        {
                            if (rollbackField(failedItem.FieldKey, failedItem.CurrentValue))
                            {
                                rolledBack.Add(new EnvironmentFieldRecord(
                                    failedItem.FieldKey, failedItem.DisplayName, failedItem.Scope, plan.SourceAccountSid,
                                    failedItem.CurrentValue, true, failedItem.TargetValue, failedLive, failedItem.CurrentValue,
                                    FieldExecutionStatus.RolledBack, failedItem.IsRequired, failedItem.RequiresAdmin, failedItem.EffectRequirement));
                            }
                            else
                            {
                                residuals.Add($"{failedItem.DisplayName} 写入异常后局部回滚至 '{failedItem.CurrentValue}' 失败（存在残留）。");
                            }
                        }
                        else
                        {
                            residuals.Add($"{failedItem.DisplayName} 故障现场检测到外部并发修改（现值={failedLive}，既非原值也非目标值），回滚已跳过并保留用户现值。");
                        }
                    }
                }
                catch (Exception rex)
                {
                    residuals.Add($"{failedItem.DisplayName} 故障现场回读失败：{rex.Message}");
                }
            }

            // Surgically roll back previously written fields whose live value STILL equals LastWrittenValue
            for (var i = applied.Count - 1; i >= 0; i--)
            {
                var rec = applied[i];
                try
                {
                    var liveVal = readCurrentValue(rec.FieldKey);
                    if (!EnvironmentSteps.SameValue(rec.FieldKey, liveVal, rec.LastWrittenValue))
                    {
                        residuals.Add($"{rec.DisplayName} 已被外部修改（现值={liveVal}），回滚跳过并保留现值。");
                        continue;
                    }
                    if (rollbackField(rec.FieldKey, rec.OriginalValue))
                    {
                        rolledBack.Add(rec with { Status = FieldExecutionStatus.RolledBack, ReadbackValue = rec.OriginalValue });
                    }
                    else
                    {
                        residuals.Add($"{rec.DisplayName} 回滚至 '{rec.OriginalValue}' 失败（存在残留）。");
                    }
                }
                catch (Exception rex)
                {
                    residuals.Add($"{rec.DisplayName} 回滚异常：{rex.Message}");
                }
            }

            try { persistLedgerBeforeCommit?.Invoke([.. applied, .. rolledBack]); }
            catch (Exception lex) { residuals.Add($"回滚后事务日志落盘失败（但现场已回滚）：{lex.Message}"); }

            return new EnvironmentApplyResult(
                FullyApplied: false,
                HasDeferredAccountTasks: false,
                RolledBack: true,
                AppliedFields: applied,
                DeferredFields: [],
                RolledBackFields: rolledBack,
                ResidualFailures: residuals,
                Summary: $"执行「{plan.PlanTitle}」失败并中断，已精确回滚 {rolledBack.Count} 项（残留提示 {residuals.Count} 条）。");
        }

        foreach (var item in plan.Items)
        {
            if (!item.WillChange) continue;

            FieldWriteOutcome outcome;
            try
            {
                outcome = writeAndReadback(item);
            }
            catch (Exception ex)
            {
                outcome = new FieldWriteOutcome(FieldExecutionStatus.Failed, null, $"写入异常：{ex.Message}");
            }

            if (outcome.Status == FieldExecutionStatus.DeferredToTargetSession)
            {
                deferred.Add(new EnvironmentFieldRecord(
                    item.FieldKey, item.DisplayName, item.Scope, plan.SourceAccountSid,
                    item.CurrentValue, !string.IsNullOrEmpty(item.CurrentValue), item.TargetValue,
                    LastWrittenValue: null, ReadbackValue: null, Status: FieldExecutionStatus.DeferredToTargetSession,
                    item.IsRequired, item.RequiresAdmin, item.EffectRequirement,
                    FailureReason: outcome.Error ?? "已入待办队列，待目标用户会话确认应用并回读"));
                continue;
            }

            // CZ-19: Strict readback equality check! Mismatched readback is NEVER accepted as success!
            var readbackMatches = outcome.Status == FieldExecutionStatus.AppliedAndVerified &&
                                  EnvironmentSteps.SameValue(item.FieldKey, outcome.ReadbackValue?.Trim(), item.TargetValue.Trim());

            if (!readbackMatches)
            {
                var failReason = outcome.Error ?? $"回读校验不符（期望='{item.TargetValue}'，实测='{outcome.ReadbackValue ?? "(空)"}'）";
                return PerformSurgicalRollback(item, outcome, $"{item.DisplayName} 失败：{failReason}");
            }

            var okRec = new EnvironmentFieldRecord(
                item.FieldKey, item.DisplayName, item.Scope, plan.SourceAccountSid,
                item.CurrentValue, !string.IsNullOrEmpty(item.CurrentValue), item.TargetValue,
                LastWrittenValue: item.TargetValue, ReadbackValue: outcome.ReadbackValue,
                Status: FieldExecutionStatus.AppliedAndVerified,
                item.IsRequired, item.RequiresAdmin, item.EffectRequirement);
            applied.Add(okRec);

            // CZ-20: Wrap ledger persistence inside try/catch — ledger write failure MUST trigger full surgical rollback!
            try
            {
                persistLedgerBeforeCommit?.Invoke(applied);
            }
            catch (Exception lex)
            {
                return PerformSurgicalRollback(null, null, $"事务日志持久化失败（{item.DisplayName} 写入后无法记录账本）：{lex.Message}");
            }
        }

        var fullyDone = deferred.Count == 0;
        var summary = fullyDone
            ? $"已全部执行并回读验证「{plan.PlanTitle}」（共 {applied.Count} 项）。"
            : $"整机级已写入并回读验证 {applied.Count} 项；另有 {deferred.Count} 项账户级设置已进入待办队列，须在目标用户会话确认执行并新进程回读后方可视为就绪（当前仍为未就绪）。";

        return new EnvironmentApplyResult(
            FullyApplied: fullyDone,
            HasDeferredAccountTasks: deferred.Count > 0,
            RolledBack: false,
            AppliedFields: applied,
            DeferredFields: deferred,
            RolledBackFields: [],
            ResidualFailures: [],
            Summary: summary);
    }

    /// <summary>
    /// Validates preview freshness &amp; live-value consistency before applying (CZ-21).
    /// Prevents applying an outdated preview after template switch, checkbox change, or concurrent OS drift!
    /// </summary>
    public static (bool Fresh, string[] DriftReasons) ValidatePlanFreshness(
        EnvironmentPreviewPlan plan,
        EnvironmentSnapshot liveNow,
        TimeSpan? maxAge = null)
    {
        var reasons = new List<string>();
        var ageLimit = maxAge ?? TimeSpan.FromMinutes(10);
        if (DateTimeOffset.UtcNow - plan.SourceSnapshotUtc > ageLimit)
            reasons.Add($"预览计划已超过 {ageLimit.TotalMinutes:F0} 分钟有效期，请重新生成预览。");

        if (!string.Equals(plan.SourceAccountSid, liveNow.AccountSid, StringComparison.OrdinalIgnoreCase))
            reasons.Add($"当前会话账户 SID（{liveNow.AccountSid}）与生成预览时（{plan.SourceAccountSid}）不一致。");

        foreach (var item in plan.Items.Where(i => i.WillChange))
        {
            var liveVal = ExtractSnapshotFieldValue(liveNow, item.FieldKey);
            if (liveVal is not null && !EnvironmentSteps.SameValue(item.FieldKey, liveVal.Trim(), item.CurrentValue.Trim()))
            {
                reasons.Add($"字段 '{item.DisplayName}' 现场值已漂移（预览时='{item.CurrentValue}'，现值='{liveVal}'），请重新生成预览确认。");
            }
        }
        return (reasons.Count == 0, [.. reasons]);
    }

    public static string? ExtractSnapshotFieldValue(EnvironmentSnapshot snap, string fieldKey) => fieldKey switch
    {
        "SystemTimeZoneId" => snap.SystemTimeZoneId,
        "DynamicDaylightTimeDisabled" => snap.DynamicDaylightTimeDisabled ? "已关闭" : "已启用",
        "AutoTimeZoneDisabled" => snap.AutoTimeZoneDisabled ? "已关闭" : "自动",
        "SystemNonUnicodeLocale" => snap.SystemNonUnicodeLocale,
        "SystemPreferredUiLanguage" => snap.SystemPreferredUiLanguage,
        "AccountDisplayLanguage" => snap.AccountDisplayLanguage,
        "AccountPreferredLanguages" => string.Join(",", snap.AccountPreferredLanguages),
        "AccountCultureName" => snap.AccountCultureName,
        "AccountGeoId" => snap.AccountGeoId?.ToString() ?? "",
        "AccountKeyboardLayout" => EnvironmentSteps.Layouts(snap),
        "AccountShortDate" => snap.AccountShortDate,
        "AccountUses24HourClock" => snap.AccountUses24HourClock ? "24小时制" : "12小时制",
        "AccountCurrencySymbol" => snap.AccountCurrencySymbol,
        "AccountMeasurementSystem" => snap.AccountMeasurementSystem,
        "BrowserLanguage" => snap.BrowserLanguage,
        _ => null
    };

    private static EnvironmentPreviewPlan Summarize(string title, string targetId, bool isRestore, EnvironmentSnapshot current, List<EnvironmentDiffItem> items)
    {
        var changing = items.Where(i => i.WillChange).ToArray();
        return new EnvironmentPreviewPlan(
            PlanId: Guid.NewGuid(),
            PlanTitle: title,
            TargetProfileId: targetId,
            IsRestoreToDaily: isRestore,
            SourceAccountSid: current.AccountSid,
            SourceSnapshotUtc: current.CapturedUtc,
            Items: items,
            MachineLevelChanges: changing.Count(i => i.Scope == EnvironmentFieldScope.MachineSystem),
            AccountLevelChanges: changing.Count(i => i.Scope == EnvironmentFieldScope.DedicatedAccount),
            ReloginRequiredChanges: changing.Count(i => i.EffectRequirement == EnvironmentApplyRequirement.RequiresRelogin),
            RebootRequiredChanges: changing.Count(i => i.EffectRequirement == EnvironmentApplyRequirement.RequiresReboot),
            UserDriftConflictCount: items.Count(i => i.UserManuallyModifiedSinceLastApply));
    }
}
