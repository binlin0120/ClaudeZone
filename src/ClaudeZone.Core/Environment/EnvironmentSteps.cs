namespace ClaudeZone.Core.Environment;

public static class EnvironmentSteps
{
    // Keep proposed values visible even when the user elects to leave the current value alone.
    // A language list and its input methods are written together by Set-WinUserLanguageList.
    public static bool IsLanguageListField(string key) => key is "AccountPreferredLanguages" or "AccountKeyboardLayout";

    // Windows can persist a neutral tag in the preferred list. Only accept an explicit
    // default mapping here; never strip an arbitrary region or script from a tag.
    public static string PreferredTag(string tag)
    {
        var normalized = tag.Trim().Replace('_', '-').ToLowerInvariant();
        return normalized switch
        {
            "ja" => "ja-jp", "ko" => "ko-kr", "de" => "de-de", "fr" => "fr-fr",
            "it" => "it-it", "ru" => "ru-ru", "th" => "th-th", "vi" => "vi-vn",
            "tr" => "tr-tr", "pl" => "pl-pl", "he" => "he-il", "id" => "id-id",
            "zh-hans-cn" => "zh-cn", "zh-hant-tw" => "zh-tw",
            "zh-hant-hk" => "zh-hk", "zh-hans-sg" => "zh-sg",
            _ => normalized
        };
    }

    public static bool SameValue(string key, string? left, string? right)
    {
        if (left is null || right is null) return false;
        if (key != "AccountPreferredLanguages")
            return string.Equals(left, right, key == "AccountShortDate" ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);
        var a = left.Split(',').Select(PreferredTag).ToArray();
        return !a.Contains("") && a.SequenceEqual(right.Split(',').Select(PreferredTag));
    }

    public static EnvironmentPreviewPlan ForSession(EnvironmentPreviewPlan plan, bool elevated,
        IReadOnlyDictionary<string, bool>? choices = null)
    {
        var scope = elevated ? EnvironmentFieldScope.MachineSystem : EnvironmentFieldScope.DedicatedAccount;
        var items = plan.Items.Where(i => i.Scope == scope).ToArray();
        if (choices != null)
        {
            bool Selected(EnvironmentDiffItem item) => choices.TryGetValue(item.FieldKey, out var value)
                ? value : !(plan.IsRestoreToDaily && item.UserManuallyModifiedSinceLastApply);
            var includeList = items.Where(i => i.WillChange && IsLanguageListField(i.FieldKey)).All(Selected);
            items = items.Select(i => i.WillChange && !(IsLanguageListField(i.FieldKey) ? includeList : Selected(i))
                ? i with { WillChange = false } : i).ToArray();
        }
        var changes = items.Where(i => i.WillChange).ToArray();
        return plan with
        {
            Items = items,
            PlanTitle = (elevated ? "仅整机 · " : "仅当前账户 · ") + plan.PlanTitle,
            MachineLevelChanges = elevated ? changes.Length : 0,
            AccountLevelChanges = elevated ? 0 : changes.Length,
            ReloginRequiredChanges = changes.Count(i => i.EffectRequirement == EnvironmentApplyRequirement.RequiresRelogin),
            RebootRequiredChanges = changes.Count(i => i.EffectRequirement == EnvironmentApplyRequirement.RequiresReboot),
            UserDriftConflictCount = items.Count(i => i.UserManuallyModifiedSinceLastApply)
        };
    }

    // Only collapse a LANGID:KLID pair when its language matches that full KLID.
    public static string NormalizeLayout(string value)
    {
        var parts = value.Trim().ToUpperInvariant().Split(':');
        if (parts is [var language, var layout] && language.Length == 4 && layout.Length == 8 &&
            layout.All(Uri.IsHexDigit) && layout.EndsWith(language, StringComparison.Ordinal))
            return layout;
        return value.Trim().ToUpperInvariant();
    }

    public static string Layouts(EnvironmentSnapshot state) =>
        string.Join("+", new[] {state.AccountKeyboardLayout}.Concat(state.AccountKeyboardPreloadList)
            .Where(s => !string.IsNullOrWhiteSpace(s)).Select(NormalizeLayout).Distinct());

    public static bool MatchesLayouts(EnvironmentSnapshot state, string target)
    {
        var wanted = target.Split('+', StringSplitOptions.RemoveEmptyEntries).Select(NormalizeLayout).ToArray();
        var actual = Layouts(state).Split('+');
        return wanted.Length > 0 && actual[0] == wanted[0] && wanted.All(actual.Contains);
    }

    // Merge only the fields actually verified in this task. Do not absorb unrelated user edits.
    public static EnvironmentSnapshot MergeAccount(EnvironmentSnapshot prior,
        EnvironmentSnapshot current, IEnumerable<EnvironmentFieldRecord> fields)
    {
        if (prior.AccountSid != current.AccountSid) throw new InvalidOperationException("回读 SID 不符");
        var result = prior with { CapturedUtc = current.CapturedUtc };
        foreach (var field in fields)
        {
            if (field.Scope != EnvironmentFieldScope.DedicatedAccount || field.TargetAccountSid != current.AccountSid)
                throw new InvalidOperationException("任务包含其他账户或整机字段");
            result = field.FieldKey switch
            {
                "AccountDisplayLanguage" => result with { AccountDisplayLanguage = current.AccountDisplayLanguage,
                    PreferredUiLanguageOverride = current.PreferredUiLanguageOverride },
                "AccountPreferredLanguages" => result with { AccountPreferredLanguages = current.AccountPreferredLanguages },
                "AccountCultureName" => result with { AccountCultureName = current.AccountCultureName },
                "AccountGeoId" => result with { AccountGeoId = current.AccountGeoId },
                "AccountKeyboardLayout" => result with { AccountKeyboardLayout = current.AccountKeyboardLayout,
                    AccountKeyboardPreloadList = current.AccountKeyboardPreloadList, KeepUsLoginKeyboard = current.KeepUsLoginKeyboard },
                "AccountShortDate" => result with { AccountShortDate = current.AccountShortDate },
                "AccountUses24HourClock" => result with { AccountUses24HourClock = current.AccountUses24HourClock },
                "AccountCurrencySymbol" => result with { AccountCurrencySymbol = current.AccountCurrencySymbol },
                "AccountMeasurementSystem" => result with { AccountMeasurementSystem = current.AccountMeasurementSystem },
                _ => throw new InvalidOperationException($"不支持的账户字段 {field.FieldKey}")
            };
        }
        return result;
    }
}
