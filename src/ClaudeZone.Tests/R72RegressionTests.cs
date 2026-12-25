using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.Tests;

internal static class R72RegressionTests
{
    static void Check(bool ok, string message)
    {
        if (!ok) throw new Exception(message);
    }
    static EnvironmentSnapshot Original => Program.MakeTestSnapshot("China Standard Time") with
    {
        AccountKeyboardLayout = "00000409", AccountKeyboardPreloadList = ["00000409"],
        KeepUsLoginKeyboard = true, AccountDisplayLanguage = "en-US", BrowserLanguage = ""
    };
    static EnvironmentFieldRecord Field(string key, string target) => new(key, key,
        EnvironmentFieldScope.DedicatedAccount, Original.AccountSid,
        EnvironmentPreviewEngine.ExtractSnapshotFieldValue(Original, key)!, true, target,
        null, null, FieldExecutionStatus.DeferredToTargetSession, true, false,
        key == "AccountDisplayLanguage" ? EnvironmentApplyRequirement.RequiresRelogin : EnvironmentApplyRequirement.Immediate);
    static PendingSessionTask TaskFor(string id, params EnvironmentFieldRecord[] fields) =>
        new(id, Original.AccountSid, 4, DateTimeOffset.UtcNow, "gb-london", fields, true, false);
    static void Isolated(Action<string> test)
    {
        var dir = Directory.CreateTempSubdirectory("CZ-回归 验证-");
        try { test(dir.FullName); }
        finally { dir.Delete(true); }
    }
    internal static void LocaleRecovery()
    {
        const string key = "AccountPreferredLanguages";
        foreach (var pair in new[] { ("ja", "ja-JP"), ("ko", "ko-KR"), ("de", "de-DE"), ("fr", "fr-FR"),
            ("zh-Hans-CN", "zh-CN"), ("zh-Hant-TW", "zh-TW"), ("it", "it-IT"), ("vi", "vi-VN") })
        {
            var snap = Original with { AccountPreferredLanguages = [pair.Item1, "en-US"] };
            var task = TaskFor("1", Field(key, pair.Item2 + ",en-US"));
            Check(SessionReadbackVerifier.Verify(task, snap).AllVerifiedImmediate, pair.Item1);
            Check(!SessionReadbackVerifier.Verify(task, snap with { AccountPreferredLanguages = ["en-US", pair.Item1] }).AllVerifiedImmediate, "order");
            Check(!SessionReadbackVerifier.Verify(task, snap with { AccountPreferredLanguages = [pair.Item1] }).AllVerifiedImmediate, "missing");
            Check(!SessionReadbackVerifier.Verify(task, snap with { FieldExistedMap = new() { [key] = false } }).AllVerifiedImmediate, "fallback");
        }
        foreach (var pair in new[] { ("en-GB", "en-US"), ("en-SG", "en-US"), ("zh-Hant-TW", "zh-Hans-CN"),
            ("de-AT", "de"), ("fr-CA", "fr"), ("pt-BR", "pt-PT"), ("en", "en-GB"), ("ja,,en-US", "ja-JP,en-US") })
            Check(!EnvironmentSteps.SameValue(key, pair.Item1, pair.Item2), "unexpected equivalence " + pair);
        var jp = Original with { AccountPreferredLanguages = ["ja", "en-US"], AccountKeyboardLayout = "00000411",
            AccountKeyboardPreloadList = ["00000411", "00000409"], AccountCultureName = "ja-JP", AccountGeoId = 122,
            AccountShortDate = "yyyy/MM/dd", PreferredUiLanguageOverride = "ja-JP" };
        var plan = EnvironmentPreviewEngine.BuildApplyTemplatePreview(jp, LocaleTemplateCatalog.FindById("jp-tokyo")!,
            WorkspaceMode.DualAccountDeep, new(false, false, true));
        Check(!plan.Items.Any(i => EnvironmentSteps.IsLanguageListField(i.FieldKey) && i.WillChange), "repeated change");
        var pending = TaskFor("2", Field(key, "ja-JP,en-US"), Field("AccountKeyboardLayout", "0411:00000411+0409:00000409"),
            Field("AccountDisplayLanguage", "ja-JP"), Field("AccountCultureName", "ja-JP"), Field("AccountGeoId", "122"), Field("AccountShortDate", "yyyy/MM/dd"));
        var now = DateTime.UtcNow.ToFileTimeUtc();
        var login = new InteractiveLogon(jp.AccountSid, 4, now - 10000000);
        Check(login.AllowsRecheck(pending, jp.AccountSid) && !login.AllowsRecheck(pending, "other"), "wrong identity");
        Check(!(login with { SessionId = 3 }).AllowsRecheck(pending, jp.AccountSid), "parallel session");
        Check((login with { SessionId = 3, LogonFileTime = now + 10000000 }).AllowsRecheck(pending, jp.AccountSid), "later login");
        var result = SessionReadbackVerifier.Verify(pending, jp);
        Check(result.RequiresReloginVerification && result.Mismatches.Length == 0 && !result.AllVerifiedImmediate, result.Summary);
        Check(SessionReadbackVerifier.Verify(pending, jp with {AccountCultureName = "ja"}).Mismatches.Length > 0, "strict culture");
        Isolated(dir => {
            var store = new EnvironmentBaselineStore(Path.Combine(dir, "baseline.json"));
            store.EnsureFirstBaselineFrozen(Original);
            store.EnqueuePendingAccountTask(pending);
            store.MarkPendingTaskAwaitingRelogin("2", login.LogonFileTime, result.Summary);
            var waiting = store.GetPendingTaskForSid(jp.AccountSid)!;
            Check(!login.Allows(waiting, jp.AccountSid, true) && !login.AllowsRecheck(waiting, jp.AccountSid), "reconnect");
            store.MarkPendingTaskCompleted("2", jp with { AccountDisplayLanguage = "ja-JP" }, "verified", PendingSessionTaskState.AwaitingReloginVerification);
            Check(store.GetOriginalBaselineForSid(jp.AccountSid)!.AccountDisplayLanguage == "en-US" &&
                store.GetLastSuccessfulConfigForSid(jp.AccountSid)!.AccountPreferredLanguages[0] == "ja", "baseline or real readback lost");
        });
    }

    internal static void Scope()
    {
        foreach (var template in LocaleTemplateCatalog.BuiltInTemplates)
        {
            var all = EnvironmentPreviewEngine.BuildApplyTemplatePreview(Original, template,
                WorkspaceMode.DualAccountDeep, new(false, false, true));
            var machine = EnvironmentSteps.ForSession(all, true);
            var account = EnvironmentSteps.ForSession(all, false);
            Check(machine.Items.All(i => i.Scope == EnvironmentFieldScope.MachineSystem) && machine.AccountLevelChanges == 0, "machine");
            Check(account.Items.All(i => i.Scope == EnvironmentFieldScope.DedicatedAccount && !i.RequiresAdmin) &&
                account.MachineLevelChanges == 0 && account.Items.All(i => i.FieldKey != "BrowserLanguage"), "account");
            Check(machine.Items.All(i => i.FieldKey is not ("SystemPreferredUiLanguage" or "SystemNonUnicodeLocale")), "inactive system languages must not be presented as matched");
            Check(account.Items.Single(i => i.FieldKey == "AccountDisplayLanguage").TargetValue == template.WindowsDisplayLanguage, "display pack");
            if (template.CountryCode == "JP")
            {
                var selective = EnvironmentSteps.ForSession(all, false, new Dictionary<string, bool> {
                    ["AccountDisplayLanguage"] = false, ["AccountKeyboardLayout"] = false, ["AccountGeoId"] = false });
                Check(selective.ReloginRequiredChanges == 0 && selective.Items.Where(i => i.WillChange).All(i =>
                    i.FieldKey is not ("AccountDisplayLanguage" or "AccountPreferredLanguages" or "AccountKeyboardLayout" or "AccountGeoId")), "skipped account settings");
                Check(selective.Items.Any(i => i.FieldKey == "AccountCultureName" && i.WillChange), "selected culture");
                var none = EnvironmentSteps.ForSession(all, true, all.Items.ToDictionary(i => i.FieldKey, _ => false));
                Check(none.MachineLevelChanges == 0 && !none.Items.Any(i => i.WillChange), "clear all");
                var restore = EnvironmentPreviewEngine.BuildRestoreDailyPreview(Original with {AccountDisplayLanguage="de-DE"},
                    Original, Original with {AccountDisplayLanguage="ja-JP"});
                var kept = EnvironmentSteps.ForSession(restore, false, new Dictionary<string, bool>());
                Check(kept.UserDriftConflictCount == 1 && kept.AccountLevelChanges == 0, "restore preserves user edit");
                var reset = EnvironmentSteps.ForSession(restore, false, new Dictionary<string, bool> { ["AccountDisplayLanguage"] = true });
                Check(reset.AccountLevelChanges == 1 && reset.ReloginRequiredChanges == 1, "explicit restore");
                Check(account.Items.Single(i => i.FieldKey == "AccountPreferredLanguages").TargetValue == "ja-JP,en-US", "JP preferences");
                Check(account.Items.Single(i => i.FieldKey == "AccountDisplayLanguage") is { TargetValue: "ja-JP", WillChange: true }, "JP UI");
                Check(account.Items.Single(i => i.FieldKey == "AccountGeoId").TargetValue == "122", "JP region");
                Check(account.Items.Single(i => i.FieldKey == "AccountKeyboardLayout").TargetValue.EndsWith("+0409:00000409"), "fallback US");
            }
            Check(!EnvironmentPreviewEngine.ValidatePlanFreshness(account, Original with {AccountSid = "other"}).Item1, "identity");
            Check(!EnvironmentPreviewEngine.ValidatePlanFreshness(machine with {SourceSnapshotUtc = DateTimeOffset.UtcNow.AddHours(-1)}, Original).Item1, "expired");
        }
    }
    internal static void Keyboard()
    {
        Check(EnvironmentSteps.MatchesLayouts(Original, "0409:00000409"), "equivalent");
        Check(!EnvironmentSteps.MatchesLayouts(Original, "0809:00000409"), "different language");
        Check(!EnvironmentSteps.MatchesLayouts(Original, "0409:00010409"), "different KLID");
        Check(!EnvironmentSteps.MatchesLayouts(Original, "0409:00000409+0411:E0010411"), "missing secondary");
        var la = EnvironmentPreviewEngine.BuildApplyTemplatePreview(Original,
            LocaleTemplateCatalog.FindById("us-los-angeles")!, WorkspaceMode.DualAccountDeep, new(false, false, true));
        Check(!la.Items.Single(i => i.FieldKey == "AccountKeyboardLayout").WillChange, "false diff");
    }
    internal static void Browser()
    {
        var task = TaskFor("b", Field("AccountDisplayLanguage", "en-GB"));
        var verification = SessionReadbackVerifier.Verify(task, Original with {PreferredUiLanguageOverride = "en-GB"});
        Check(verification.RequiresReloginVerification && !verification.AllVerifiedImmediate, "relogin");
        Check(SessionReadbackVerifier.Verify(task, Original with {AccountDisplayLanguage="en-GB"}).AllVerifiedImmediate, "active");
        Check(!SessionReadbackVerifier.Verify(TaskFor("legacy", Field("BrowserLanguage", "en-US")), Original).AllVerifiedImmediate, "legacy");
        Check(ChromeWorkspaceManager.BuildHardenedLaunchArguments(Path.GetTempPath(), 12345, "en-GB")
            .Contains("--lang=en-GB"), "browser");
        var ja = ChromeWorkspaceManager.BuildHardenedLaunchArguments(Path.GetTempPath(), 12345, "ja-JP");
        Check(ja.Contains("--lang=ja ") && ja.Contains("--accept-lang=ja-JP") && ja.Contains("127.0.0.1:12345"), "Japanese browser language and route");
    }
    internal static void Verified() => Isolated(dir =>
    {
        var store = new EnvironmentBaselineStore(Path.Combine(dir, "state.json"));
        var original = Original;
        store.EnsureFirstBaselineFrozen(original);
        store.EnsureFirstBaselineFrozen(original with { AccountSid = "other" });
        var task = TaskFor("1", Field("AccountShortDate", "dd/MM/yyyy"));
        store.EnqueuePendingAccountTask(task);
        var snap = original with { AccountShortDate = "dd/MM/yyyy", AccountCurrencySymbol = "unrelated" };
        store.MarkPendingTaskCompleted("1", snap, "verified");
        var prior = store.GetLastSuccessfulConfigForSid(original.AccountSid)!;
        Check(prior.AccountShortDate == snap.AccountShortDate && prior.AccountCurrencySymbol == original.AccountCurrencySymbol, "merge");
        Check(store.GetLastSuccessfulConfigForSid("other") == null, "second sid");
        var edited = snap with { AccountShortDate = "yyyy-MM-dd" };
        var restore = EnvironmentPreviewEngine.BuildRestoreDailyPreview(edited, original, prior, new() {"AccountShortDate"});
        var date = restore.Items.Single(f => f.FieldKey == "AccountShortDate");
        Check(date.UserManuallyModifiedSinceLastApply && !date.WillChange, "manual drift");
        store.EnqueuePendingAccountTask(TaskFor("2", Field("AccountDisplayLanguage", "en-GB")));
        store.MarkPendingTaskAwaitingRelogin("2", DateTime.UtcNow.ToFileTimeUtc(), "await");
        Check(store.GetLastSuccessfulConfigForSid(original.AccountSid)!.AccountDisplayLanguage == "en-US", "premature");
        store.MarkPendingTaskCompleted("2", edited with { AccountDisplayLanguage = "en-GB" }, "ok", PendingSessionTaskState.AwaitingReloginVerification);
        var last = store.GetLastSuccessfulConfigForSid(original.AccountSid)!;
        Check(last.AccountDisplayLanguage == "en-GB" && last.AccountShortDate == snap.AccountShortDate, "second merge");
        Check(store.Load().LastTransactionLedger.Single().ReadbackValue == "en-GB", "ledger");
        Check(store.GetOriginalBaselineForSid(original.AccountSid)!.AccountDisplayLanguage == "en-US", "baseline");
    });
    internal static void Atomic() => Isolated(dir =>
    {
        var store = new EnvironmentBaselineStore(Path.Combine(dir, "state.json"));
        store.EnsureFirstBaselineFrozen(Original);
        var t = TaskFor("1", Field("AccountShortDate", "dd/MM/yyyy"));
        store.EnqueuePendingAccountTask(t);
        try { store.EnqueuePendingAccountTask(t with {TaskId="2"}); throw new Exception("overwritten"); }
        catch (InvalidOperationException) { }
        try { store.MarkPendingTaskCompleted("1", Original, "bad"); throw new Exception("invalid"); }
        catch (InvalidOperationException) { }
        using (var locked = File.Open(store.StorePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            try { store.MarkPendingTaskCompleted("1", Original with { AccountShortDate = "dd/MM/yyyy" }, "locked"); throw new Exception("lock"); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        Check(store.GetPendingTaskForSid(t.TargetAccountSid)?.TaskId == "1" && store.Load().LastSuccessfulConfig == null, "atomic");
        store.CancelPending(t.TargetAccountSid, "1");
        Check(store.GetPendingTaskForSid(t.TargetAccountSid) == null && !Directory.EnumerateFiles(dir,"*.tmp").Any(), "cancel");
    });
    internal static void StoreDesktop()
    {
        var msix = DesktopPackage.Classify(["AnthropicPBC.Claude_5.11492.5.0_x64__fnn82j28hfe8t"], false);
        Check(msix.Installed && msix.ExecutablePath == null && msix.Version == "5.11492.5.0", "MSIX");
        Check(!DesktopPackage.Classify([], true).Installed && !DesktopPackage.Classify(null, false).Installed, "unavailable");
        Check(!DesktopPackage.Classify(["OtherClaude_1.0_x64__other"], true).Installed, "wrong package");
    }
    internal static void Launch()
    {
        Check(DesktopRuntime.WindowResult(true, false, false)==11 && DesktopRuntime.WindowResult(false, false, true)==12, "no window");
        Check(DesktopRuntime.WindowResult(false, false, false)==-1 && DesktopRuntime.WindowResult(false,true,true)==0, "late window");
        Isolated(dir =>
        {
            var exe = Path.Combine(dir, "dotnet.exe");
            File.WriteAllText(exe,"invalid");
            Check(DesktopRuntime.Select([("broken",dir)]) == null,"invalid PE");
            var sdk = System.Environment.GetEnvironmentVariable("DOTNET_ROOT")!;
            Check(DesktopRuntime.Select([("bad",dir),("explicit",sdk)])?.Source == "explicit","fallback");
            File.Copy(Path.Combine(sdk, "dotnet.exe"), exe, true);
            Check(DesktopRuntime.Select([("empty",dir)]) == null, "dotnet.exe alone");
            Directory.CreateDirectory(Path.Combine(dir,"shared","Microsoft.WindowsDesktop.App","8.0.21"));
            Check(DesktopRuntime.Select([("old",dir)]) == null,"old desktop");
            var fake = Path.Combine(dir, "shared","Microsoft.NETCore.App","10.0.15");
            Directory.CreateDirectory(fake);
            File.Copy(exe,Path.Combine(fake,"coreclr.dll"));
            File.WriteAllText(Path.Combine(fake,"System.Private.CoreLib.dll"),"");
            Check(DesktopRuntime.Select([("core-only",dir)]) == null,"no desktop");
            var bytes = File.ReadAllBytes(exe);
            var pe = BitConverter.ToInt32(bytes, 0x3c);
            bytes[pe + 4] = 0x4c;
            bytes[pe + 5] = 0x01;
            File.WriteAllBytes(exe, bytes);
            Check(DesktopRuntime.Select([("x86",dir),("path",sdk)])?.Source == "path","architecture");
            var path = new WorkspaceManifestStore(dir).GetManifestPath("ws-b1-env");
            Check(path == Path.Combine(dir, "workspace-ws-b1-env.json") && !File.Exists(path), "exact path");
        });
    }
}
