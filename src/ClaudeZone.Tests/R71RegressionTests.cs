using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Tests;

internal static class R71RegressionTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void FullPath()
    {
        var exe = System.Environment.ProcessPath!;
        var temp = Directory.CreateTempSubdirectory("CZ-appid-");
        var other = Path.Combine(temp.FullName, Path.GetFileName(exe));
        try
        {
            File.Copy(exe, other);
            var first = WfpPolicyEngine.ResolveGatewayAppId(exe);
            var second = WfpPolicyEngine.ResolveGatewayAppId(other);
            Check(first != null && second != null && first != second, "Windows application identities");
            string[] rule = ["ALE_APP_ID=" + first!.ToUpperInvariant()];
            Check(WfpPolicyEngine.ConditionSummariesMatchGatewayAppId(rule, exe), "full app id");
            Check(!WfpPolicyEngine.ConditionSummariesMatchGatewayAppId(rule, other), "same name in a different folder");
            Check(!WfpPolicyEngine.ConditionSummariesMatchGatewayAppId(["ALE_APP_ID=" + Path.GetFileName(exe)], exe), "basename");
            Check(!WfpPolicyEngine.ConditionSummariesMatchGatewayAppId([..rule, ..rule], exe), "duplicate");
            Check(!WfpPolicyEngine.ConditionSummariesMatchGatewayAppId(rule, Path.GetFileName(exe)), "relative");
        }
        finally
        {
            File.Delete(other);
            temp.Delete();
        }
    }

    private const string Status = "Leap Indicator: 0(no warning)\nStratum: 3 (secondary reference)\n" +
        "Source: time.windows.com,0x9\nPhase Offset: -0.135s\nLast Sync Error: 0 (The command completed successfully.)\n" +
        "Time since Last Good Sync Time: 27.01s";

    internal static void Clock()
    {
        const string zh = "Leap 指示符: 0(无警告)\n层次: 3\n源: time.windows.com\n相位偏移: +30.000s\n上次同步错误: 0 (成功)\n上次成功同步时间后的时间: 10.0s";
        Check(WindowsTimeSample.Parse(Status).OffsetSeconds == -0.135, "EN sample");
        const string ja = "閏インジケーター: 0 (警告なし)\n階層: 3\nソース: time.windows.com,0x8\nフェーズ オフセット: -0,012s\n最終同期エラー: 0 (成功)\n最終正常同期時刻からの時間: 21.4s";
        Check(WindowsTimeSample.Parse(ja).OffsetSeconds == -0.012, "JA clock");
        Check(WindowsTimeSample.Parse(ja.Replace("エラー: 0", "エラー: 1")).OffsetSeconds == null, "failed sync");
        Check(WindowsTimeSample.Parse(ja + "\nSource: time.windows.com").OffsetSeconds == null, "ambiguous source");
        var offset = WindowsTimeSample.Parse(zh).OffsetSeconds;
        Check(offset == 30, "ZH sample");
        bool Compliant(double? seconds) => WindowsEnvironmentInspector.CheckTimeZoneCompliance(
            "UTC", "UTC", true, true, DateTimeOffset.UtcNow, false, false, seconds).IsCompliant;
        Check(Compliant(offset) && Compliant(-30) && !Compliant(30.01) && !Compliant(null), "drift threshold");
    }

    internal static void UnusableClock()
    {
        foreach (var text in new[] { "", Status.Replace("27.01s", "3601s"), Status.Replace("27.01s", "-1s"),
            Status.Replace("Indicator: 0", "Indicator: 3"), Status.Replace("Error: 0", "Error: 1"),
            Status.Replace("time.windows.com", "Local CMOS Clock"), Status.Replace("time.windows.com", "127.0.0.1"),
            Status.Replace("-0.135s", "NaNs"), Status.Replace("Phase Offset", "Unrecognized"),
            Status + "\nPhase Offset: 0s", Status.Replace("Stratum: 3", "Stratum: 16") })
            Check(WindowsTimeSample.Parse(text).OffsetSeconds is null, "unusable time sample");
    }

    private const string Sid = "S-1-5-21-1-2-3-1001";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly PendingSessionTask Task1 = new("a", Sid, 4, Now, "jp", [], false, false);
    private static readonly InteractiveLogon Original = new(Sid, 4, Now.AddHours(-1).ToFileTime());

    internal static void WriteSession()
    {
        Check(Original.Allows(Task1, Sid, false), "original session");
        Check(!Original.Allows(Task1, Sid, true), "verify before apply");
        Check(!Original.Allows(Task1, "other", false), "wrong process owner");
        Check(!(Original with { SessionId = 6 }).Allows(Task1, Sid, false), "write in another session");
        Check(!Original.Allows(Task1 with { TargetSessionId = null }, Sid, false), "no binding");
    }

    internal static void Relogin()
    {
        var pending = Task1 with { State = PendingSessionTaskState.AwaitingReloginVerification,
            AppliedLogonFileTime = Original.LogonFileTime, AwaitingSinceUtc = Now };
        var next = new InteractiveLogon(Sid, 6, Now.AddMinutes(1).ToFileTime());
        Check(next.Allows(pending, Sid, true), "new session");
        Check((next with { SessionId = 4 }).Allows(pending, Sid, true), "reused WTS id");
        Check(!Original.Allows(pending, Sid, true) && !Original.Allows(pending, Sid, false), "reconnect or reapply");
        Check(!next.Allows(pending, "other", true) && !next.Allows(pending with { TargetAccountSid = "other" }, Sid, true), "other SID");
        Check(!next.Allows(pending with { Completed = true }, Sid, true), "already verified");
        Check(!next.Allows(pending with { AppliedLogonFileTime = null }, Sid, true), "legacy");
        Check(!(next with { LogonFileTime = Now.AddMinutes(-1).ToFileTime() }).Allows(pending, Sid, true), "preexisting session");
    }

    internal static void Persist()
    {
        var temp = Directory.CreateTempSubdirectory("CZ-await-");
        var file = Path.Combine(temp.FullName, "env.json");
        try
        {
            var store = new EnvironmentBaselineStore(file);
            var verified = Program.MakeTestSnapshot("UTC") with { AccountSid = Sid };
            store.EnsureFirstBaselineFrozen(verified);
            Check(!SessionReadbackVerifier.Verify(Task1, verified).AllVerifiedImmediate, "empty task cannot pass");
            store.EnqueuePendingAccountTask(Task1 with { AccountFields = [
                new EnvironmentFieldRecord("AccountDisplayLanguage", "显示语言", EnvironmentFieldScope.DedicatedAccount,
                    Sid, verified.AccountDisplayLanguage, true, "ja-JP", null, null, FieldExecutionStatus.DeferredToTargetSession,
                    true, false, EnvironmentApplyRequirement.RequiresRelogin)] });
            verified = verified with { AccountDisplayLanguage = "ja-JP" };
            store.MarkPendingTaskAwaitingRelogin("a", Original.LogonFileTime, "waiting");
            var loaded = new EnvironmentBaselineStore(file).GetPendingTaskForSid(Sid)!;
            Check(loaded.AppliedLogonFileTime == Original.LogonFileTime && loaded.AwaitingSinceUtc.HasValue &&
                loaded.State == PendingSessionTaskState.AwaitingReloginVerification && !loaded.Completed, "persist");
            store.MarkPendingTaskCompleted("a", verified, "verified", PendingSessionTaskState.AwaitingReloginVerification);
            Check(store.GetPendingTaskForSid(Sid) == null, "complete");
             var rejected = false;
             try { store.MarkPendingTaskCompleted("a", verified, "again", PendingSessionTaskState.AwaitingReloginVerification); }
             catch (InvalidOperationException) { rejected = true; }
             Check(rejected, "do not complete twice");
        }
        finally
        {
            File.Delete(file);
            temp.Delete();
        }
    }
}
