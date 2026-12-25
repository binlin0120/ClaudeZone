using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Media;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.SystemCheck;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Tests;

/// <summary>
/// Cross-module integration &amp; fault-injection regression suite for Round 3 (CZ-01..CZ-44).
/// Explicitly codifies every Codex R2 qa2.txt reproducer and end-to-end call chain with zero production-host side effects.
/// </summary>
internal static class R3IntegrationTests
{
    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static void AssertThrows<TException>(Action action, string context) where TException : Exception
    {
        try { action(); }
        catch (TException) { return; }
        throw new Exception($"预期抛出 {typeof(TException).Name}（{context}），但未抛出。");
    }

    // ==================== 1. CZ-01 / CZ-02 / CZ-44: Transactional Provision Rollback & Duplicate Block ====================

    public static void TestProvisionFaultInjectionAllStagesAndDuplicateReserve()
    {
        var sandbox = CreateTempSandbox("r3-prov");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;
            var manifestDir = Path.Combine(sandbox, "manifests");
            var store = new WorkspaceManifestStore(manifestDir);

            // Inject failures across every single stage: SID resolve, Users group, ACL, WFP verify, and final manifest save
            foreach (var failStage in new[] { "resolve-sid", "add-users", "acl-deny", "wfp-verify", "final-save" })
            {
                var acct = new FakeLocalAccountBackend();
                var prot = new FakeWorkspaceProtectionBackend();
                var shared = Path.Combine(sandbox, $"shared-{failStage}");
                var iso1 = Path.Combine(sandbox, $"iso1-{failStage}");
                var iso2 = Path.Combine(sandbox, $"iso2-{failStage}");
                Directory.CreateDirectory(iso1);
                Directory.CreateDirectory(iso2);

                if (failStage == "resolve-sid") acct.ThrowOnResolveSid = true;
                if (failStage == "add-users") acct.ThrowOnAddUsers = true;
                if (failStage == "acl-deny") prot.ThrowOnSecondDeny = true;
                if (failStage == "wfp-verify") prot.WfpVerifyReturnsFalse = true;

                var req = new WorkspaceProvisionRequest($"ws-{failStage}", "MainUser", mainSid, $"CZWork_{failStage[..3]}", shared, [iso1, iso2]);

                if (failStage == "final-save")
                {
                    // Simulate final state save failure via direct ProvisionNewProtectedStandardAccount afterEnableFinalize throw
                    var rolledBack = false;
                    AssertThrows<IOException>(() => WindowsAccountManager.ProvisionNewProtectedStandardAccount(
                        new AccountCreationPlan("CZFinalFail", "test"),
                        "Abc12345!".ToCharArray(),
                        applyAndVerifyProtection: _ => true,
                        rollbackProtectionOnFailure: _ => rolledBack = true,
                        afterEnableFinalize: _ => throw new IOException("模拟最终保存清单失败"),
                        backend: acct), "final-save 必须抛出并触发回滚");
                    Assert(rolledBack, "CZ-01 final-save 失败后必须回滚 WFP/ACL");
                    Assert(!acct.AccountExists("CZFinalFail"), "CZ-01 final-save 失败后新建账户必须被清理，零孤儿账户");
                    continue;
                }

                AssertThrows<Exception>(() => WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                    req, "Abc12345!".ToCharArray(), store, acct, prot), $"阶段 {failStage} 失败必须抛出");

                Assert(!acct.AccountExists(req.WorkUsername), $"CZ-01 阶段 '{failStage}' 失败后不得残留孤儿账户");
                Assert(!File.Exists(store.GetManifestPath(req.WorkspaceId)), $"CZ-44 阶段 '{failStage}' 干净回滚后不得残留预留清单");
                Assert(prot.ActiveWfpSids.Count == 0, $"阶段 '{failStage}' 失败后不得残留持久 WFP 规则");
                Assert(prot.ActiveDenyPaths.Count == 0, $"阶段 '{failStage}' 失败后不得残留 WorkSID 拒绝 ACL");
            }

            // Successful provision -> Active manifest -> Duplicate WorkspaceId MUST be blocked BEFORE creating any account!
            var okAcct = new FakeLocalAccountBackend();
            var okProt = new FakeWorkspaceProtectionBackend();
            var okShared = Path.Combine(sandbox, "shared-ok");
            var okIso = Path.Combine(sandbox, "iso-ok");
            Directory.CreateDirectory(okIso);

            var manifest = WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                new WorkspaceProvisionRequest("ws-dup-test", "MainUser", mainSid, "CZWorkOk", okShared, [okIso]),
                "Abc12345!".ToCharArray(), store, okAcct, okProt);
            Assert(manifest.LifecycleState == WorkspaceLifecycleState.Active, "成功建区后清单状态必须为 Active");

            var createCallsBefore = okAcct.CreateCalls;
            AssertThrows<InvalidOperationException>(() => WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                new WorkspaceProvisionRequest("ws-dup-test", "MainUser", mainSid, "CZWorkOk2", Path.Combine(sandbox, "shared-ok2"), []),
                "Abc12345!".ToCharArray(), store, okAcct, okProt), "CZ-44 重复 WorkspaceId 必须拒绝");
            Assert(okAcct.CreateCalls == createCallsBefore, "CZ-44 重复 WorkspaceId 拦截前严禁写入或创建账户");
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== 2. CZ-03: Read-Only Preflight Zero-Write & Safe Cleanup Ordering ====================

    public static void TestCleanupPreflightZeroWritesAndDeleteBeforeUnprotectOrder()
    {
        var sandbox = CreateTempSandbox("r3-clean");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;
            var store = new MemoryJournal(Path.Combine(sandbox, "manifests"));
            var acct = new FakeLocalAccountBackend();
            var prot = new FakeWorkspaceProtectionBackend();

            var s1 = Path.Combine(sandbox, "shared-1");
            var iso1 = Path.Combine(sandbox, "iso-1");
            Directory.CreateDirectory(iso1);
            var m1 = WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                new WorkspaceProvisionRequest("ws-one", "Main", mainSid, "CZWork1", s1, [iso1]),
                "Abc12345!".ToCharArray(), store, acct, prot);

            var s2 = Path.Combine(sandbox, "shared-2");
            var m2 = WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                new WorkspaceProvisionRequest("ws-two", "Main", mainSid, "CZWork2", s2, []),
                "Abc12345!".ToCharArray(), store, acct, prot);

            var m1Path = store.GetManifestPath(m1.WorkspaceId);

            // A) Active WTS session -> preflight MUST fail with ZERO writes!
            acct.SetActiveSessions("CZWork1", [2]);
            var rSession = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                new WorkspaceCleanupRequest(m1Path, AccountCleanupDisposition.DeleteAccount, false, false),
                store, acct, prot);
            Assert(!rSession.Succeeded && !rSession.AnyWriteOccurred, "CZ-03 存在活跃 WTS 会话时必须零写入中止");
            Assert(prot.ActiveWfpSids.Contains(m1.WorkSid) && prot.ActiveDenyPaths.Contains(iso1), "活跃会话拦截时不得撤防 WFP/ACL");
            acct.SetActiveSessions("CZWork1", []);

            // B) PolicyService still running -> ZERO writes!
            var rSvc = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                new WorkspaceCleanupRequest(m1Path, AccountCleanupDisposition.DeleteAccount, false, false),
                store, acct, prot, isPolicyServiceRunning: () => true);
            Assert(!rSvc.Succeeded && !rSvc.AnyWriteOccurred, "CZ-03 策略服务运行中时必须零写入中止");

            // C) PurgeAllWfp while ws-two still exists -> ZERO writes!
            var rPurge = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                new WorkspaceCleanupRequest(m1Path, AccountCleanupDisposition.DeleteAccount, false, PurgeAllWfpObjects: true),
                store, acct, prot);
            Assert(!rPurge.Succeeded && !rPurge.AnyWriteOccurred, "CZ-03 多工作区并存时禁止全机清空 WFP 且必须零写入");

            // D) KeepProtected -> keeps account & WFP/ACL completely intact!
            var rKeep = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                new WorkspaceCleanupRequest(m1Path, AccountCleanupDisposition.KeepProtected, false, false),
                store, acct, prot);
            Assert(rKeep.Succeeded && !rKeep.AnyWriteOccurred && prot.ActiveWfpSids.Contains(m1.WorkSid), "KeepProtected 不得撤销 WFP/ACL");

            // E) Valid DeleteAccount -> MUST delete account BEFORE tearing down ACL & WFP!
            var trace = new List<string>();
            acct.Trace = trace;
            prot.Trace = trace;
            var rDel = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                new WorkspaceCleanupRequest(m1Path, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                store, acct, prot);
            Assert(rDel.Succeeded && rDel.AnyWriteOccurred, $"正常 DeleteAccount 清理应成功：{string.Join(";", rDel.ResidualWarnings)}");
            Assert(!acct.AccountExists("CZWork1"), "专用账户应已删除");
            Assert(!prot.ActiveWfpSids.Contains(m1.WorkSid) && prot.ActiveWfpSids.Contains(m2.WorkSid), "只应删除 ws-one WFP，绝不动 ws-two");

            var delIdx = trace.FindIndex(t => t.StartsWith("DeleteAccount:CZWork1"));
            var wfpIdx = trace.FindIndex(t => t.StartsWith($"RemoveWfp:{m1.WorkSid}"));
            var aclIdx = trace.FindIndex(t => t.StartsWith($"RestoreAcl:{iso1}"));
            Assert(delIdx >= 0 && aclIdx > delIdx && wfpIdx > delIdx,
                $"CZ-03 必须先删户再撤防 ACL/WFP！实际顺序：{string.Join(" -> ", trace)}");
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== 3. CZ-17: Dual Distinct SIDs & Pre-Existing Empty Dir SDDL Restore ====================

    public static void TestSharedFolderDualDistinctSidsAndEmptyDirSddlRestore()
    {
        var sandbox = Path.Combine(Path.GetPathRoot(AppContext.BaseDirectory) ?? @"D:\", "CZR3Acl-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(sandbox);
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!;
            // Distinct synthetic local-style SID (different from mainSid!)
            var workSid = new SecurityIdentifier("S-1-5-21-3623811015-3361044348-30300820-1013");

            // Pre-existing empty directory: capture original SDDL before change, configure, then restore exact SDDL!
            var preEmpty = Path.Combine(sandbox, "PreExistingEmpty");
            Directory.CreateDirectory(preEmpty);
            var origSddl = new DirectoryInfo(preEmpty).GetAccessControl().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);

            var journal = SharedFolderIsolator.ConfigureUniqueSharedFolder(preEmpty, mainSid, workSid, true);
            Assert(journal.ExistedBefore && !string.IsNullOrWhiteSpace(journal.OriginalSddl), "已有空目录必须记录原 SDDL");
            Assert(SharedFolderIsolator.VerifyUniqueSharedFolderAcl(preEmpty, mainSid, workSid), "独立双 SID 共享目录 ACL 应验真通过");

            // Add reparse point inside -> AuditAndRepair MUST report VerifiedAfterRepair == false!
            var outside = Path.Combine(sandbox, "Outside");
            Directory.CreateDirectory(outside);
            var junc = Path.Combine(preEmpty, "BadLink");
            using (var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junc}\" \"{outside}\"") { UseShellExecute = false, CreateNoWindow = true }))
                p?.WaitForExit(3000);

            var auditWithJunc = SharedFolderIsolator.AuditAndRepairSharedFolder(preEmpty, mainSid, workSid, applyRepair: true);
            Assert(!auditWithJunc.VerifiedAfterRepair && auditWithJunc.ReparsePointBlockedItems.Length == 1,
                "CZ-17 存在重解析点越界风险时严禁将 VerifiedAfterRepair 置为 true");

            Directory.Delete(junc);
            var auditClean = SharedFolderIsolator.AuditAndRepairSharedFolder(preEmpty, mainSid, workSid, applyRepair: false);
            Assert(auditClean.VerifiedAfterRepair, "移除重解析点后二次全量复核应通过");

            // Restore original SDDL on rollback (CZ-02)! Compare exact protection flag & all ACE entries (ignoring Windows canonical D:AI auto-inherit flag bit)
            Assert(SharedFolderIsolator.RestoreFromJournalEntry(journal, workSid), "已有空目录回滚必须恢复原 SDDL");
            var restoredSddl = new DirectoryInfo(preEmpty).GetAccessControl(System.Security.AccessControl.AccessControlSections.Access).GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);
            static string NormalizeAutoInherit(string s) => s.StartsWith("D:AI(", StringComparison.Ordinal) ? "D:(" + s[5..] : s;
            Assert(NormalizeAutoInherit(restoredSddl) == NormalizeAutoInherit(origSddl),
                $"CZ-02 回滚后的空目录 ACL 必须与原 ACL 完全一致：orig={origSddl} | restored={restoredSddl}");
        }
        finally
        {
            var junc = Path.Combine(sandbox, "PreExistingEmpty", "BadLink");
            if (Directory.Exists(junc)) Directory.Delete(junc);
            DeleteQuiet(sandbox);
        }
    }

    // ==================== 4. CZ-12/13/14/42/43: ManagedRouteOrchestrator Full Integration & Fault Injection ====================

    public static void TestManagedRouteOrchestratorFaultsLockFreeKillAndContracts()
    {
        var sandbox = CreateTempSandbox("r3-orch");
        try
        {
            var vault = new DpapiSecretVault(Path.Combine(sandbox, "secrets"));
            vault.StoreRouteSecret(new RouteCredentialSecret("sec-la", "alice", "TopSecretRoutePass!", null, null, DateTimeOffset.UtcNow));

            var fakeWfp = new FakeWfpDynamicController();
            var workSid = WindowsIdentity.GetCurrent().User!.Value;
            fakeWfp.PersistentBlockSids.Add(workSid);

            var fakeGw = new FakeGatewaySession();
            var currentNicGateway = "192.168.1.1";

            HostNetworkReport InspectNet() => new(
                PhysicalAdapters: [new AdapterSnapshot(11, "Ethernet", "Realtek", "Ethernet", true, false, ["192.168.1.20"], [currentNicGateway], ["1.1.1.1"])],
                VirtualOrTunnelAdapters: [],
                RecommendedPhysicalIfIndex: 11,
                RecommendedPhysicalName: "Ethernet",
                SystemProxyEnabled: false,
                SystemProxyServer: "",
                HostTunnelDetected: false,
                FakeIpDetected: false,
                CoexistenceSummary: "OK");

            WindowsEditionReport InspectEd() => WindowsEditionChecker.Evaluate("Windows 11 Pro", "Professional", "26H2", "26300");

            var fakeGwExe = Path.Combine(sandbox, "ClaudeZone.Gateway.exe");
            File.WriteAllText(fakeGwExe, "stub");

            using var orch = new ManagedRouteOrchestrator(
                fakeGwExe,
                vault,
                wfp: fakeWfp,
                launcher: new FakeGatewayLauncher(() => fakeGw),
                inspectHostNet: InspectNet,
                inspectEdition: InspectEd,
                enforceGatewayVersionMatch: true,
                watchdogIntervalMs: 60_000);

            var manifest = new WorkspaceManifest(
                "3.0", "ws-r3", BuildInfo.CandidateVersion, DateTimeOffset.UtcNow,
                "Main", workSid, "CZWork", workSid, true, true,
                Path.Combine(sandbox, "shared"), true, [], [1, 2], "sig", WorkspaceLifecycleState.Active);
            Directory.CreateDirectory(manifest.SharedFolderPath);

            fakeWfp.PersistentBlockSids.Clear();
            var denied = orch.StartRouteStrictOrderAsync(manifest, new PolicyPipeRequest(PolicyOperation.StartManagedRoute), CancellationToken.None).Result;
            Assert(denied.Code == "PROTECTION_UNCONFIRMED" && fakeWfp.CallLog.Count == 0 && fakeGw.ReceivedPolicyJson == null, "未验证持久规则不能启动");
            fakeWfp.PersistentBlockSids.Add(workSid);
            // 1) Start route via unified CredentialSecretId (CZ-43) & check strict 3-stage WFP order (CZ-04)
            var startResp = orch.StartRouteStrictOrderAsync(manifest, new PolicyPipeRequest(
                Operation: PolicyOperation.StartManagedRoute,
                WorkspaceId: "ws-r3",
                RouteId: "route-us-la",
                FirstHopUriRedactedOrHost: "45.77.88.99",
                FirstHopProtocol: "socks5",
                FirstHopPort: 1080,
                CredentialSecretId: "sec-la",
                ExpectedExitIPv4: "45.77.88.99",
                GatewayPort: 18443,
                PhysicalIfIndex: 11), CancellationToken.None).GetAwaiter().GetResult();

            Assert(startResp.Ok, $"受管线路启动应成功，实际：{startResp.Code} {startResp.Message}");
            Assert(fakeWfp.CallLog.SequenceEqual(["Stage1:Confinement", "Stage2:PinFirstHop", "Stage3:BusinessGrant"]),
                $"CZ-04 必须严格遵循 3 段式 WFP 顺序，实际：{string.Join(" -> ", fakeWfp.CallLog)}");
            Assert(fakeGw.ReceivedPolicyJson is not null && fakeGw.ReceivedPolicyJson.Contains("TopSecretRoutePass!"),
                "CZ-43 策略服务必须从统一 DPAPI 凭据库读取密码并经 stdin 传给网关");

            // 2) Strongly-typed ServiceStatusSnapshot JSON round-trip (CZ-42) across Active vs LeaseExpired!
            var stdCaller = new PipeCallerIdentity(999, workSid, 2, IsElevatedAdmin: false);
            var snapActive = orch.BuildStatusSnapshot(stdCaller, manifest, authorizedWorkSessionId: 2);
            var json = JsonSerializer.Serialize(snapActive, PolicyPipeClient.JsonOpts);
            Assert(!json.Contains("TopSecretRoutePass!"), "CZ-06 状态快照严禁泄露凭据密码");

            var rtActive = JsonSerializer.Deserialize<ServiceStatusSnapshot>(json, PolicyPipeClient.JsonOpts)!;
            Assert(rtActive.LiveRoute.Active && rtActive.LiveRoute.IsLeaseCurrentlyValid &&
                   rtActive.LiveRoute.ListenPort == 18443 &&
                   rtActive.LiveRoute.MeasuredExitIPv4 == "45.77.88.99" &&
                   rtActive.LiveRoute.ObservedCountry == "US" &&
                   rtActive.LiveRoute.ProbeSources.Length == 2 &&
                   rtActive.AuthorizedWorkSid == workSid &&
                   rtActive.Evidence.Items.Length == 10,
                "CZ-42 ServiceStatusSnapshot 强类型契约往返字段必须全部一致");

            // LeaseExpired view via future clock
            var snapExpired = orch.BuildStatusSnapshot(stdCaller, manifest, 2, nowOverride: DateTimeOffset.UtcNow.AddMinutes(5));
            Assert(!snapExpired.LiveRoute.IsLeaseCurrentlyValid && snapExpired.LiveRoute.MeasuredExitIPv4 is null,
                "CZ-42 租约过期后 IsLeaseCurrentlyValid 必须为 false 且清空 MeasuredExitIPv4");

            // 3) Live LaunchAuthorization Gate (CZ-25)
            var launchOk = orch.EvaluateLaunchAuthorization(stdCaller, manifest, new PolicyPipeRequest(
                PolicyOperation.RequestLaunchAuthorization, WorkspaceId: "ws-r3",
                LaunchPurposeName: "BusinessWork", ModeName: "DualAccountDeep",
                WorkingDirectory: manifest.SharedFolderPath, TimeZoneCompliant: true));
            Assert(launchOk.Allowed && launchOk.AuthoritativeGatewayPort == 18443, $"CZ-25 满足全部门禁时应授权启动：{launchOk.Summary}");

            var launchBlockedTz = orch.EvaluateLaunchAuthorization(stdCaller, manifest, new PolicyPipeRequest(
                PolicyOperation.RequestLaunchAuthorization, WorkspaceId: "ws-r3",
                LaunchPurposeName: "BusinessWork", ModeName: "DualAccountDeep",
                WorkingDirectory: manifest.SharedFolderPath, TimeZoneCompliant: false));
            Assert(!launchBlockedTz.Allowed, "CZ-25 时区不合规时服务端必须拒绝授权启动");

            var main = stdCaller with { IsElevatedAdmin = true };
            Assert(!orch.EvaluateLaunchAuthorization(main, manifest, new PolicyPipeRequest(
                PolicyOperation.RequestLaunchAuthorization, LaunchPurposeName: "RestrictedVerification",
                ModeName: "SingleAccountSoft")).Allowed, "绑定专用账户后，主账户不能更改客户端模式获得验证授权");
            Assert(orch.GetLiveState().ObservedTimeZone == "America/Chicago", "出口时区应传到客户端");
            fakeGw.Region = new { ip = "8.8.8.8", country = "JP", zone = "Asia/Tokyo" };
            fakeGw.Country = null;
            fakeGw.ProbeDelayMs = 150;
            var simultaneous = Task.WhenAll(Enumerable.Range(0, 8).Select(_ => orch.RunLiveReverifyAsync(CancellationToken.None))).Result;
            Assert(simultaneous.All(x => x.Ok) && fakeGw.Probes == 2, "并发复验应共用一次探测");

            Assert(orch.GetLiveState() is { ObservedCountry: "US", ObservedTimeZone: "America/Chicago" }, "不得继承其他出口时区");
            fakeGw.ProbeDelayMs = 0;
            fakeGw.Country = "JP";
            Assert(orch.RunLiveReverifyAsync(default).Result.Ok && orch.GetLiveState() is { ObservedCountry: "JP", ObservedTimeZone: null }, "实测地区更新");
            fakeGw.SecondaryCountry = "SG";
            Assert(orch.RunLiveReverifyAsync(default).Result.Ok && orch.GetLiveState().ObservedCountry == null, "不采信冲突地区");
            fakeGw.Country = fakeGw.SecondaryCountry = null;
            Assert(orch.RunLiveReverifyAsync(default).Result.Ok && orch.GetLiveState().ObservedCountry == null, "冲突后不得恢复旧地区");

            // 4) CZ-12 CRITICAL: Slow 5-second probe + concurrent EmergencyTripAndRevokeAsync MUST complete & revoke WFP in < 500ms!
            fakeGw.ProbeDelayMs = 5000;
            var slowReverifyTask = Task.Run(() => orch.RunLiveReverifyAsync(CancellationToken.None));
            Thread.Sleep(60); // Let slow probe enter gateway wait

            var sw = Stopwatch.StartNew();
            var tripMs = orch.EmergencyTripAndRevokeAsync("concurrent_emergency_test").GetAwaiter().GetResult();
            sw.Stop();
            _ = slowReverifyTask.GetAwaiter().GetResult();

            Assert(sw.ElapsedMilliseconds < 500 && tripMs < 500,
                $"CZ-12 慢探针期间并发熔断绝不可排队阻塞！实际耗时 wall={sw.ElapsedMilliseconds}ms, reported={tripMs}ms");
            Assert(!fakeWfp.HasActiveDynamicSession && fakeWfp.RevokeCount >= 1, "CZ-12 紧急熔断必须立即撤销动态 WFP");

            fakeWfp.SimulateResidual = true;
            Assert(!orch.RevokeCheckedAsync("simulate_residual").GetAwaiter().GetResult().Complete, "残留不得返回成功");
            fakeWfp.SimulateResidual = false;
            Assert(orch.RevokeCheckedAsync("verify_release").GetAwaiter().GetResult().Complete, "释放后应确认成功");
            // 5) CZ-12: Unexpected gateway crash immediately triggers WFP revocation!
            fakeGw = new FakeGatewaySession();
            fakeWfp.CallLog.Clear();
            var start2 = orch.StartRouteStrictOrderAsync(manifest, new PolicyPipeRequest(
                PolicyOperation.StartManagedRoute, WorkspaceId: "ws-r3", RouteId: "r2",
                FirstHopUriRedactedOrHost: "45.77.88.99", FirstHopProtocol: "socks5", FirstHopPort: 1080,
                ExpectedExitIPv4: "45.77.88.99", GatewayPort: 18443, PhysicalIfIndex: 11), CancellationToken.None).GetAwaiter().GetResult();
            Assert(start2.Ok && fakeWfp.HasActiveDynamicSession, "二次启动线路应成功");

            var previous = fakeGw;
            fakeGw.SimulateUnexpectedCrash();
            var waitCrash = Stopwatch.StartNew();
            while (fakeWfp.HasActiveDynamicSession && waitCrash.ElapsedMilliseconds < 1500) Thread.Sleep(25);
            Assert(!fakeWfp.HasActiveDynamicSession, "CZ-12 网关异常退出后服务必须立即撤销动态 WFP 放行");

            // 6) CZ-12/13: Physical NIC gateway change during reverify immediately triggers revocation!
            fakeGw = new FakeGatewaySession();
            var start3 = orch.StartRouteStrictOrderAsync(manifest, new PolicyPipeRequest(
                PolicyOperation.StartManagedRoute, WorkspaceId: "ws-r3", RouteId: "r3",
                FirstHopUriRedactedOrHost: "45.77.88.99", FirstHopProtocol: "socks5", FirstHopPort: 1080,
                ExpectedExitIPv4: "45.77.88.99", GatewayPort: 18443, PhysicalIfIndex: 11), CancellationToken.None).GetAwaiter().GetResult();
            Assert(start3.Ok && fakeWfp.HasActiveDynamicSession, "三次启动线路应成功");

            previous.SimulateUnexpectedCrash();
            Assert(fakeWfp.HasActiveDynamicSession && !fakeGw.HasExited, "旧退出回调不应撤销新线路");
            fakeGw.IgnoreKill = true;
            currentNicGateway = "10.99.0.1"; // Host switched network / VPN gateway!
            var nicRes = orch.RunLiveReverifyAsync(CancellationToken.None).GetAwaiter().GetResult();
            Assert(!nicRes.Ok && nicRes.Code == "NETWORK_CHANGED" && !fakeWfp.HasActiveDynamicSession,
                $"CZ-12/13 物理网卡变化后复验必须立即撤销 WFP，实际：{nicRes.Code} active={fakeWfp.HasActiveDynamicSession}");
            Assert(!fakeGw.HasExited && !orch.RevokeCheckedAsync("retry").Result.Complete, "未退出不得释放句柄");
            Assert(orch.StartRouteStrictOrderAsync(manifest, new PolicyPipeRequest(PolicyOperation.StartManagedRoute), CancellationToken.None).Result.Code == "REVOKE_INCOMPLETE", "禁止带残留重启");
            fakeGw.IgnoreKill = false;
            Assert(orch.RevokeCheckedAsync("retry").Result.Complete && fakeGw.HasExited, "重试确认退出");
            var starts = 0;
            using var recovering = new ManagedRouteOrchestrator(fakeGwExe, vault, fakeWfp,
                new FakeGatewayLauncher(() => { Interlocked.Increment(ref starts); return fakeGw = new FakeGatewaySession(); }),
                InspectNet, InspectEd, watchdogIntervalMs: 60000, reloadManifest: () => manifest, recoveryDelay: TimeSpan.FromMilliseconds(150));
            var spec = new PolicyPipeRequest(PolicyOperation.StartManagedRoute, "ws-r3", "r4", "45.77.88.99", "socks5", 1080,
                ExpectedExitIPv4: "45.77.88.99", GatewayPort: 18443, PhysicalIfIndex: 11);
            Assert(recovering.StartRouteStrictOrderAsync(manifest, spec, default).Result.Ok, "恢复场景启动");
            Assert(recovering.GetLiveState().GatewayProcessId == 4242, "网关进程绑定");
            void LoseConsensus()
            {
                fakeGw.SingleSource = true;
                Assert(!recovering.RunLiveReverifyAsync(default).Result.Ok && !fakeWfp.HasActiveDynamicSession && fakeGw.HasExited &&
                    recovering.GetLiveState() is { LastTripReason: "retry_single_probe", GatewayProcessId: null }, "单源必须先撤销");
            }
            LoseConsensus();
            Assert(SpinWait.SpinUntil(() => recovering.GetLiveState().Active, 3000) && starts == 2, "必须重新完整验证");
            fakeGw.NoSources = true;
            Assert(!recovering.RunLiveReverifyAsync(default).Result.Ok && !fakeWfp.HasActiveDynamicSession && fakeGw.HasExited &&
                recovering.GetLiveState() is { LastTripReason: "retry_no_probe", GatewayProcessId: null }, "无响应时先撤销");
            Assert(SpinWait.SpinUntil(() => recovering.GetLiveState().Active, 3000) && starts == 3, "无响应后重新完整验证");
            LoseConsensus();
            recovering.RevokeCheckedAsync("manual").Wait();
            Task.Delay(300).Wait();
            Assert(starts == 3 && !fakeWfp.HasActiveDynamicSession, "主动停止后不能自动恢复");
            Assert(recovering.StartRouteStrictOrderAsync(manifest, spec, default).Result.Ok, "重新手动启动");
            LoseConsensus();
            currentNicGateway = "10.99.0.2";
            Assert(SpinWait.SpinUntil(() => recovering.GetLiveState().LastTripReason == "retry_failed", 3000) &&
                starts == 4 && !fakeWfp.HasActiveDynamicSession, "网卡变化后不得自动恢复");
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== 5. CZ-16: RBAC WorkspaceId & Unbound Session Enforcement ====================

    public static void TestRbacWorkspaceIdAndUnboundSession()
    {
        const string workSid = "S-1-5-21-100-200-300-1005";
        var std = new PipeCallerIdentity(100, workSid, 3, IsElevatedAdmin: false);
        var ctxBound = new PipeServerAuthContext(workSid, AuthorizedWorkSessionId: 3, AuthorizedWorkspaceId: "ws-alpha");

        var wsMismatch = PolicyRbacAuthorizer.Authorize(std, new PolicyPipeRequest(PolicyOperation.GetStatus, WorkspaceId: "ws-beta"), ctxBound);
        Assert(!wsMismatch.Allowed && wsMismatch.Code == "RBAC_DENIED_WORKSPACE_MISMATCH",
            $"CZ-16 WorkspaceId 不匹配必须被拒，实际：{wsMismatch.Code}");

        var ctxNoSession = new PipeServerAuthContext(workSid, AuthorizedWorkSessionId: null, AuthorizedWorkspaceId: "ws-alpha", RequireSessionBindingForStandard: true);
        var noSessReverify = PolicyRbacAuthorizer.Authorize(std, new PolicyPipeRequest(PolicyOperation.TriggerReverify, WorkspaceId: "ws-alpha"), ctxNoSession);
        Assert(!noSessReverify.Allowed && noSessReverify.Code == "RBAC_DENIED_SESSION_UNBOUND",
            $"CZ-16 未绑定 SessionId 时标准账户 TriggerReverify 必须被拒，实际：{noSessReverify.Code}");
    }

    // ==================== 6. CZ-20/21/22/23/24: Every Codex qa2.txt Environment Reproducer ====================

    public static void TestCodexEnvironmentReproducers()
    {
        var sandbox = CreateTempSandbox("r3-env");
        try
        {
            // A) CZ-22 (qa2 #7): UserB MUST NOT inherit UserA's baseline!
            var store = new EnvironmentBaselineStore(Path.Combine(sandbox, "env.json"));
            var snapA = MakeSnap("S-1-5-21-1-1001", "China Standard Time", "zh-CN");
            Assert(store.EnsureFirstBaselineFrozen(snapA), "冻结 UserA 基线应成功");
            var baselineForB = store.GetOriginalBaselineForSid("S-1-5-21-1-1002");
            Assert(baselineForB is null, "CZ-22 严禁为未冻结的 UserB 返回 UserA 的账户基线！");
            Assert(store.GetOriginalBaselineForSid("S-1-5-21-1-1001") is not null, "已冻结的 UserA 应可正常读取基线");

            // B) CZ-20 (qa2 #9): Ledger persistence throwing IOException MUST trigger surgical rollback!
            var plan = EnvironmentPreviewEngine.BuildApplyTemplatePreview(snapA, LocaleTemplateCatalog.FindById("jp-tokyo")!,
                WorkspaceMode.DualAccountStandard, new EnvironmentApplyOptions(false, false, true));
            var liveMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["SystemTimeZoneId"] = "China Standard Time" };
            var ledgerRollbacks = 0;
            var resLedger = EnvironmentPreviewEngine.ExecuteWithSurgicalRollback(
                plan, userExplicitlyConfirmed: true,
                writeAndReadback: item => { liveMap[item.FieldKey] = item.TargetValue; return new FieldWriteOutcome(FieldExecutionStatus.AppliedAndVerified, item.TargetValue, null); },
                readCurrentValue: k => liveMap.TryGetValue(k, out var v) ? v : "",
                rollbackField: (k, orig) => { ledgerRollbacks++; liveMap[k] = orig; return true; },
                persistLedgerBeforeCommit: _ => throw new IOException("模拟磁盘只读导致账本落盘失败"));
            Assert(resLedger.RolledBack && ledgerRollbacks == 1 && liveMap["SystemTimeZoneId"] == "China Standard Time",
                $"CZ-20 账本持久化抛异常时必须触发回滚并恢复现场，实际 RolledBack={resLedger.RolledBack}, rollbacks={ledgerRollbacks}");

            // C) CZ-20 (qa2 #10): Concurrent user drift on failing field MUST NOT be overwritten!
            var driftMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["SystemTimeZoneId"] = "UserCustomTimezone" };
            var driftOverwrites = 0;
            var resDrift = EnvironmentPreviewEngine.ExecuteWithSurgicalRollback(
                plan, userExplicitlyConfirmed: true,
                writeAndReadback: _ => new FieldWriteOutcome(FieldExecutionStatus.Failed, null, "写入失败"),
                readCurrentValue: k => driftMap.TryGetValue(k, out var v) ? v : "",
                rollbackField: (k, orig) => { driftOverwrites++; driftMap[k] = orig; return true; });
            Assert(resDrift.RolledBack && driftOverwrites == 0 && driftMap["SystemTimeZoneId"] == "UserCustomTimezone",
                $"CZ-20 失败字段发生外部并发修改时绝不可覆盖用户现值！实际 overwrites={driftOverwrites}, val={driftMap["SystemTimeZoneId"]}");

            // D) CZ-21: Plan freshness check detects live drift!
            var driftedLive = snapA with { SystemTimeZoneId = "UTC" };
            var (fresh, driftReasons) = EnvironmentPreviewEngine.ValidatePlanFreshness(plan, driftedLive);
            Assert(!fresh && driftReasons.Length >= 1, "CZ-21 现场值漂移后预览新鲜度校验必须判定作废");

            // E) CZ-23 (qa2 #6): SessionReadbackVerifier detects ALL 3 differing fields & rejects unknown fields!
            var task = new PendingSessionTask(
                TaskId: "t1",
                TargetAccountSid: "S-1-5-21-1-1005",
                TargetSessionId: 2,
                CreatedUtc: DateTimeOffset.UtcNow,
                TemplateId: "jp-tokyo",
                AccountFields:
                [
                    new EnvironmentFieldRecord("AccountPreferredLanguages", "首选语言", EnvironmentFieldScope.DedicatedAccount, "S-1-5-21-1-1005", "zh-CN", true, "ja-JP,en-US", null, null, FieldExecutionStatus.DeferredToTargetSession, false, false, EnvironmentApplyRequirement.Immediate),
                    new EnvironmentFieldRecord("AccountKeyboardLayout", "键盘布局", EnvironmentFieldScope.DedicatedAccount, "S-1-5-21-1-1005", "00000804", true, "0411:e0010411+0409:00000409", null, null, FieldExecutionStatus.DeferredToTargetSession, false, false, EnvironmentApplyRequirement.Immediate),
                    new EnvironmentFieldRecord("AccountDisplayLanguage", "显示语言", EnvironmentFieldScope.DedicatedAccount, "S-1-5-21-1-1005", "zh-CN", true, "ja-JP", null, null, FieldExecutionStatus.DeferredToTargetSession, true, false, EnvironmentApplyRequirement.RequiresRelogin),
                    new EnvironmentFieldRecord("UnknownBogusKey", "未知字段", EnvironmentFieldScope.DedicatedAccount, "S-1-5-21-1-1005", "", false, "X", null, null, FieldExecutionStatus.DeferredToTargetSession, false, false, EnvironmentApplyRequirement.Immediate)
                ],
                KeepUsLoginKeyboard: true,
                Completed: false);

            var badReadback = MakeSnap("S-1-5-21-1-1005", "Tokyo Standard Time", "zh-CN"); // Still zh-CN, keyboard 00000804, no US keyboard, no UI override!
            var verifyBad = SessionReadbackVerifier.Verify(task, badReadback);
            Assert(!verifyBad.AllVerifiedImmediate && verifyBad.UnknownFieldKeys.Contains("UnknownBogusKey") && verifyBad.Mismatches.Length >= 4,
                $"CZ-23 必须检出全部不符项与未知字段，实际 Mismatches={verifyBad.Mismatches.Length} ({string.Join(" | ", verifyBad.Mismatches)})");

            // Relogin state distinction: DisplayLanguage pending override verified -> RequiresReloginVerification=true, AllVerifiedImmediate=false!
            var reloginTask = task with { AccountFields = [task.AccountFields[2]] };
            var pendingSnap = badReadback with { KeepUsLoginKeyboard = true, PreferredUiLanguageOverride = "ja-JP" };
            var verifyRelogin = SessionReadbackVerifier.Verify(reloginTask, pendingSnap);
            Assert(verifyRelogin.RequiresReloginVerification && !verifyRelogin.AllVerifiedImmediate && verifyRelogin.Mismatches.Length == 0,
                "CZ-23 显示语言待重登生效时必须返回 RequiresReloginVerification=true 且 AllVerifiedImmediate=false");

            // F) CZ-24 (qa2 #11): Unmeasured UTC clock drift (null) MUST fail TimeZoneCompliance!
            var unmeasured = WindowsEnvironmentInspector.CheckTimeZoneCompliance(
                "Pacific Standard Time", "Pacific Standard Time",
                autoTzDisabled: true, w32TimeRunning: true,
                utcNow: new DateTimeOffset(2026, 1, 15, 12, 0, 0, TimeSpan.Zero),
                dynamicDstDisabled: false, expectedObservesDst: true,
                observedClockDriftSeconds: null);
            Assert(!unmeasured.IsCompliant && unmeasured.Detail.Contains("尚未实测"),
                $"CZ-24 observedClockDriftSeconds==null 时严禁判定合规！实际：{unmeasured.Detail}");
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== 7. CZ-31 / CZ-40: PNG Orientation 1-8 & eXIf/tEXt Decoupling ====================

    public static void TestPngOrientations1To8AndOptionDecoupling()
    {
        var sandbox = CreateTempSandbox("r3-png");
        var outDir = Path.Combine(sandbox, "out");
        try
        {
            // Verify ALL 8 orientations (1..8) on PNG with eXIf(Orientation+GPS) + tEXt + iCCP!
            for (var orient = 1; orient <= 8; orient++)
            {
                var p = Path.Combine(sandbox, $"png_orient_{orient}.png");
                File.WriteAllBytes(p, BuildValidPngWithOrientationAndGps((ushort)orient));
                var before = ImagePrivacyCleaner.Scan(p);
                Assert(before.IsStructurallyValid && before.OrientationValue == orient && before.HasIccColorProfile,
                    $"PNG Orientation={orient} 扫描失败（实测={before.OrientationValue}）");

                var clean = ImagePrivacyCleaner.CleanToNewCopy(p, outDir, ImageCleanOptions.Default);
                Assert(clean.Success && clean.PreservedOrientationValue == orient && clean.PreservedIccProfile && clean.RemainingFindingCountAfterRescan == 0,
                    $"CZ-31 PNG Orientation={orient} 清理后必须保留方向 {orient} 且零残留！实际：{clean.Summary}");
            }

            // CZ-40 decoupling: StripExifPrivacyTags=true + StripPngTextTime=false -> eXIf GPS stripped while tEXt preserved!
            var decouplePng = Path.Combine(sandbox, "decouple.png");
            File.WriteAllBytes(decouplePng, BuildValidPngWithOrientationAndGps(6));
            var decClean = ImagePrivacyCleaner.CleanToNewCopy(decouplePng, outDir,
                ImageCleanOptions.Default with { StripExifPrivacyTags = true, StripPngTextTime = false, PreserveOrientationTag = true });
            Assert(decClean.Success && decClean.PreservedOrientationValue == 6, $"CZ-40 PNG 解耦清理失败：{decClean.Summary}");
            var afterScan = ImagePrivacyCleaner.Scan(decClean.OutputCopyPath!);
            Assert(!afterScan.Findings.Any(f => f.Category == "GPS") && afterScan.Findings.Any(f => f.TagOrChunk == "tEXt"),
                "CZ-40 StripPngTextTime=false 时应保留 tEXt 同时仍清除 eXIf GPS 隐私");
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== 8. CZ-38: Real Compiled EXE CLI / Service / SessionHelper Argument Contract Tests ====================

    public static void TestCompiledExecutablesStrictArgContracts()
    {
        var testsDir = AppContext.BaseDirectory;
        var srcDir = Path.GetFullPath(Path.Combine(testsDir, "..", "..", "..", ".."));
        var cliExe = Path.Combine(srcDir, "ClaudeZone.Cli", "bin", "Release", "net10.0", "ClaudeZone.Cli.exe");
        var svcExe = Path.Combine(srcDir, "ClaudeZone.Service", "bin", "Release", "net10.0", "ClaudeZone.Service.exe");
        var helperExe = Path.Combine(srcDir, "ClaudeZone.SessionHelper", "bin", "Release", "net10.0", "ClaudeZone.SessionHelper.exe");

        // Skip gracefully only if invoked outside standard Release build layout
        if (!File.Exists(cliExe) || !File.Exists(svcExe) || !File.Exists(helperExe))
            return;

        static (int Code, string Out, string Err) Exec(string exe, string args)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            p.WaitForExit(10000);
            return (p.ExitCode, o.GetAwaiter().GetResult(), e.GetAwaiter().GetResult());
        }

        // 1) All 3 binaries report unified 0.5.1-r3 version
        foreach (var exe in new[] { cliExe, svcExe, helperExe })
        {
            var v = Exec(exe, "--version");
            Assert(v.Code == 0 && v.Out.Contains(BuildInfo.CandidateVersion),
                $"CZ-41 {Path.GetFileName(exe)} --version 必须输出 {BuildInfo.CandidateVersion}，实际：{v.Out} / {v.Err}");
        }

        // 2) Unknown flags MUST return exit code 2 on ALL 3 binaries (CZ-38)!
        Assert(Exec(cliExe, "inspect --bogus-flag").Code == 2, "CZ-38 CLI 未知参数必须返回退出码 2");
        Assert(Exec(svcExe, "--bogus-flag").Code == 2, "CZ-38 Service 未知参数必须返回退出码 2");
        Assert(Exec(helperExe, "apply-pending --store dummy.json --bogus-flag").Code == 2, "CZ-38 SessionHelper 未知参数必须返回退出码 2");

        // 3) Service MUST parse --workspace-id cleanly (fails with exit code 3 on missing manifest, NOT unknown arg!)
        var emptyDir = CreateTempSandbox("r3-svc-args");
        try
        {
            var svcWs = Exec(svcExe, $"--workspace-id ws-missing-r3 --manifest-dir \"{emptyDir}\"");
            Assert(svcWs.Code == 3 && svcWs.Err.Contains("ws-missing-r3"),
                $"CZ-38 Service 必须正确解析 --workspace-id 并检验清单，实际 Code={svcWs.Code}, Err={svcWs.Err}");

            // 4) SessionHelper MUST parse --session-id cleanly & enforce --confirm (exit code 3)
            var hNoConfirm = Exec(helperExe, $"apply-pending --store \"{Path.Combine(emptyDir, "env.json")}\" --session-id 99");
            Assert(hNoConfirm.Code == 3, $"CZ-38 SessionHelper 解析 --session-id 后缺 --confirm 应返回 3，实际 {hNoConfirm.Code} / {hNoConfirm.Err}");

            // 5) CLI verify-work-isolation MUST require --expected-work-sid or --manifest (CZ-08)
            var vNoSid = Exec(cliExe, $"verify-work-isolation --shared-dir \"{emptyDir}\"");
            Assert(vNoSid.Code == 2, $"CZ-08 verify-work-isolation 缺预期 SID/清单时必须返回 2，实际 {vNoSid.Code}");
        }
        finally { DeleteQuiet(emptyDir); }
    }

    // ==================== Test Doubles & Synthetic Media Helpers ====================

    private static EnvironmentSnapshot MakeSnap(string sid, string tz, string lang) => new(
        CapturedUtc: DateTimeOffset.UtcNow, SnapshotLabel: "Test",
        SystemTimeZoneId: tz, DynamicDaylightTimeDisabled: false, AutoTimeZoneDisabled: false,
        TzAutoUpdateOriginalStart: 3, TzAutoUpdateKeyExisted: true, W32TimeRunning: true,
        SystemNonUnicodeLocale: "zh-CN", SystemPreferredUiLanguage: "zh-CN",
        AccountSid: sid, AccountDisplayLanguage: lang, AccountPreferredLanguages: [lang],
        AccountCultureName: lang, AccountGeoId: 45, AccountKeyboardLayout: "00000804",
        AccountKeyboardPreloadList: ["00000804"], KeepUsLoginKeyboard: false,
        AccountShortDate: "yyyy/M/d", AccountUses24HourClock: true, AccountCurrencySymbol: "¥",
        AccountMeasurementSystem: "Metric", BrowserLanguage: lang,
        OriginalProxyEnabled: false, OriginalProxyServer: "");

    private static byte[] BuildValidPngWithOrientationAndGps(ushort orientation)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        WritePngChunk(ms, "IHDR", [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        WritePngChunk(ms, "iCCP", Encoding.ASCII.GetBytes("sRGB\0\0xyz"));
        WritePngChunk(ms, "eXIf", BuildTiffWithOrientationAndGps(orientation));
        WritePngChunk(ms, "tEXt", Encoding.ASCII.GetBytes("Author\0SecretName"));
        WritePngChunk(ms, "IDAT", [0x78, 0x9C, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01]);
        WritePngChunk(ms, "IEND", []);
        return ms.ToArray();
    }

    private static byte[] BuildTiffWithOrientationAndGps(ushort orientation)
    {
        var buf = new byte[38];
        buf[0] = (byte)'I'; buf[1] = (byte)'I';
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(2, 2), 42);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 8);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(8, 2), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(10, 2), 0x0112);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(12, 2), 3);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(14, 4), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(18, 2), orientation);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(22, 2), 0x8825);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(26, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(30, 4), 38);
        return buf;
    }

    private static void WritePngChunk(MemoryStream ms, string type, byte[] data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        ms.Write(len);
        var tb = Encoding.ASCII.GetBytes(type);
        ms.Write(tb);
        ms.Write(data);
        var input = new byte[4 + data.Length];
        Buffer.BlockCopy(tb, 0, input, 0, 4);
        Buffer.BlockCopy(data, 0, input, 4, data.Length);
        var crc = 0xFFFFFFFFu;
        foreach (var b in input)
        {
            crc ^= b;
            for (var k = 0; k < 8; k++) crc = (crc & 1) != 0 ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
        Span<byte> cb = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(cb, crc ^ 0xFFFFFFFFu);
        ms.Write(cb);
    }

    private static string CreateTempSandbox(string prefix)
    {
        var root = Path.GetPathRoot(AppContext.BaseDirectory) ?? @"D:\";
        var path = Path.Combine(root, $"CZR3Test-{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void DeleteQuiet(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); } catch { }
    }

    // ==================== Injectable Fake Backends ====================

    private sealed class FakeLocalAccountBackend : ILocalAccountBackend
    {
        private readonly Dictionary<string, (string Sid, bool Disabled, bool IsAdmin)> _users = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, uint[]> _sessions = new(StringComparer.OrdinalIgnoreCase);
        private int _rid = 2001;
        public int CreateCalls { get; private set; }
        public bool ThrowOnResolveSid { get; set; }
        public bool ThrowOnAddUsers { get; set; }
        public List<string>? Trace { get; set; }

        public bool AccountExists(string username) => _users.ContainsKey(username);
        public void SetActiveSessions(string username, uint[] sids) => _sessions[username] = sids;

        public LocalAccountInfo InspectAccount(string username)
        {
            if (!_users.TryGetValue(username, out var u))
                return new LocalAccountInfo(username, "", Exists: false, IsDisabled: false, IsAdministrator: false, IsInBuiltinUsers: false);
            return new LocalAccountInfo(username, u.Sid, Exists: true, IsDisabled: u.Disabled, IsAdministrator: u.IsAdmin, IsInBuiltinUsers: true);
        }

        public void CreateDisabledStandardUser(string username, char[] passwordChars, string comment)
        {
            CreateCalls++;
            var sid = $"S-1-5-21-999-888-777-{_rid++}";
            _users[username] = (sid, Disabled: true, IsAdmin: false);
            Trace?.Add($"CreateDisabled:{username}");
        }

        public SecurityIdentifier ResolveLocalUserSid(string username)
        {
            if (ThrowOnResolveSid) throw new InvalidOperationException("模拟 ResolveSid 失败");
            return new SecurityIdentifier(_users[username].Sid);
        }

        public void EnsureMemberOfBuiltinUsers(SecurityIdentifier userSid)
        {
            if (ThrowOnAddUsers) throw new InvalidOperationException("模拟加入 Users 组失败");
        }

        public void SetAccountDisabled(string username, bool disabled)
        {
            var u = _users[username];
            _users[username] = (u.Sid, disabled, u.IsAdmin);
            Trace?.Add($"{(disabled ? "DisableAccount" : "EnableAccount")}:{username}");
        }

        public IReadOnlyList<ActiveWindowsSessionInfo> GetActiveSessionsForUser(string username) =>
            _sessions.TryGetValue(username, out var s)
                ? s.Select(id => new ActiveWindowsSessionInfo(id, username, "LOCALHOST", 0)).ToArray()
                : [];

        public void DeleteLocalUserRaw(string username)
        {
            _users.Remove(username);
            Trace?.Add($"DeleteAccount:{username}");
        }
    }

    private sealed class FakeWorkspaceProtectionBackend : IWorkspaceProtectionBackend
    {
        public HashSet<string> ActiveWfpSids { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ActiveDenyPaths { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool ThrowOnSecondDeny { get; set; }
        public bool WfpVerifyReturnsFalse { get; set; }
        public List<string>? Trace { get; set; }
        private int _denyCount;

        public AclRollbackEntry CapturePreChangeJournal(string path, string kind, SecurityIdentifier workSid) =>
            new(path, kind, ExistedBefore: Directory.Exists(path), OriginalSddl: "D:PAI", AppliedWorkSid: workSid.Value, RecordedUtc: DateTimeOffset.UtcNow, Committed: false);

        public void ApplyUniqueSharedFolder(string sharedFolderPath, SecurityIdentifier mainSid, SecurityIdentifier workSid, bool allowExistingEmptyDir)
        {
            Directory.CreateDirectory(sharedFolderPath);
        }

        public bool VerifyUniqueSharedFolder(string sharedFolderPath, SecurityIdentifier mainSid, SecurityIdentifier workSid) => Directory.Exists(sharedFolderPath);

        public void ApplyWorkSidDeny(string targetPath, SecurityIdentifier workSid)
        {
            _denyCount++;
            if (ThrowOnSecondDeny && _denyCount == 2) throw new UnauthorizedAccessException("模拟第 2 处目录 ACL 写入失败");
            ActiveDenyPaths.Add(targetPath);
        }

        public bool RestoreAclJournalEntry(AclRollbackEntry entry, SecurityIdentifier workSid)
        {
            Trace?.Add($"RestoreAcl:{entry.Path}");
            if (entry.Kind == "WorkSidDeny") return ActiveDenyPaths.Remove(entry.Path);
            if (entry.Kind == "SharedFolder" && !entry.ExistedBefore && Directory.Exists(entry.Path))
            {
                Directory.Delete(entry.Path, false);
                return true;
            }
            return true;
        }

        public void DeleteSharedFolderVerified(string sharedFolderPath)
        {
            if (Directory.Exists(sharedFolderPath)) Directory.Delete(sharedFolderPath, true);
        }

        public (ulong V4Id, ulong V6Id) InstallPersistentWfpBlock(SecurityIdentifier workSid)
        {
            ActiveWfpSids.Add(workSid.Value);
            return (1001, 1002);
        }

        public bool VerifyPersistentWfpBlock(SecurityIdentifier workSid, ulong v4Id, ulong v6Id) =>
            !WfpVerifyReturnsFalse && ActiveWfpSids.Contains(workSid.Value);

        public int RemovePersistentWfpBlock(SecurityIdentifier workSid)
        {
            Trace?.Add($"RemoveWfp:{workSid.Value}");
            return ActiveWfpSids.Remove(workSid.Value) ? 2 : 0;
        }

        public WfpCleanupResult CleanupAllWfpObjects()
        {
            var c = ActiveWfpSids.Count * 2;
            ActiveWfpSids.Clear();
            return new WfpCleanupResult(c, true, true, new WfpAuditSnapshot(true, false, null, false, false, 0, 0, 0, 0, []), null);
        }
    }

    private sealed class FakeWfpDynamicController : IWfpDynamicController
    {
        public HashSet<string> PersistentBlockSids { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> CallLog { get; } = [];
        public bool HasActiveDynamicSession { get; private set; }
        public int RevokeCount { get; private set; }
        public bool SimulateResidual { get; set; }

        public int BeginConfinementSession(SecurityIdentifier workSid, ushort gatewayLoopbackPort, string gatewayExePath, string[] bootstrapDnsIPv4s)
        {
            CallLog.Add("Stage1:Confinement");
            HasActiveDynamicSession = true;
            return 4;
        }

        public int AuthorizePinnedFirstHops(string gatewayExePath, string[] approvedFirstHopIPv4s, ushort approvedFirstHopPort)
        {
            CallLog.Add("Stage2:PinFirstHop");
            return 1;
        }

        public ulong GrantWorkAccountBusinessAccess(SecurityIdentifier workSid, ushort[]? extraAllowedCallbackPorts = null)
        {
            CallLog.Add("Stage3:BusinessGrant");
            return 9001;
        }

        public void RevokeDynamicGrants()
        {
            HasActiveDynamicSession = SimulateResidual;
            RevokeCount++;
        }

        public WfpAuditSnapshot InspectWfpReadOnly()
        {
            var filters = new List<WfpFilterSummary>();
            ulong fid = 100;
            foreach (var sid in PersistentBlockSids)
            {
                filters.Add(new WfpFilterSummary(fid++, Guid.NewGuid(), WfpPolicyEngine.PersistentBlockV4Name(sid), "ALE_AUTH_CONNECT_V4", "BLOCK", true, false, WfpPolicyEngine.WeightWorkPersistentBlock, 1, [$"ALE_USER_ID={sid}"]));
                filters.Add(new WfpFilterSummary(fid++, Guid.NewGuid(), WfpPolicyEngine.PersistentBlockV6Name(sid), "ALE_AUTH_CONNECT_V6", "BLOCK", true, false, WfpPolicyEngine.WeightWorkPersistentBlock, 1, [$"ALE_USER_ID={sid}"]));
            }
            return new WfpAuditSnapshot(true, false, null, true, true, filters.Count, filters.Count, HasActiveDynamicSession ? 5 : 0, 0, [.. filters]);
        }

        public void Dispose() => RevokeDynamicGrants();
    }

    private sealed class FakeGatewayLauncher(Func<IGatewayProcessSession> factory) : IGatewayLauncher
    {
        public IGatewayProcessSession Launch(string gatewayExePath) => factory();
    }

    private sealed class FakeGatewaySession : IGatewayProcessSession
    {
        public Task WaitForStartupAsync(CancellationToken ct) => Task.CompletedTask;
        private readonly Queue<string> _replies = new();
        private readonly SemaphoreSlim _signal = new(0);
        private string _runId = "";
        public string? ReceivedPolicyJson { get; private set; }
        public bool NoSources { get; set; }
        public bool SingleSource { get; set; }
        public string? Country { get; set; } = "US";
        public string? SecondaryCountry { get; set; }
        public object? Region { get; set; } = new { ip = "45.77.88.99", country = "US", zone = "America/Chicago" };
        public int ProbeDelayMs { get; set; }
        public int Probes;
        public int ProcessId => 4242;
        public bool HasExited { get; private set; }
        public event EventHandler? Exited;

        public Task WriteLineAsync(string line, CancellationToken ct)
        {
            if (ReceivedPolicyJson is null)
            {
                ReceivedPolicyJson = line;
                using var doc = JsonDocument.Parse(line);
                _runId = doc.RootElement.GetProperty("runId").GetString() ?? "";
                Enqueue(JsonSerializer.Serialize(new
                {
                    ready = true,
                    runId = _runId,
                    listenPort = 18443,
                    fingerprint = "fp-test-1",
                    version = BuildInfo.CandidateVersion
                }));
                return Task.CompletedTask;
            }

            using var cmd = JsonDocument.Parse(line);
            var op = cmd.RootElement.GetProperty("operation").GetString();
            if (op == "resolve-first-hop")
            {
                Enqueue(JsonSerializer.Serialize(new { ok = true, code = "OK", firstHopIPv4s = new[] { "45.77.88.99" } }));
            }
            else if (op == "probe")
            {
                Interlocked.Increment(ref Probes);
                if (NoSources)
                {
                    Enqueue(JsonSerializer.Serialize(new { ok = false, code = "INSUFFICIENT_PROBE_CONSENSUS", probe = new {
                        agreeingSources = 0, sources = Enumerable.Range(1, 4).Select(i => new { ok = false, origin = $"site{i}.example", error = "timeout" }) } }));
                    return Task.CompletedTask;
                }
                if (SingleSource)
                {
                    Enqueue(JsonSerializer.Serialize(new { ok = false, code = "SINGLE_PROBE_REJECTED", probe = new {
                        observedExitIPv4 = "45.77.88.99", agreeingSources = 1,
                        sources = new[] { new { ok = true, observedIp = "45.77.88.99", origin = "api.ipify.org" } } } }));
                    return Task.CompletedTask;
                }
                var delay = ProbeDelayMs;
                _ = Task.Run(async () =>
                {
                    if (delay > 0) await Task.Delay(delay);
                    Enqueue(JsonSerializer.Serialize(new
                    {
                        ok = true,
                        code = "PASSED",
                        probe = new
                        {
                            passed = true,
                            code = "PASSED",
                            expectedExitIPv4 = "45.77.88.99",
                            observedExitIPv4 = "45.77.88.99",
                            observedCountry = Country,
                            region = Region,
                            agreeingSources = 2,
                            requiredSources = 2,
                            sources = new[]
                            {
                                new { url = "https://api.ipify.org", origin = "api.ipify.org", ok = true, observedIp = "45.77.88.99", observedCountry = Country },
                                new { url = "https://ifconfig.me/ip", origin = "ifconfig.me", ok = true, observedIp = "45.77.88.99", observedCountry = SecondaryCountry ?? Country }
                            }
                        }
                    }));
                });
            }
            else if (op == "renew")
            {
                Enqueue(JsonSerializer.Serialize(new { ok = true, code = "OK" }));
            }
            else if (op == "trip")
            {
                Enqueue(JsonSerializer.Serialize(new { ok = true, code = "TRIPPED" }));
            }
            return Task.CompletedTask;
        }

        private void Enqueue(string s)
        {
            lock (_replies) _replies.Enqueue(s);
            _signal.Release();
        }

        public async Task<string?> ReadLineAsync(int timeoutMs, CancellationToken ct)
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeoutMs);
            await _signal.WaitAsync(linked.Token);
            lock (_replies) return _replies.Dequeue();
        }

        public void SimulateUnexpectedCrash()
        {
            HasExited = true;
            Exited?.Invoke(this, EventArgs.Empty);
        }

        public bool IgnoreKill { get; set; }
        public void KillImmediate() { if (!IgnoreKill) HasExited = true; }
        public void Dispose() => HasExited = true;
    }
}
