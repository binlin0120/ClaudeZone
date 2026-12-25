using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Security.AccessControl;
using System.Security.Principal;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.SystemCheck;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Tests;

/// <summary>
/// R4 Phase-1 Admission Blocker Regression Suite (CZ-45, CZ-46, CZ-03, CZ-04, CZ-08, CZ-12, CZ-15).
/// Directly covers EVERY Codex R3 final.txt / Program.cs compound failure &amp; idempotent recovery case.
/// </summary>
internal static class R4Phase1AdmissionTests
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

    // ==================== 1. CZ-45: Compound Rollback Failures + Pre-Existing Shared Dir + Idempotent Retry ====================

    public static void TestCz45CompoundFailuresPreExistingAclAndIdempotentRetry()
    {
        var sandbox = CreateTempSandbox("r4-cz45");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;

            // --- Case A: failDelete (VerifyPersistentWfpBlock=false AND DeleteLocalUserRaw throws!) ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "m-faildel"));
                var stub = new CompoundFaultStub { VerifyWfp = false, FailDelete = true };
                var shared = Path.Combine(sandbox, "shared-faildel");
                var req = new WorkspaceProvisionRequest("ws-faildel", "Lab", mainSid, "CZFailDel", shared, []);
                var path = store.GetManifestPath("ws-faildel");

                AssertThrows<InvalidOperationException>(() =>
                    WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub),
                    "failDelete 必须抛出主失败异常");

                Assert(stub.AccountExists && stub.AccountDisabled, "failDelete 模拟删户失败后禁用态账户仍存在");
                Assert(File.Exists(path), "CZ-45 failDelete 删户回滚失败时绝不可删除恢复清单！");
                var saved = store.LoadAndVerify(path);
                Assert(saved.LifecycleState == WorkspaceLifecycleState.CleanupIncomplete,
                    $"CZ-45 failDelete 保留清单必须为 CleanupIncomplete，实际 {saved.LifecycleState}");
                Assert(saved.WfpRemoved && saved.AclJournal.All(j => j.Restored),
                    "CZ-45 failDelete 已完成的 WFP 与 ACL 回滚进度必须落盘记录");
                Assert(saved.ResidualNotes is { Length: >= 1 }, "CZ-45 failDelete 必须记录残留说明");

                // Idempotent Retry: fix Delete -> re-run ExecuteCleanupTransactional -> ONLY deletes account, skips already-done WFP/ACL!
                stub.FailDelete = false;
                stub.Trace.Clear();
                var retry = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    new WorkspaceCleanupRequest(path, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                    store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(retry.Succeeded && !stub.AccountExists && !File.Exists(path),
                    $"CZ-45 failDelete 续跑恢复应删除残余账户并移除清单：{string.Join(";", retry.ResidualWarnings)}");
                Assert(stub.Trace.Contains("delete") && !stub.Trace.Contains("wfpUndo") && !stub.Trace.Contains("aclUndo"),
                    $"CZ-45 幂等续跑只应补未完成项（删户），不应重复撤回已完成的 WFP/ACL！实际：{string.Join(",", stub.Trace)}");
            }

            // --- Case B: failAcl (VerifyPersistentWfpBlock=false AND RestoreAclJournalEntry returns false!) ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "m-failacl"));
                var stub = new CompoundFaultStub { VerifyWfp = false, FailAclReturnFalse = true };
                var shared = Path.Combine(sandbox, "shared-failacl");
                var req = new WorkspaceProvisionRequest("ws-failacl", "Lab", mainSid, "CZFailAcl", shared, []);
                var path = store.GetManifestPath("ws-failacl");

                AssertThrows<InvalidOperationException>(() =>
                    WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub),
                    "failAcl 必须抛出主失败异常");

                Assert(!stub.AccountExists && stub.SharedChangeRetained, "failAcl 账户已删但共享目录变更未撤回");
                Assert(File.Exists(path), "CZ-45 failAcl 当 ACL 恢复返回 false 时绝不可删除恢复清单！");
                var saved = store.LoadAndVerify(path);
                Assert(saved.LifecycleState == WorkspaceLifecycleState.CleanupIncomplete &&
                       saved.WfpRemoved &&
                       saved.AclJournal.Any(j => !j.Restored),
                    "CZ-45 failAcl 清单必须保留 CleanupIncomplete 并标记未恢复的 ACL 项");

                // Idempotent Retry: fix ACL -> ONLY runs aclUndo, skips already-deleted account & removed WFP!
                stub.FailAclReturnFalse = false;
                stub.Trace.Clear();
                var retry = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    new WorkspaceCleanupRequest(path, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                    store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(retry.Succeeded && !stub.SharedChangeRetained && !File.Exists(path),
                    $"CZ-45 failAcl 续跑恢复应补完 ACL 并移除清单：{string.Join(";", retry.ResidualWarnings)}");
                Assert(stub.Trace.Contains("aclUndo") && !stub.Trace.Contains("delete") && !stub.Trace.Contains("wfpUndo"),
                    $"CZ-45 failAcl 续跑只应补未完成 ACL 项！实际：{string.Join(",", stub.Trace)}");
            }

            // --- Case C: existing (Pre-existing empty dir kept with user file -> MUST restore original ACL on normal cleanup!) ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "m-existing"));
                var acct = new CompoundFaultStub();
                var realProt = new RealWorkspaceProtectionBackend();
                var preExistingShared = Path.Combine(sandbox, "PreExistingSharedDir");
                Directory.CreateDirectory(preExistingShared);
                var origSddl = new DirectoryInfo(preExistingShared)
                    .GetAccessControl(AccessControlSections.Access)
                    .GetSecurityDescriptorSddlForm(AccessControlSections.Access);

                // Override mock protection with real NTFS SharedFolder operations + mock WFP!
                var hybridProt = new RealAclMockWfpBackend(realProt);
                var req = new WorkspaceProvisionRequest("ws-existing", "Lab", mainSid, "CZExistWork", preExistingShared, []);
                var manifest = WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, acct, hybridProt);
                var mPath = store.GetManifestPath("ws-existing");

                // Place a real user file inside the pre-existing shared directory!
                var userFile = Path.Combine(preExistingShared, "customer-file.txt");
                File.WriteAllText(userFile, "important-data");

                // Delete account while KEEPING existing shared folder (DeleteSharedFolder = false) -> MUST restore original ACL AND keep file!
                var cleanup = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    new WorkspaceCleanupRequest(mPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                    store, acct, hybridProt, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(cleanup.Succeeded && !File.Exists(mPath), $"CZ-45 existing 卸载保留既有目录应恢复原 ACL 并成功：{string.Join(";", cleanup.ResidualWarnings)}");
                Assert(File.Exists(userFile) && File.ReadAllText(userFile) == "important-data", "CZ-45 保留既有目录时严禁删除目录及用户文件");

                var restoredSddl = new DirectoryInfo(preExistingShared)
                    .GetAccessControl(AccessControlSections.Access)
                    .GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                static string Norm(string s) => s.StartsWith("D:AI(", StringComparison.Ordinal) ? "D:(" + s[5..] : s;
                Assert(Norm(restoredSddl) == Norm(origSddl),
                    $"CZ-45 保留既有目录卸载后必须恢复原 ACL！orig={origSddl} | restored={restoredSddl}");

                // Also test mock existing where RestoreAclJournalEntry returns false -> MUST fail and keep CleanupIncomplete!
                var stubFail = new CompoundFaultStub { FailAclReturnFalse = true };
                var preExisting2 = Path.Combine(sandbox, "PreExistingFailAcl");
                Directory.CreateDirectory(preExisting2);
                var store2 = new WorkspaceManifestStore(Path.Combine(sandbox, "m-existing2"));
                _ = WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                    new WorkspaceProvisionRequest("ws-existing2", "Lab", mainSid, "CZExistFail", preExisting2, []),
                    "Abc12345!".ToCharArray(), store2, stubFail, stubFail);
                var mPath2 = store2.GetManifestPath("ws-existing2");
                var resFail = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    new WorkspaceCleanupRequest(mPath2, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                    store2, stubFail, stubFail, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(!resFail.Succeeded && File.Exists(mPath2) &&
                       store2.LoadAndVerify(mPath2).LifecycleState == WorkspaceLifecycleState.CleanupIncomplete,
                    "CZ-45 保留既有目录但原 ACL 恢复返回 false 时绝不可报成功或删除清单");
            }

            // --- Case D: Compound final-save failure + rollback delete failure -> manifest MUST survive as CleanupIncomplete! ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "m-finalsave"));
                var stub = new CompoundFaultStub { VerifyWfp = true, FailDelete = true };
                var shared = Path.Combine(sandbox, "shared-finalsave");
                var req = new WorkspaceProvisionRequest("ws-finalsave", "Lab", mainSid, "CZFinalBoth", shared, []);
                var path = store.GetManifestPath("ws-finalsave");

                AssertThrows<IOException>(() =>
                    WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                        req, "Abc12345!".ToCharArray(), store, stub, stub,
                        afterEnableHookForTesting: _ => throw new IOException("模拟末步签盘失败")),
                    "末步签盘失败必须抛出");

                Assert(stub.AccountExists && stub.AccountDisabled, "末步失败回滚删户也失败时，新建账户必须至少已被重新禁用");
                Assert(File.Exists(path), "CZ-45 末步签盘失败伴随撤回失败时必须保留恢复清单");
                var saved = store.LoadAndVerify(path);
                Assert(saved.LifecycleState == WorkspaceLifecycleState.CleanupIncomplete && saved.ResidualNotes is { Length: >= 1 },
                    "CZ-45 末步组合故障清单必须处于 CleanupIncomplete 并含残留记录");
            }
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== 2. CZ-03: Tri-State Service Probe, WTS Query Failure & Post-Confirm Re-Check ====================

    public static void TestCz03TriStateServiceUnknownSessionErrorAndPostConfirmDrift()
    {
        var sandbox = CreateTempSandbox("r4-cz03");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;
            var store = new WorkspaceManifestStore(Path.Combine(sandbox, "manifests"));
            var stub = new CompoundFaultStub();
            var shared = Path.Combine(sandbox, "shared");
            _ = WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                new WorkspaceProvisionRequest("ws-cz03", "Lab", mainSid, "CZTriState", shared, []),
                "Abc12345!".ToCharArray(), store, stub, stub);
            var mPath = store.GetManifestPath("ws-cz03");
            var req = new WorkspaceCleanupRequest(mPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: true, PurgeAllWfpObjects: false);

            // 1) Service state Unknown -> ZERO writes!
            var rUnknown = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                req, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Unknown);
            Assert(!rUnknown.Succeeded && !rUnknown.AnyWriteOccurred && stub.AccountExists && stub.WfpBlocked,
                "CZ-03 策略服务状态 Unknown 时必须零写入中止");

            // 2) WTS session enumeration throws Win32Exception -> ZERO writes!
            stub.ThrowOnSessionQuery = true;
            var rSessErr = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                req, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
            Assert(!rSessErr.Succeeded && !rSessErr.AnyWriteOccurred && stub.AccountExists && stub.WfpBlocked,
                "CZ-03 WTS 会话枚举异常时必须零写入中止");
            stub.ThrowOnSessionQuery = false;

            // 3) State drift between pre-confirm Preflight (Stopped) and post-confirm Execute (Running) -> ZERO writes!
            var svcState = ServiceRunningProbeState.Stopped;
            var pre = WorkspaceLifecycleOrchestrator.PreflightCleanup(req, store, stub, probePolicyServiceState: () => svcState);
            Assert(pre.Passed, "确认前 Stopped 预检应通过");

            svcState = ServiceRunningProbeState.Running; // State changed while waiting for user to type YES!
            var post = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(req, store, stub, stub, probePolicyServiceState: () => svcState);
            Assert(!post.Succeeded && !post.AnyWriteOccurred && stub.AccountExists && stub.WfpBlocked,
                "CZ-03 确认后服务重新变为 Running 时必须二次取证拦截且零写入");
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== 3. CZ-04 / CZ-08 / CZ-15: Exact WFP Semantic Readback & Fingerprint Diff ====================

    public static void TestCz04Cz08Cz15ExactWfpSemanticVerification()
    {
        const string sid = "S-1-5-21-101-202-303-4010";
        const string wrongSid = "S-1-5-21-101-202-303-9999";
        var gwExe = System.Environment.ProcessPath!;

        WfpAuditSnapshot MakePersistentAudit(string[]? v4Conds, string[]? v6Conds) => new(
            QuerySucceeded: true, AccessDenied: false, QueryError: null,
            ProviderPresent: true, SubLayerPresent: true,
            TotalClaudeZoneFilters: 2, PersistentFilters: 2, DynamicFilters: 0, DisabledFilters: 0,
            Filters:
            [
                new WfpFilterSummary(1, Guid.NewGuid(), WfpPolicyEngine.PersistentBlockV4Name(sid), "ALE_AUTH_CONNECT_V4", "BLOCK", true, false, WfpPolicyEngine.WeightWorkPersistentBlock, 1, v4Conds),
                new WfpFilterSummary(2, Guid.NewGuid(), WfpPolicyEngine.PersistentBlockV6Name(sid), "ALE_AUTH_CONNECT_V6", "BLOCK", true, false, WfpPolicyEngine.WeightWorkPersistentBlock, 1, v6Conds)
            ]);

        // CZ-15: Missing conditions, generic SD(present) placeholder, or wrong SID MUST ALL return false!
        Assert(!MakePersistentAudit(null, null).HasActivePersistentDualStackBlockForSid(sid), "CZ-15 缺失 ConditionSummaries 严禁判为通过");
        Assert(!MakePersistentAudit(["ALE_USER_ID=SD(present)"], ["ALE_USER_ID=SD(present)"]).HasActivePersistentDualStackBlockForSid(sid),
            "CZ-15 泛化 SD(present) 占位符严禁判为精确 SID 匹配");
        Assert(!MakePersistentAudit([$"ALE_USER_ID={wrongSid}"], [$"ALE_USER_ID={sid}"]).HasActivePersistentDualStackBlockForSid(sid),
            "CZ-15 IPv4 规则 SID 不匹配时严禁判为通过");
        Assert(MakePersistentAudit([$"ALE_USER_ID={sid}"], [$"ALE_USER_ID={sid}"]).HasActivePersistentDualStackBlockForSid(sid),
            "CZ-15 双栈精确 SID 匹配时应通过");

        // CZ-08: BuildFilterFingerprints detects condition change even when TotalClaudeZoneFilters count is identical (2 == 2)!
        var fp1 = MakePersistentAudit([$"ALE_USER_ID={sid}"], [$"ALE_USER_ID={sid}"]).BuildFilterFingerprints();
        var fp2 = MakePersistentAudit([$"ALE_USER_ID={wrongSid}"], [$"ALE_USER_ID={sid}"]).BuildFilterFingerprints();
        Assert(!fp1.SequenceEqual(fp2, StringComparer.Ordinal), "CZ-08 规则总数相同但内容变化时指纹比对必须检出差异");

        // CZ-04 Stage 2 & Stage 3 exact semantic verifiers reject wrong AppId / wrong IP / wrong SID!
        var stage2Good = new WfpAuditSnapshot(true, false, null, true, true, 1, 0, 1, 0,
            [new WfpFilterSummary(20, Guid.NewGuid(), "hop", "ALE_AUTH_CONNECT_V4", "PERMIT", false, false, WfpPolicyEngine.WeightGatewayFirstHopPermit, 4,
                ["ALE_APP_ID=" + WfpPolicyEngine.ResolveGatewayAppId(gwExe), "IP_REMOTE_ADDRESS=45.77.88.99", "IP_REMOTE_PORT=1080", "IP_PROTOCOL=6"])]);
        Assert(WfpPolicyEngine.VerifyStage2SemanticFilters(stage2Good, [(20, "45.77.88.99")], 1080, gwExe), "Stage 2 精确条件应通过");
        Assert(!WfpPolicyEngine.VerifyStage2SemanticFilters(stage2Good, [(20, "1.2.3.4")], 1080, gwExe), "Stage 2 目标 IP 不匹配必须拒绝");
        Assert(!WfpPolicyEngine.VerifyStage2SemanticFilters(stage2Good, [(20, "45.77.88.99")], 1080, @"D:\Other.exe"), "Stage 2 应用标识不匹配必须拒绝");

        var stage3Good = new WfpAuditSnapshot(true, false, null, true, true, 1, 0, 1, 0,
            [new WfpFilterSummary(30, Guid.NewGuid(), "work", "ALE_AUTH_CONNECT_V4", "PERMIT", false, false, WfpPolicyEngine.WeightWorkGatewayPortPermit, 4,
                [$"ALE_USER_ID={sid}", "IP_REMOTE_ADDRESS=127.0.0.1", "IP_REMOTE_PORT=18443", "IP_PROTOCOL=6"])]);
        Assert(WfpPolicyEngine.VerifyStage3SemanticFilter(stage3Good, 30, sid, 18443), "Stage 3 精确 SID/地址/端口/协议/权重应通过");
        Assert(!WfpPolicyEngine.VerifyStage3SemanticFilter(stage3Good, 30, wrongSid, 18443), "Stage 3 错误 SID 必须拒绝");
    }

    // ==================== 4. CZ-12 & CZ-46: Post-Revoke Verification + Honest VM Virtual-NIC Classification ====================

    public static void TestCz12PostRevokeVerificationAndCz46VirtualNicIntegrity()
    {
        // CZ-12: Verify post-revocation retry & residual reporting in EmergencyTripAndRevokeAsync
        var sandbox = CreateTempSandbox("r4-cz12");
        try
        {
            var vault = new DpapiSecretVault(Path.Combine(sandbox, "secrets"));
            var flakyWfp = new FlakyRevokeWfpController { FailFirstRevoke = true };
            using var orch = new ManagedRouteOrchestrator(Path.Combine(sandbox, "gw.exe"), vault, wfp: flakyWfp);
            _ = orch.EmergencyTripAndRevokeAsync("test_retry").GetAwaiter().GetResult();
            Assert(!flakyWfp.HasActiveDynamicSession && flakyWfp.RevokeAttempts == 2,
                $"CZ-12 首次撤销抛异常时后置核验应触发二次补撤，实际 attempts={flakyWfp.RevokeAttempts}");

            var stuckWfp = new FlakyRevokeWfpController { PermanentlyStuckActive = true };
            using var orchStuck = new ManagedRouteOrchestrator(Path.Combine(sandbox, "gw.exe"), vault, wfp: stuckWfp);
            _ = orchStuck.EmergencyTripAndRevokeAsync("test_stuck").GetAwaiter().GetResult();
            var live = orchStuck.GetLiveState();
            Assert(live.LastTripReason is not null && live.LastTripReason.Contains("revoke_residual"),
                $"CZ-12 撤权后置核验发现 WFP 仍活跃时必须显式记录 revoke_residual，实际：{live.LastTripReason}");
        }
        finally { DeleteQuiet(sandbox); }

        // CZ-46: NEVER weaken HostNetworkInspector virtual-adapter classification to fake VM passes!
        Assert(HostNetworkInspector.IsVirtualAdapter("Ethernet", "Microsoft Hyper-V Network Adapter", NetworkInterfaceType.Ethernet),
            "CZ-46 不得通过削弱 Hyper-V 虚拟网卡识别来伪造通过");
        Assert(HostNetworkInspector.IsVirtualAdapter("Ethernet0", "VMware Virtual Ethernet Adapter", NetworkInterfaceType.Ethernet),
            "CZ-46 不得通过削弱 VMware 虚拟网卡识别来伪造通过");
        Assert(!HostNetworkInspector.IsVirtualAdapter("Ethernet", "Intel(R) Ethernet Controller I225-V", NetworkInterfaceType.Ethernet),
            "物理 Intel 网卡必须识别为非虚拟网卡");
    }

    // ==================== Helpers & Stubs ====================

    private static string CreateTempSandbox(string prefix)
    {
        var root = Path.GetPathRoot(AppContext.BaseDirectory) ?? @"D:\";
        var path = Path.Combine(root, $"CZR4Test-{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void DeleteQuiet(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); } catch { }
    }

    private sealed class CompoundFaultStub : ILocalAccountBackend, IWorkspaceProtectionBackend
    {
        public bool AccountExists;
        public bool AccountDisabled;
        public bool VerifyWfp = true;
        public bool FailDelete;
        public bool FailAclReturnFalse;
        public bool ThrowOnSessionQuery;
        public bool WfpBlocked;
        public bool SharedChangeRetained;
        public string Sid = "S-1-5-21-101-202-303-4099";
        public List<string> Trace { get; } = [];

        public LocalAccountInfo InspectAccount(string u) => new(u, Sid, AccountExists, AccountDisabled, false, true);
        public void CreateDisabledStandardUser(string u, char[] p, string c) { AccountExists = AccountDisabled = true; Trace.Add("create"); }
        public SecurityIdentifier ResolveLocalUserSid(string u) => new(Sid);
        public void EnsureMemberOfBuiltinUsers(SecurityIdentifier s) { }
        public void SetAccountDisabled(string u, bool d) { AccountDisabled = d; Trace.Add(d ? "disable" : "enable"); }
        public void DeleteLocalUserRaw(string u)
        {
            Trace.Add("delete");
            if (FailDelete) throw new IOException("simulated delete failure");
            AccountExists = false;
        }
        public IReadOnlyList<ActiveWindowsSessionInfo> GetActiveSessionsForUser(string u)
        {
            if (ThrowOnSessionQuery) throw new Win32Exception(5, "simulated WTS query failure");
            return [];
        }
        public AclRollbackEntry CapturePreChangeJournal(string p, string k, SecurityIdentifier s) =>
            new(p, k, Directory.Exists(p), "D:(A;ID;FA;;;SY)", s.Value, DateTimeOffset.UtcNow);
        public void ApplyUniqueSharedFolder(string p, SecurityIdentifier a, SecurityIdentifier b, bool allow) { Directory.CreateDirectory(p); SharedChangeRetained = true; }
        public bool VerifyUniqueSharedFolder(string p, SecurityIdentifier a, SecurityIdentifier b) => true;
        public void ApplyWorkSidDeny(string p, SecurityIdentifier s) { }
        public bool RestoreAclJournalEntry(AclRollbackEntry e, SecurityIdentifier s)
        {
            Trace.Add("aclUndo");
            if (FailAclReturnFalse) return false;
            SharedChangeRetained = false;
            return true;
        }
        public void DeleteSharedFolderVerified(string p) { Trace.Add("sharedUndo"); SharedChangeRetained = false; }
        public (ulong V4Id, ulong V6Id) InstallPersistentWfpBlock(SecurityIdentifier s) { WfpBlocked = true; return (1, 2); }
        public bool VerifyPersistentWfpBlock(SecurityIdentifier s, ulong a, ulong b) => VerifyWfp;
        public int RemovePersistentWfpBlock(SecurityIdentifier s) { Trace.Add("wfpUndo"); WfpBlocked = false; return 2; }
        public WfpCleanupResult CleanupAllWfpObjects()
        {
            WfpBlocked = false;
            Trace.Add("purge");
            return new(2, true, true, new(true, false, null, false, false, 0, 0, 0, 0, []), null);
        }
        public bool? InspectPersistentWfpPresent(SecurityIdentifier workSid) => WfpBlocked;
    }

    private sealed class RealAclMockWfpBackend(RealWorkspaceProtectionBackend inner) : IWorkspaceProtectionBackend
    {
        private bool _wfp;
        public AclRollbackEntry CapturePreChangeJournal(string p, string k, SecurityIdentifier s) => inner.CapturePreChangeJournal(p, k, s);
        public void ApplyUniqueSharedFolder(string p, SecurityIdentifier a, SecurityIdentifier b, bool allow) => inner.ApplyUniqueSharedFolder(p, a, b, allow);
        public bool VerifyUniqueSharedFolder(string p, SecurityIdentifier a, SecurityIdentifier b) => inner.VerifyUniqueSharedFolder(p, a, b);
        public void ApplyWorkSidDeny(string p, SecurityIdentifier s) => inner.ApplyWorkSidDeny(p, s);
        public bool RestoreAclJournalEntry(AclRollbackEntry e, SecurityIdentifier s) => inner.RestoreAclJournalEntry(e, s);
        public void DeleteSharedFolderVerified(string p) => inner.DeleteSharedFolderVerified(p);
        public (ulong V4Id, ulong V6Id) InstallPersistentWfpBlock(SecurityIdentifier s) { _wfp = true; return (11, 12); }
        public bool VerifyPersistentWfpBlock(SecurityIdentifier s, ulong a, ulong b) => _wfp;
        public int RemovePersistentWfpBlock(SecurityIdentifier s) { _wfp = false; return 2; }
        public WfpCleanupResult CleanupAllWfpObjects() { _wfp = false; return new(2, true, true, new(true, false, null, false, false, 0, 0, 0, 0, []), null); }
        public bool? InspectPersistentWfpPresent(SecurityIdentifier workSid) => _wfp;
        public bool? InspectAclEntryRestored(AclRollbackEntry entry, SecurityIdentifier workSid) => inner.InspectAclEntryRestored(entry, workSid);
    }

    private sealed class FlakyRevokeWfpController : IWfpDynamicController
    {
        public bool FailFirstRevoke { get; set; }
        public bool PermanentlyStuckActive { get; set; }
        public int RevokeAttempts { get; private set; }
        public bool HasActiveDynamicSession { get; private set; } = true;
        public int BeginConfinementSession(SecurityIdentifier w, ushort p, string g, string[] d) => 0;
        public int AuthorizePinnedFirstHops(string g, string[] h, ushort p) => 0;
        public ulong GrantWorkAccountBusinessAccess(SecurityIdentifier w, ushort[]? c = null) => 0;
        public void RevokeDynamicGrants()
        {
            RevokeAttempts++;
            if (PermanentlyStuckActive) return;
            if (FailFirstRevoke && RevokeAttempts == 1) throw new InvalidOperationException("模拟首次撤权失败");
            HasActiveDynamicSession = false;
        }
        public WfpAuditSnapshot InspectWfpReadOnly() => new(true, false, null, false, false, 0, 0, 0, 0, []);
        public void Dispose() { }
    }
}
