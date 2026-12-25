using System.ComponentModel;
using System.Security.Principal;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Tests;

/// <summary>
/// R5 Phase-1A Admission Blocker Regression Suite (Items A, B, C, D from Round 4 Independent Verification).
/// Zero host mutations: uses isolated temp directories and deterministic fault-injection doubles
/// (plus one read-only WTS smoke query against a nonexistent username).
/// </summary>
internal static class R5AdmissionTests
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

    // ==================== 1. Item A (CZ-45): Early Group Failure + SID-Unconfirmed Failure ====================

    public static void TestItemAEarlyGroupAndSidFailureRecovery()
    {
        var sandbox = CreateTempSandbox("r5-itemA");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;

            // --- Subcase A1: EnsureMemberOfBuiltinUsers throws + rollback DeleteLocalUserRaw throws ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "store-group"));
                var stub = new R5LifecycleStub { FailEnsureGroup = true, FailDelete = true };
                var shared = Path.Combine(sandbox, "shared-group");
                var req = new WorkspaceProvisionRequest("ws-r5-group", "Lab", mainSid, "CZGroupDel", shared, []);
                var manifestPath = store.GetManifestPath("ws-r5-group");

                AssertThrows<InvalidOperationException>(() =>
                    WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub),
                    "groupDelete 必须抛出主失败异常");

                Assert(stub.AccountExists && stub.AccountDisabled, "groupDelete 删户回滚失败后禁用态账户仍残留");
                Assert(File.Exists(manifestPath), "R5 Item A: groupDelete 失败后必须保留恢复清单");

                var saved = store.LoadAndVerify(manifestPath);
                Assert(saved.LifecycleState == WorkspaceLifecycleState.CleanupIncomplete,
                    $"预期 CleanupIncomplete，实际 {saved.LifecycleState}");
                Assert(saved.WorkSid == stub.Sid,
                    $"R5 Item A: 必须在 EnsureMemberOfBuiltinUsers 之前落盘 WorkSid（预期 {stub.Sid}，实际 '{saved.WorkSid}'）");
                Assert(saved.AccountCreatedByClaudeZone,
                    "R5 Item A: 必须在 EnsureMemberOfBuiltinUsers 之前落盘 AccountCreatedByClaudeZone=true");
                Assert(saved.IncompleteOrigin == RecoveryOrigin.ProvisionRollback,
                    $"R5 Item A: 必须标记 IncompleteOrigin=ProvisionRollback，实际 {saved.IncompleteOrigin}");
                Assert(saved.WfpRemoved, "未写入 WFP 时应标记 WfpRemoved=true 以便续跑跳过 WFP");

                // Clear faults -> idempotent retry succeeds and ONLY executes delete!
                stub.FailEnsureGroup = false;
                stub.FailDelete = false;
                stub.Trace.Clear();

                var retry = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    new WorkspaceCleanupRequest(manifestPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                    store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);

                Assert(retry.Succeeded && retry.AnyWriteOccurred && !stub.AccountExists && !File.Exists(manifestPath),
                    $"R5 Item A: groupDelete 续跑必须成功删除残余账户并清理清单：{string.Join(";", retry.ResidualWarnings)}");
                Assert(stub.Trace.Contains("delete") && !stub.Trace.Contains("wfpUndo") && !stub.Trace.Contains("aclUndo"),
                    $"R5 Item A: groupDelete 续跑只应补删户，实际轨迹：{string.Join(",", stub.Trace)}");
            }

            // --- Subcase A2: ResolveLocalUserSid throws + rollback DeleteLocalUserRaw throws (unconfirmed SID) ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "store-nosid"));
                var stub = new R5LifecycleStub { FailResolveSid = true, FailDelete = true };
                var shared = Path.Combine(sandbox, "shared-nosid");
                var req = new WorkspaceProvisionRequest("ws-r5-nosid", "Lab", mainSid, "CZNoSidDel", shared, []);
                var manifestPath = store.GetManifestPath("ws-r5-nosid");

                AssertThrows<InvalidOperationException>(() =>
                    WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub),
                    "resolveSidFail 必须抛出主失败异常");

                Assert(stub.AccountExists && stub.AccountDisabled, "resolveSidFail 后禁用账户仍存在");
                Assert(File.Exists(manifestPath), "resolveSidFail 后必须保留清单以便审计");

                var saved = store.LoadAndVerify(manifestPath);
                Assert(saved.LifecycleState == WorkspaceLifecycleState.CleanupIncomplete, "应保留为 CleanupIncomplete");
                Assert(string.IsNullOrWhiteSpace(saved.WorkSid) && !saved.AccountCreatedByClaudeZone,
                    "R5 Item A: SID 未核实前严禁臆测写入 WorkSid 或 AccountCreatedByClaudeZone");
                Assert(saved.ResidualNotes is { Length: >= 1 } &&
                       saved.ResidualNotes.Any(n => n.Contains("无法自动核实账户归属", StringComparison.Ordinal) && n.Contains("快照", StringComparison.Ordinal)),
                    $"R5 Item A: 必须明确记录需人工核对或快照恢复，实际：{string.Join(" | ", saved.ResidualNotes ?? [])}");

                // Even after clearing faults, Preflight & Cleanup MUST still refuse because WorkSid is unconfirmed!
                stub.FailResolveSid = false;
                stub.FailDelete = false;
                stub.Trace.Clear();

                var blocked = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    new WorkspaceCleanupRequest(manifestPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                    store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);

                Assert(!blocked.Succeeded && !blocked.AnyWriteOccurred && stub.Trace.Count == 0 && stub.AccountExists,
                    "R5 Item A: SID 未确认的清单严禁按用户名猜测删除，必须零写入拒绝！");
            }
        }
        finally
        {
            TryDeleteDir(sandbox);
        }
    }

    // ==================== 2. Item B (CZ-03): WTS Per-Session Username Query Fail-Closed ====================

    public static void TestItemBWtsPerSessionQueryFailClosed()
    {
        var sandbox = CreateTempSandbox("r5-itemB");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;

            // --- Subcase B1: Clean empty Session 0 + other user Session 1 + Listen Session 65536 ---
            var cleanReader = new FakeWtsSessionReader(
                sessions: [new WtsRawSessionEntry(0, 4), new WtsRawSessionEntry(1, 0), new WtsRawSessionEntry(65536, 6)],
                userLookup: id => id switch
                {
                    0 => new WtsStringQueryResult(true, "", 0),
                    1 => new WtsStringQueryResult(true, "MainUser", 0),
                    _ => new WtsStringQueryResult(false, "", 87) // Listen session should not be queried!
                });

            var cleanSessions = WindowsAccountManager.GetActiveSessionsForUser("CZWorkP1", cleanReader);
            Assert(cleanSessions.Count == 0, "合法空会话(Session 0) + 其他用户 + Listen 监听端口应返回空活跃列表");

            // --- Subcase B2: Candidate occupancy session fails WTSQuerySessionInformationW -> MUST throw Win32Exception ---
            var failingReader = new FakeWtsSessionReader(
                sessions: [new WtsRawSessionEntry(0, 4), new WtsRawSessionEntry(2, 0)],
                userLookup: id => id switch
                {
                    0 => new WtsStringQueryResult(true, "", 0),
                    2 => new WtsStringQueryResult(false, "", 5), // ERROR_ACCESS_DENIED
                    _ => new WtsStringQueryResult(true, "", 0)
                });

            Win32Exception? wtsEx = null;
            try
            {
                _ = WindowsAccountManager.GetActiveSessionsForUser("CZWorkP1", failingReader);
            }
            catch (Win32Exception ex)
            {
                wtsEx = ex;
            }
            Assert(wtsEx is not null && wtsEx.NativeErrorCode == 5,
                "R5 Item B: 候选会话用户名查询失败时必须抛出 Win32Exception(5)，严禁回退为空字符串！");
            Assert(!wtsEx!.Message.Contains("CZWorkP1", StringComparison.OrdinalIgnoreCase),
                "R5 Item B: WTS 会话查询异常信息不得包含目标用户名等敏感信息");

            // --- Subcase B3: Adapter-layer integration into PreflightCleanup & post-confirm ExecuteCleanupTransactional ---
            var store = new WorkspaceManifestStore(Path.Combine(sandbox, "store-wts"));
            var activeReader = cleanReader;
            var stub = new R5LifecycleStub
            {
                SessionReaderOverride = () => activeReader
            };
            var shared = Path.Combine(sandbox, "shared-wts");
            var req = new WorkspaceProvisionRequest("ws-r5-wts", "Lab", mainSid, "CZWorkWts", shared, []);
            WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub);
            var manifestPath = store.GetManifestPath("ws-r5-wts");
            var cleanReq = new WorkspaceCleanupRequest(manifestPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false);

            // Pre-confirm fails closed when candidate session user query fails
            activeReader = failingReader;
            stub.Trace.Clear();
            var preFail = WorkspaceLifecycleOrchestrator.PreflightCleanup(
                cleanReq, store, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
            Assert(!preFail.Passed && preFail.BlockingReasons.Any(r => r.Contains("SessionId=2") && r.Contains("Win32=5")),
                $"R5 Item B: 确认前预检必须拦截 WTS 会话查询失败：{string.Join(";", preFail.BlockingReasons)}");

            // Post-confirm drift: pre-confirm passes cleanly, then before ExecuteCleanupTransactional a session query fails -> ZERO WRITES!
            activeReader = cleanReader;
            var preOk = WorkspaceLifecycleOrchestrator.PreflightCleanup(
                cleanReq, store, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
            Assert(preOk.Passed, "漂移前预检应通过");

            activeReader = failingReader;
            stub.Trace.Clear();
            var postDrift = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                cleanReq, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
            Assert(!postDrift.Succeeded && !postDrift.AnyWriteOccurred && stub.Trace.Count == 0 && stub.AccountExists && File.Exists(manifestPath),
                "R5 Item B: 确认后 WTS 单会话用户名查询失败必须零写入中止！");

            // --- Subcase B4: Target user found in Disconnected session even when domain query fails -> STILL blocks! ---
            activeReader = new FakeWtsSessionReader(
                sessions: [new WtsRawSessionEntry(3, 4)],
                userLookup: _ => new WtsStringQueryResult(true, "CZWorkWts", 0),
                domainLookup: _ => new WtsStringQueryResult(false, "", 5));
            stub.Trace.Clear();
            var activeBlocked = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                cleanReq, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
            Assert(!activeBlocked.Succeeded && !activeBlocked.AnyWriteOccurred &&
                   activeBlocked.ResidualWarnings.Any(r => r.Contains("Session=3")),
                "R5 Item B: 已命中目标用户的 Disconnected 会话即便域名查询失败也必须阻断删户");

            // --- Subcase B5: Real read-only Win32WtsSessionReader smoke test on live Windows ---
            var liveRes = WindowsAccountManager.GetActiveSessionsForUser("__CZ_NonExistent_Probe__");
            Assert(liveRes.Count == 0, "实机只读 WTS 冒烟查询不存在用户应干净返回空列表，不可对合法 Session 0 误报失败");
        }
        finally
        {
            TryDeleteDir(sandbox);
        }
    }

    // ==================== 3. Item D (CZ-03/CZ-45): Normal Uninstall Retry Preserves Retained Shared Folder ====================

    public static void TestItemDDeleteRetryPreservesUserSharedFolder()
    {
        var sandbox = CreateTempSandbox("r5-itemD");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;

            // --- Subcase D1: Newly-created EMPTY shared folder + normal uninstall DeleteSharedFolder=false + deleteRetry ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "store-empty"));
                var sharedEmpty = Path.Combine(sandbox, "shared-empty-retained");
                var stub = new R5LifecycleStub { CreateRealSharedDirOnDisk = true };
                var req = new WorkspaceProvisionRequest("ws-r5-empty", "Lab", mainSid, "CZRetainEmpty", sharedEmpty, []);
                WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub);
                Assert(Directory.Exists(sharedEmpty), "建区后新建空共享目录应存在");

                var manifestPath = store.GetManifestPath("ws-r5-empty");
                var cleanReq = new WorkspaceCleanupRequest(manifestPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false);

                // Try #1: DeleteLocalUserRaw throws -> CleanupIncomplete with IncompleteOrigin=CleanupOperation, PendingDeleteSharedFolder=false
                stub.FailDelete = true;
                var try1 = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    cleanReq, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(!try1.Succeeded && stub.AccountExists && Directory.Exists(sharedEmpty), "首次卸载删户失败应保留账户、保护与目录");

                var mid = store.LoadAndVerify(manifestPath);
                Assert(mid.LifecycleState == WorkspaceLifecycleState.CleanupIncomplete, "应转入 CleanupIncomplete");
                Assert(mid.IncompleteOrigin == RecoveryOrigin.CleanupOperation,
                    $"R5 Item D: 正常卸载失败必须记录 IncompleteOrigin=CleanupOperation，实际 {mid.IncompleteOrigin}");
                Assert(mid.PendingDeleteSharedFolder == false,
                    $"R5 Item D: 正常卸载失败必须记录 PendingDeleteSharedFolder=false，实际 {mid.PendingDeleteSharedFolder}");

                // Try #2: clear delete fault -> retry succeeds AND preserves newly-created EMPTY shared folder!
                stub.FailDelete = false;
                stub.Trace.Clear();
                var try2 = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    cleanReq, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(try2.Succeeded && !stub.AccountExists && !File.Exists(manifestPath),
                    $"R5 Item D: 续跑卸载应成功清理账户与清单：{string.Join(";", try2.ResidualWarnings)}");
                Assert(Directory.Exists(sharedEmpty),
                    "R5 Item D: 正常卸载续跑（DeleteSharedFolder=false）绝不可误删用户要求保留的新建空共享目录！");
                Assert(!stub.Trace.Contains("aclUndo:SharedFolder"),
                    $"R5 Item D: 续跑不得对保留的新建共享目录调用 RestoreAclJournalEntry，实际轨迹：{string.Join(",", stub.Trace)}");
                Assert(try2.CompletedSteps.Any(s => s.StartsWith("SharedFolderRetainedByUser:", StringComparison.Ordinal)),
                    "R5 Item D: 应明确记录 SharedFolderRetainedByUser");
            }

            // --- Subcase D2: Newly-created NON-EMPTY shared folder (contains user-doc.txt) + deleteRetry ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "store-files"));
                var sharedWithFile = Path.Combine(sandbox, "shared-with-files");
                var stub = new R5LifecycleStub { CreateRealSharedDirOnDisk = true };
                var req = new WorkspaceProvisionRequest("ws-r5-files", "Lab", mainSid, "CZRetainFiles", sharedWithFile, []);
                WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub);

                var docPath = Path.Combine(sharedWithFile, "user-doc.txt");
                File.WriteAllText(docPath, "important-user-data");

                var manifestPath = store.GetManifestPath("ws-r5-files");
                var cleanReq = new WorkspaceCleanupRequest(manifestPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false);

                stub.FailDelete = true;
                var try1 = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    cleanReq, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(!try1.Succeeded, "首次卸载删户失败应返回 false");

                stub.FailDelete = false;
                stub.Trace.Clear();
                var try2 = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    cleanReq, store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(try2.Succeeded && !stub.AccountExists && !File.Exists(manifestPath),
                    $"R5 Item D: 含文件目录续跑卸载应成功完成：{string.Join(";", try2.ResidualWarnings)}");
                Assert(Directory.Exists(sharedWithFile) && File.Exists(docPath) && File.ReadAllText(docPath) == "important-user-data",
                    "R5 Item D: 续跑卸载必须完整保留新建共享目录及其中的用户文件！");
            }

            // --- Subcase D3: Contrast check — ProvisionRollback incomplete recovery STILL undoes abandoned empty folder ---
            {
                var store = new WorkspaceManifestStore(Path.Combine(sandbox, "store-provrb"));
                var sharedProv = Path.Combine(sandbox, "shared-prov-abandoned");
                var stub = new R5LifecycleStub
                {
                    CreateRealSharedDirOnDisk = true,
                    VerifyWfp = false,
                    FailAclReturnFalse = true
                };
                var req = new WorkspaceProvisionRequest("ws-r5-provrb", "Lab", mainSid, "CZProvRb", sharedProv, []);
                var manifestPath = store.GetManifestPath("ws-r5-provrb");

                AssertThrows<InvalidOperationException>(() =>
                    WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), store, stub, stub),
                    "建区失败且 ACL 回滚失败应抛出异常");
                Assert(Directory.Exists(sharedProv), "建区 ACL 回滚失败时新建空目录暂存");

                var mid = store.LoadAndVerify(manifestPath);
                Assert(mid.IncompleteOrigin == RecoveryOrigin.ProvisionRollback, "建区失败残留必须标记 ProvisionRollback");

                stub.FailAclReturnFalse = false;
                stub.Trace.Clear();
                var retry = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                    new WorkspaceCleanupRequest(manifestPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                    store, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);
                Assert(retry.Succeeded && !Directory.Exists(sharedProv) && !File.Exists(manifestPath),
                    "建区回滚续跑（ProvisionRollback）仍应撤回未完成建区所建的空目录并零残留收尾！");
                Assert(stub.Trace.Contains("aclUndo:SharedFolder"), "ProvisionRollback 续跑必须调用 SharedFolder Undo");
            }
        }
        finally
        {
            TryDeleteDir(sandbox);
        }
    }

    // ==================== 4. Item C (CZ-38): Emergency Recovery Runbook Synthetic Drill ====================

    public static void TestItemCEmergencyRunbookArchiveAndOriginalStoreDrill()
    {
        var sandbox = CreateTempSandbox("r5-itemC");
        try
        {
            var mainSid = WindowsIdentity.GetCurrent().User!.Value;
            var origStoreDir = Path.Combine(sandbox, "protected-programdata");
            var archiveDir = Path.Combine(sandbox, "incident-archive-readonly");
            Directory.CreateDirectory(archiveDir);

            var origStore = new WorkspaceManifestStore(origStoreDir);
            var stub = new R5LifecycleStub { VerifyWfp = false, FailDelete = true };
            var shared = Path.Combine(sandbox, "shared-drill");
            var req = new WorkspaceProvisionRequest("ws-r5-drill", "Lab", mainSid, "CZDrillAcct", shared, []);
            var origManifestPath = origStore.GetManifestPath("ws-r5-drill");

            // 1) Simulate interrupted provisioning leaving CleanupIncomplete in protected store
            AssertThrows<InvalidOperationException>(() =>
                WorkspaceLifecycleOrchestrator.ProvisionTransactional(req, "Abc12345!".ToCharArray(), origStore, stub, stub),
                "演练注入建区+删户复合故障");
            Assert(File.Exists(origManifestPath), "原受保护目录必须保留 CleanupIncomplete 清单");
            Assert(File.Exists(Path.Combine(origStoreDir, "manifest-integrity.dpapi")), "原受保护目录必须包含 HMAC 密钥");

            // 2) Emergency runbook Step 1: Copy ONLY manifest JSON to archiveDir (NEVER copy manifest-integrity.dpapi!)
            var archiveCopyPath = Path.Combine(archiveDir, Path.GetFileName(origManifestPath));
            File.Copy(origManifestPath, archiveCopyPath, overwrite: true);
            var archiveOriginalBytes = File.ReadAllBytes(archiveCopyPath);
            Assert(!File.Exists(Path.Combine(archiveDir, "manifest-integrity.dpapi")),
                "归档目录不得复制 manifest-integrity.dpapi 密钥文件");

            // 3) Verify passing archiveCopyPath directly fails HMAC verification (proving why runbook forbids resuming from archive!)
            var archiveStore = new WorkspaceManifestStore(archiveDir);
            AssertThrows<InvalidOperationException>(() =>
                archiveStore.LoadAndVerify(archiveCopyPath),
                "归档目录无密钥时直接验签必须拒绝");

            // 4) Emergency runbook Step 2: Resume strictly from ORIGINAL protected store path!
            stub.FailDelete = false;
            var origVerified = origStore.LoadAndVerify(origManifestPath);
            Assert(origVerified.LifecycleState == WorkspaceLifecycleState.CleanupIncomplete &&
                   origVerified.WorkSid == stub.Sid &&
                   origVerified.AccountCreatedByClaudeZone,
                "原受保护目录清单必须能正常验签且包含已确认的 WorkSid");

            var resume = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
                new WorkspaceCleanupRequest(origManifestPath, AccountCleanupDisposition.DeleteAccount, DeleteSharedFolder: false, PurgeAllWfpObjects: false),
                origStore, stub, stub, probePolicyServiceState: () => ServiceRunningProbeState.Stopped);

            Assert(resume.Succeeded && !stub.AccountExists && !File.Exists(origManifestPath),
                $"R5 Item C 应急演练：基于原受保护清单续跑必须成功收尾：{string.Join(";", resume.ResidualWarnings)}");

            // 5) Verify read-only archive copy remains 100% intact for post-mortem audit!
            Assert(File.Exists(archiveCopyPath) && File.ReadAllBytes(archiveCopyPath).SequenceEqual(archiveOriginalBytes),
                "R5 Item C 应急演练：只读归档副本在原清单续跑完成后必须保持完好无损！");
        }
        finally
        {
            TryDeleteDir(sandbox);
        }
    }

    // ==================== Test Doubles & Helpers ====================

    private sealed class FakeWtsSessionReader(
        IReadOnlyList<WtsRawSessionEntry> sessions,
        Func<uint, WtsStringQueryResult> userLookup,
        Func<uint, WtsStringQueryResult>? domainLookup = null) : IWtsSessionReader
    {
        public IReadOnlyList<WtsRawSessionEntry> EnumerateSessions() => sessions;
        public WtsStringQueryResult QuerySessionUserName(uint sessionId) => userLookup(sessionId);
        public WtsStringQueryResult QuerySessionDomainName(uint sessionId) =>
            domainLookup is not null ? domainLookup(sessionId) : new WtsStringQueryResult(true, "LAB", 0);
    }

    private sealed class R5LifecycleStub : ILocalAccountBackend, IWorkspaceProtectionBackend
    {
        public string Sid { get; } = "S-1-5-21-100000000-200000000-300000000-5099";
        public bool FailResolveSid { get; set; }
        public bool FailEnsureGroup { get; set; }
        public bool VerifyWfp { get; set; } = true;
        public bool FailDelete { get; set; }
        public bool FailAclReturnFalse { get; set; }
        public bool CreateRealSharedDirOnDisk { get; set; }
        public Func<IWtsSessionReader>? SessionReaderOverride { get; set; }

        public bool AccountExists { get; private set; }
        public bool AccountDisabled { get; private set; }
        public bool WfpInstalled { get; private set; }
        public List<string> Trace { get; } = [];

        public LocalAccountInfo InspectAccount(string username) =>
            AccountExists
                ? new LocalAccountInfo(username, Sid, true, AccountDisabled, false, true)
                : new LocalAccountInfo(username, "", false, false, false, false);

        public void CreateDisabledStandardUser(string username, char[] passwordChars, string comment)
        {
            Trace.Add("create");
            AccountExists = true;
            AccountDisabled = true;
        }

        public SecurityIdentifier ResolveLocalUserSid(string username)
        {
            Trace.Add("resolveSid");
            if (FailResolveSid) throw new InvalidOperationException("injected resolveSid failure");
            return new SecurityIdentifier(Sid);
        }

        public void EnsureMemberOfBuiltinUsers(SecurityIdentifier userSid)
        {
            Trace.Add("ensureGroup");
            if (FailEnsureGroup) throw new InvalidOperationException("injected ensureGroup failure");
        }

        public void SetAccountDisabled(string username, bool disabled)
        {
            Trace.Add(disabled ? "disable" : "enable");
            AccountDisabled = disabled;
        }

        public void DeleteLocalUserRaw(string username)
        {
            Trace.Add("delete");
            if (FailDelete) throw new InvalidOperationException("injected delete failure");
            AccountExists = false;
        }

        public IReadOnlyList<ActiveWindowsSessionInfo> GetActiveSessionsForUser(string username) =>
            SessionReaderOverride is not null
                ? WindowsAccountManager.GetActiveSessionsForUser(username, SessionReaderOverride())
                : [];

        public AclRollbackEntry CapturePreChangeJournal(string path, string kind, SecurityIdentifier workSid)
        {
            var existed = Directory.Exists(path);
            return new AclRollbackEntry(path, kind, existed, existed ? "D:(A;;FA;;;SY)" : null, workSid.Value, DateTimeOffset.UtcNow);
        }

        public void ApplyUniqueSharedFolder(string sharedPath, SecurityIdentifier mainSid, SecurityIdentifier workSid, bool allowPreExistingEmpty)
        {
            Trace.Add("applyShared");
            if (CreateRealSharedDirOnDisk) Directory.CreateDirectory(sharedPath);
        }

        public void ApplyWorkSidDeny(string targetPath, SecurityIdentifier workSid) => Trace.Add("applyDeny");
        public bool VerifyUniqueSharedFolder(string sharedPath, SecurityIdentifier mainSid, SecurityIdentifier workSid) => true;

        public (ulong V4Id, ulong V6Id) InstallPersistentWfpBlock(SecurityIdentifier workSid)
        {
            Trace.Add("installWfp");
            WfpInstalled = true;
            return (11UL, 22UL);
        }

        public bool VerifyPersistentWfpBlock(SecurityIdentifier workSid, ulong v4Id, ulong v6Id) => VerifyWfp;

        public int RemovePersistentWfpBlock(SecurityIdentifier workSid)
        {
            Trace.Add("wfpUndo");
            WfpInstalled = false;
            return 2;
        }

        public WfpCleanupResult CleanupAllWfpObjects()
        {
            Trace.Add("wfpPurgeAll");
            WfpInstalled = false;
            return new WfpCleanupResult(2, true, true, new WfpAuditSnapshot(true, false, null, false, false, 0, 0, 0, 0, []), null);
        }

        public bool RestoreAclJournalEntry(AclRollbackEntry entry, SecurityIdentifier workSid)
        {
            Trace.Add($"aclUndo:{entry.Kind}");
            if (FailAclReturnFalse) return false;
            if (string.Equals(entry.Kind, "SharedFolder", StringComparison.OrdinalIgnoreCase) && !entry.ExistedBefore)
            {
                if (CreateRealSharedDirOnDisk && Directory.Exists(entry.Path))
                {
                    if (Directory.EnumerateFileSystemEntries(entry.Path).Any())
                        return false;
                    Directory.Delete(entry.Path, recursive: false);
                }
            }
            return true;
        }

        public void DeleteSharedFolderVerified(string sharedPath)
        {
            Trace.Add("deleteShared");
            if (Directory.Exists(sharedPath)) Directory.Delete(sharedPath, recursive: true);
        }

        public bool? InspectPersistentWfpPresent(SecurityIdentifier workSid) => WfpInstalled;

        public bool? InspectAclEntryRestored(AclRollbackEntry entry, SecurityIdentifier workSid)
        {
            if (CreateRealSharedDirOnDisk && string.Equals(entry.Kind, "SharedFolder", StringComparison.OrdinalIgnoreCase) && !entry.ExistedBefore)
                return !Directory.Exists(entry.Path);
            return null;
        }
    }

    private static string CreateTempSandbox(string prefix)
    {
        var root = Path.GetPathRoot(AppContext.BaseDirectory) ?? @"D:\";
        var dir = Path.Combine(root, $"CZR5Test-{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDeleteDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
    }
}
