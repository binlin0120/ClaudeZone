using System.Security.AccessControl;
using System.Security.Principal;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Core.Accounts;

public enum AccountCleanupDisposition
{
    KeepProtected,      // Do NOT remove WFP/ACL protection if keeping an active account!
    DisableOnly,        // Disable account, keep WFP/ACL protection intact!
    UnprotectAndKeep,   // Explicitly remove WFP/ACL protection while keeping the Windows user!
    DeleteAccount       // Full verified deletion (requires CreatedByClaudeZone, live SID match, non-admin, 0 active WTS sessions)
}

public enum ServiceRunningProbeState
{
    Stopped,            // Confirmed stopped (no service process AND pipe confirmed absent)
    Running,            // Confirmed running / pipe active
    Unknown             // Could not determine reliably -> MUST abort cleanup with ZERO writes (CZ-03)!
}

public sealed record WorkspaceProvisionRequest(
    string WorkspaceId,
    string MainUsername,
    string MainSid,
    string WorkUsername,
    string SharedFolderPath,
    string[] IsolationTargetPaths,
    bool AllowPreExistingEmptySharedDir = true,
    string? DesktopLauncherRoot = null);

public sealed record WorkspaceCleanupRequest(
    string ManifestPath,
    AccountCleanupDisposition AccountDisposition,
    bool DeleteSharedFolder,
    bool PurgeAllWfpObjects);

public sealed record WorkspaceCleanupPreflightResult(
    bool Passed,
    WorkspaceManifest? VerifiedManifest,
    string[] BlockingReasons);

public sealed record WorkspaceCleanupExecutionResult(
    bool Succeeded,
    bool AnyWriteOccurred,
    string[] CompletedSteps,
    string[] ResidualWarnings);

public interface IWorkspaceProtectionBackend
{
    AclRollbackEntry CapturePreChangeJournal(string path, string kind, SecurityIdentifier workSid);
    void ApplyUniqueSharedFolder(string sharedFolderPath, SecurityIdentifier mainSid, SecurityIdentifier workSid, bool allowExistingEmptyDir);
    bool VerifyUniqueSharedFolder(string sharedFolderPath, SecurityIdentifier mainSid, SecurityIdentifier workSid);
    void ApplyWorkSidDeny(string targetPath, SecurityIdentifier workSid);
    bool RestoreAclJournalEntry(AclRollbackEntry entry, SecurityIdentifier workSid);
    void DeleteSharedFolderVerified(string sharedFolderPath);
    (ulong V4Id, ulong V6Id) InstallPersistentWfpBlock(SecurityIdentifier workSid);
    bool VerifyPersistentWfpBlock(SecurityIdentifier workSid, ulong v4Id, ulong v6Id);
    int RemovePersistentWfpBlock(SecurityIdentifier workSid);
    WfpCleanupResult CleanupAllWfpObjects();

    // Default readback hooks for CZ-45 (default null preserves full compatibility with external mocks)
    bool? InspectPersistentWfpPresent(SecurityIdentifier workSid) => null;
    bool? InspectAclEntryRestored(AclRollbackEntry entry, SecurityIdentifier workSid) => null;
}

public sealed class RealWorkspaceProtectionBackend : IWorkspaceProtectionBackend
{
    public AclRollbackEntry CapturePreChangeJournal(string path, string kind, SecurityIdentifier workSid) =>
        SharedFolderIsolator.CapturePreChangeJournal(path, kind, workSid);

    public void ApplyUniqueSharedFolder(string sharedFolderPath, SecurityIdentifier mainSid, SecurityIdentifier workSid, bool allowExistingEmptyDir) =>
        SharedFolderIsolator.ConfigureUniqueSharedFolder(sharedFolderPath, mainSid, workSid, allowExistingEmptyDir);

    public bool VerifyUniqueSharedFolder(string sharedFolderPath, SecurityIdentifier mainSid, SecurityIdentifier workSid) =>
        SharedFolderIsolator.VerifyUniqueSharedFolderAcl(sharedFolderPath, mainSid, workSid);

    public void ApplyWorkSidDeny(string targetPath, SecurityIdentifier workSid) =>
        SharedFolderIsolator.ApplyWorkSidDenyIsolation(targetPath, workSid);

    public bool RestoreAclJournalEntry(AclRollbackEntry entry, SecurityIdentifier workSid) =>
        entry.Kind == WorkDesktop.JournalKind ? WorkDesktop.SetListRule(entry.Path, workSid, hide: false) :
            SharedFolderIsolator.RestoreFromJournalEntry(entry, workSid);

    public void DeleteSharedFolderVerified(string sharedFolderPath)
    {
        if (!Directory.Exists(sharedFolderPath)) return;
        SharedFolderIsolator.AssertNoReparsePointInPath(sharedFolderPath, sharedFolderPath);
        Directory.Delete(sharedFolderPath, recursive: true);
        if (Directory.Exists(sharedFolderPath))
            throw new IOException($"删除共享目录后复核发现目录仍存在：{sharedFolderPath}");
    }

    public (ulong V4Id, ulong V6Id) InstallPersistentWfpBlock(SecurityIdentifier workSid) =>
        WfpPolicyEngine.InstallPersistentWorkAccountBlock(workSid);

    public bool VerifyPersistentWfpBlock(SecurityIdentifier workSid, ulong v4Id, ulong v6Id)
    {
        var audit = WfpPolicyEngine.InspectClaudeZoneFilters();
        return audit.QuerySucceeded &&
               audit.HasActivePersistentDualStackBlockForSid(workSid.Value) &&
               audit.Filters.Any(f => f.FilterId == v4Id && f.IsPersistent && !f.IsDisabled) &&
               audit.Filters.Any(f => f.FilterId == v6Id && f.IsPersistent && !f.IsDisabled);
    }

    public int RemovePersistentWfpBlock(SecurityIdentifier workSid) =>
        WfpPolicyEngine.RemovePersistentWorkAccountBlock(workSid);

    public WfpCleanupResult CleanupAllWfpObjects() =>
        WfpPolicyEngine.CleanupAllClaudeZoneWfpObjects();

    public bool? InspectPersistentWfpPresent(SecurityIdentifier workSid)
    {
        var audit = WfpPolicyEngine.InspectClaudeZoneFilters();
        if (!audit.QuerySucceeded) return true; // Fail-closed: cannot prove WFP absent!
        return audit.HasActivePersistentDualStackBlockForSid(workSid.Value) ||
               audit.Filters.Any(f => f.IsPersistent &&
                   (f.Name.Equals(WfpPolicyEngine.PersistentBlockV4Name(workSid.Value), StringComparison.OrdinalIgnoreCase) ||
                    f.Name.Equals(WfpPolicyEngine.PersistentBlockV6Name(workSid.Value), StringComparison.OrdinalIgnoreCase)));
    }

    public bool? InspectAclEntryRestored(AclRollbackEntry entry, SecurityIdentifier workSid)
    {
        var full = Path.GetFullPath(entry.Path);
        if (entry.Kind == WorkDesktop.JournalKind)
        {
            SharedFolderIsolator.AssertNoReparsePointInPath(full, full);
            return !WorkDesktop.ListRulePresent(new DirectoryInfo(full).GetAccessControl(AccessControlSections.Access), workSid);
        }
        if (string.Equals(entry.Kind, "WorkSidDeny", StringComparison.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(full)) return true;
            var acl = new DirectoryInfo(full).GetAccessControl(AccessControlSections.Access);
            var stillHasExactDeny = acl.GetAccessRules(true, false, typeof(SecurityIdentifier))
                .OfType<FileSystemAccessRule>()
                .Any(r => r.IdentityReference.Equals(workSid) && r.AccessControlType == AccessControlType.Deny);
            return !stillHasExactDeny;
        }
        if (string.Equals(entry.Kind, "SharedFolder", StringComparison.OrdinalIgnoreCase))
        {
            if (!entry.ExistedBefore)
                return !Directory.Exists(full);
            if (!Directory.Exists(full) || string.IsNullOrWhiteSpace(entry.OriginalSddl))
                return false;
            var live = new DirectoryInfo(full).GetAccessControl(AccessControlSections.Access)
                .GetSecurityDescriptorSddlForm(AccessControlSections.Access);
            static string Norm(string s) => s.StartsWith("D:AI(", StringComparison.Ordinal) ? "D:(" + s[5..] : s;
            return string.Equals(Norm(live), Norm(entry.OriginalSddl), StringComparison.OrdinalIgnoreCase);
        }
        return null;
    }
}

/// <summary>
/// Transactional workspace provisioning &amp; pre-flight-gated idempotent cleanup orchestrator (R4: CZ-01, CZ-02, CZ-03, CZ-44, CZ-45).
/// Guarantees:
/// - Provisioning reserves unique WorkspaceId FIRST (CreateNew), checkpoints pre-change journal BEFORE each ACL/WFP write,
///   and on ANY failure (including compound rollback failures!) independently reads back Account, ACL entries, and WFP;
///   deletes manifest ONLY when EVERY resource is verified cleanly rolled back, else persists CleanupIncomplete with
///   exact CompletedRecoverySteps, per-entry Restored flags, OriginalSddl, and ResidualNotes for idempotent retry!
/// - Cleanup runs 100% read-only tri-state pre-flight (Stopped / Running / Unknown) BEFORE ANY WRITE and also supports
///   re-checking immediately after user confirmation so state drift or unknown state aborts with ZERO writes!
/// - Preserving a pre-existing shared directory (ExistedBefore=true, DeleteSharedFolder=false) ALWAYS restores its original
///   pre-change ACL while keeping directory &amp; user files intact, and verifies restore return value &amp; readback!
/// </summary>
public static class WorkspaceLifecycleOrchestrator
{
    public static WorkspaceManifest ProvisionTransactional(
        WorkspaceProvisionRequest request,
        char[] passwordChars,
        IWorkspaceJournal manifestStore,
        ILocalAccountBackend? accountBackend = null,
        IWorkspaceProtectionBackend? protectionBackend = null,
        Action<string>? onProgress = null,
        Action<SecurityIdentifier>? afterEnableHookForTesting = null)
    {
        accountBackend ??= WindowsAccountManager.DefaultBackend;
        protectionBackend ??= new RealWorkspaceProtectionBackend();

        // 1) Pure read-only pre-flight validation (ZERO writes!)
        WorkspaceManifestStore.ValidateId(request.WorkspaceId);
        WindowsAccountManager.ValidateAccountName(request.WorkUsername);
        if (passwordChars is null || passwordChars.Length < 6)
            throw new ArgumentException("专用账户登录密码长度至少需要 6 位字符。");

        var sharedFull = Path.GetFullPath(request.SharedFolderPath);
        SharedFolderIsolator.ValidateCandidateSharedFolderPath(sharedFull, allowExistingEmptyDirectory: request.AllowPreExistingEmptySharedDir);

        var normalizedIsoPaths = new List<string>();
        foreach (var rawIso in request.IsolationTargetPaths ?? [])
        {
            if (string.IsNullOrWhiteSpace(rawIso)) continue;
            var isoFull = Path.GetFullPath(rawIso);
            SharedFolderIsolator.ValidateIsolationTargetPath(isoFull, sharedFull);
            normalizedIsoPaths.Add(isoFull);
        }

        if (File.Exists(manifestStore.GetManifestPath(request.WorkspaceId)))
        {
            throw new InvalidOperationException(
                $"安全拦截（CZ-44）：工作区 ID '{request.WorkspaceId}' 已存在受管清单，禁止隐式覆盖或复用同名工作区。");
        }

        var existingAcct = accountBackend.InspectAccount(request.WorkUsername);
        if (existingAcct.Exists)
        {
            throw new InvalidOperationException(
                $"安全拦截（CZ-01）：本地账户 '{request.WorkUsername}'（SID={existingAcct.Sid}）已存在，禁止接管存量账户。");
        }

        var mainSid = new SecurityIdentifier(request.MainSid);
        var sharedCreatedByUs = !Directory.Exists(sharedFull);

        // 2) CZ-44: Exclusively reserve unique WorkspaceId BEFORE ANY OS write!
        var currentManifest = manifestStore.ReserveNewWorkspace(new WorkspaceManifest(
            SchemaVersion: "3.0",
            WorkspaceId: request.WorkspaceId,
            CandidateVersion: BuildInfo.CandidateVersion,
            CreatedUtc: DateTimeOffset.UtcNow,
            MainUsername: request.MainUsername,
            MainSid: request.MainSid,
            WorkUsername: request.WorkUsername,
            WorkSid: "",
            AccountCreatedByClaudeZone: false,
            AccountOriginallyDisabled: true,
            SharedFolderPath: sharedFull,
            SharedFolderCreatedByClaudeZone: sharedCreatedByUs,
            AclJournal: [],
            PersistentWfpFilterIds: [],
            IntegrityHmacSha256: "",
            LifecycleState: WorkspaceLifecycleState.Provisioning));

        var journal = new List<AclRollbackEntry>();
        var completedRecoverySteps = new List<string>();
        string? freshProfile = null;
        var wfpInstalled = false;
        var wfpRemovedConfirmed = false;
        var rollbackErrors = new List<string>();

        try
        {
            WindowsAccountManager.ProvisionNewProtectedStandardAccount(
                new AccountCreationPlan(request.WorkUsername, $"Claude Zone Dedicated Account ({request.WorkspaceId})"),
                passwordChars,
                applyAndVerifyProtection: workSid =>
                {
                    if (string.IsNullOrWhiteSpace(currentManifest.WorkSid) || !currentManifest.AccountCreatedByClaudeZone)
                    {
                        currentManifest = manifestStore.UpdateExistingSigned(currentManifest with
                        {
                            WorkSid = workSid.Value,
                            AccountCreatedByClaudeZone = true
                        });
                    }
                    onProgress?.Invoke($"[1/4] 新账户已处于禁用保护态，SID={workSid.Value}（已写入预留清单）");

                    // CZ-02: Capture & PERSIST pre-change journal BEFORE modifying SharedFolder ACL!
                    var sharedEntry = protectionBackend.CapturePreChangeJournal(sharedFull, "SharedFolder", workSid);
                    journal.Add(sharedEntry);
                    currentManifest = manifestStore.UpdateExistingSigned(currentManifest with { AclJournal = [.. journal] });

                    onProgress?.Invoke($"[2/4] 配置唯一共享文件夹双向继承 ACL：{sharedFull}");
                    protectionBackend.ApplyUniqueSharedFolder(sharedFull, mainSid, workSid, request.AllowPreExistingEmptySharedDir);
                    journal[^1] = sharedEntry with { Committed = true };
                    currentManifest = manifestStore.UpdateExistingSigned(currentManifest with { AclJournal = [.. journal] });

                    onProgress?.Invoke("[3/4] 逐项预记日志并写入显式指定隔离目录 WorkSID 拒绝规则...");
                    foreach (var iso in normalizedIsoPaths)
                    {
                        var denyEntry = protectionBackend.CapturePreChangeJournal(iso, "WorkSidDeny", workSid);
                        journal.Add(denyEntry);
                        currentManifest = manifestStore.UpdateExistingSigned(currentManifest with { AclJournal = [.. journal] });

                        protectionBackend.ApplyWorkSidDeny(iso, workSid);
                        journal[^1] = denyEntry with { Committed = true };
                        currentManifest = manifestStore.UpdateExistingSigned(currentManifest with { AclJournal = [.. journal] });
                    }

                    if (!protectionBackend.VerifyUniqueSharedFolder(sharedFull, mainSid, workSid))
                        return false;

                    onProgress?.Invoke("[4/4] 写入 WFP 持久双栈默认阻断并回读核验...");
                    var (v4Id, v6Id) = protectionBackend.InstallPersistentWfpBlock(workSid);
                    wfpInstalled = true;
                    currentManifest = manifestStore.UpdateExistingSigned(currentManifest with { PersistentWfpFilterIds = [v4Id, v6Id] });

                    if (!protectionBackend.VerifyPersistentWfpBlock(workSid, v4Id, v6Id)) return false;
                    if (request.DesktopLauncherRoot is { } launcher)
                    {
                        if (protectionBackend is not RealWorkspaceProtectionBackend || accountBackend != WindowsAccountManager.DefaultBackend)
                            throw new InvalidOperationException("桌面初始化需要真实的专用账户。");
                        WorkDesktop.Prepare(request.WorkUsername, workSid, launcher, path => freshProfile = path);
                        var common = WorkDesktop.Common;
                        if (!string.IsNullOrEmpty(common) && Directory.Exists(common))
                        {
                            var entry = protectionBackend.CapturePreChangeJournal(common, WorkDesktop.JournalKind, workSid);
                            journal.Add(entry);
                            currentManifest = manifestStore.UpdateExistingSigned(currentManifest with { AclJournal = [.. journal] });
                            if (!WorkDesktop.SetListRule(common, workSid, hide: true))
                                throw new IOException("新账户的公共桌面设置未生效。");
                            journal[^1] = entry with { Committed = true };
                            currentManifest = manifestStore.UpdateExistingSigned(currentManifest with { AclJournal = [.. journal] });
                        }
                    }
                    return true;
                },
                rollbackProtectionOnFailure: workSid =>
                {
                    if (freshProfile != null)
                    {
                        try { WorkDesktop.UndoFreshProfile(workSid, freshProfile, request.WorkUsername); }
                        catch (Exception ex) { rollbackErrors.Add($"新账户桌面回滚未完成：{ex.Message}"); }
                    }
                    // 1) Roll back WFP and verify readback (CZ-45)
                    if (wfpInstalled)
                    {
                        try
                        {
                            _ = protectionBackend.RemovePersistentWfpBlock(workSid);
                            var stillPresent = protectionBackend.InspectPersistentWfpPresent(workSid);
                            if (stillPresent == true)
                            {
                                rollbackErrors.Add($"WFP回滚复核失败：目标 SID ({workSid.Value}) 持久阻断规则仍残留。");
                            }
                            else
                            {
                                wfpRemovedConfirmed = true;
                                completedRecoverySteps.Add($"WfpRemoved:{workSid.Value}");
                            }
                        }
                        catch (Exception ex)
                        {
                            rollbackErrors.Add($"WFP回滚失败：{ex.Message}");
                        }
                    }

                    // 2) Roll back ACL journal entries in reverse order & CHECK boolean return value + readback (CZ-45)!
                    for (var i = journal.Count - 1; i >= 0; i--)
                    {
                        var entry = journal[i];
                        if (entry.Restored) continue;
                        try
                        {
                            var restored = protectionBackend.RestoreAclJournalEntry(entry, workSid);
                            var verified = protectionBackend.InspectAclEntryRestored(entry, workSid);
                            // For an uncommitted WorkSidDeny (ApplyWorkSidDeny threw before modifying), Remove returns false ("not present")
                            var cleanUncommittedDeny = !restored && !entry.Committed &&
                                                       string.Equals(entry.Kind, "WorkSidDeny", StringComparison.OrdinalIgnoreCase) &&
                                                       verified != false;
                            if (!restored && !cleanUncommittedDeny)
                            {
                                rollbackErrors.Add($"ACL回滚未完成（{entry.Kind}:{entry.Path} 返回 false，可能目录非空或恢复失败）。");
                                continue;
                            }
                            if (verified == false)
                            {
                                rollbackErrors.Add($"ACL回滚后回读未通过（{entry.Kind}:{entry.Path}）。");
                                continue;
                            }
                            journal[i] = entry with { Restored = true };
                            completedRecoverySteps.Add($"AclRestored:{entry.Kind}:{entry.Path}");
                        }
                        catch (Exception ex)
                        {
                            rollbackErrors.Add($"ACL回滚异常（{entry.Kind}:{entry.Path}）：{ex.Message}");
                        }
                    }
                },
                afterEnableFinalize: sid =>
                {
                    afterEnableHookForTesting?.Invoke(sid);
                    currentManifest = manifestStore.UpdateExistingSigned(currentManifest with
                    {
                        LifecycleState = WorkspaceLifecycleState.Active
                    });
                },
                backend: accountBackend,
                onRollbackError: err => rollbackErrors.Add(err),
                onAccountCreatedAndSidResolved: workSid =>
                {
                    currentManifest = manifestStore.UpdateExistingSigned(currentManifest with
                    {
                        WorkSid = workSid.Value,
                        AccountCreatedByClaudeZone = true
                    });
                });

            return currentManifest;
        }
        catch
        {
            // CZ-45 MANDATORY POST-ROLLBACK READBACK GATE:
            // Read back Account, ACL Journal, and WFP independently before EVER deleting the manifest!
            try
            {
                var acctCheck = accountBackend.InspectAccount(request.WorkUsername);
                if (acctCheck.Exists)
                {
                    var note = $"回滚复核发现新建账户 '{request.WorkUsername}'（SID={acctCheck.Sid}，Disabled={acctCheck.IsDisabled}）仍残留存在。";
                    if (!rollbackErrors.Any(e => e.Contains(request.WorkUsername, StringComparison.OrdinalIgnoreCase) && e.Contains("仍")))
                        rollbackErrors.Add(note);
                    if (string.IsNullOrWhiteSpace(currentManifest.WorkSid) || !currentManifest.AccountCreatedByClaudeZone)
                    {
                        rollbackErrors.Add("新建账户在 SID 核实前失败且回滚删户未完成，无法自动核实账户归属（严禁按用户名猜测删除）；请人工核对或直接回滚独立测试机快照。");
                    }
                }
                else if (currentManifest.AccountCreatedByClaudeZone)
                {
                    completedRecoverySteps.Add($"AccountDeleted:{request.WorkUsername}");
                }
            }
            catch (Exception ex)
            {
                rollbackErrors.Add($"回滚复核无法查询新建账户 '{request.WorkUsername}' 状态：{ex.Message}");
            }

            foreach (var entry in journal)
            {
                if (!entry.Restored)
                {
                    var marker = $"{entry.Kind}:{entry.Path}";
                    if (!rollbackErrors.Any(e => e.Contains(marker, StringComparison.OrdinalIgnoreCase)))
                        rollbackErrors.Add($"回滚复核发现 ACL 条目尚未确认恢复：{marker}");
                }
            }

            if (wfpInstalled && !wfpRemovedConfirmed)
            {
                if (!rollbackErrors.Any(e => e.Contains("WFP", StringComparison.OrdinalIgnoreCase)))
                    rollbackErrors.Add("回滚复核发现持久 WFP 规则尚未确认撤销。");
            }
            else if (!string.IsNullOrWhiteSpace(currentManifest.WorkSid))
            {
                try
                {
                    if (protectionBackend.InspectPersistentWfpPresent(new SecurityIdentifier(currentManifest.WorkSid)) == true)
                        rollbackErrors.Add($"回滚复核发现 SID ({currentManifest.WorkSid}) 持久 WFP 规则仍存在。");
                }
                catch (Exception ex)
                {
                    rollbackErrors.Add($"回滚复核无法读取 WFP 状态：{ex.Message}");
                }
            }

            if (rollbackErrors.Count == 0)
            {
                try { manifestStore.DeleteManifest(request.WorkspaceId); } catch { }
            }
            else
            {
                // Persist CleanupIncomplete with full per-entry recovery progress so retry only runs unfinished items!
                try
                {
                    manifestStore.UpdateExistingSigned(currentManifest with
                    {
                        AclJournal = [.. journal],
                        WfpRemoved = wfpInstalled ? wfpRemovedConfirmed : true,
                        LifecycleState = WorkspaceLifecycleState.CleanupIncomplete,
                        IncompleteOrigin = RecoveryOrigin.ProvisionRollback,
                        PendingDeleteSharedFolder = null,
                        CompletedRecoverySteps = [.. completedRecoverySteps.Distinct(StringComparer.OrdinalIgnoreCase)],
                        ResidualNotes = [.. rollbackErrors.Distinct(StringComparer.OrdinalIgnoreCase)]
                    });
                }
                catch
                {
                    // NEVER delete the previously checkpointed manifest on disk if final UpdateExistingSigned fails!
                }
            }
            throw;
        }
    }

    /// <summary>
    /// 100% read-only pre-flight check for workspace cleanup (CZ-03, CZ-45).
    /// Supports tri-state ServiceRunningProbeState (Stopped / Running / Unknown) AND legacy bool delegate.
    /// NEVER writes WFP, ACL, Account, or Directory!
    /// </summary>
    public static WorkspaceCleanupPreflightResult PreflightCleanup(
        WorkspaceCleanupRequest request,
        IWorkspaceJournal manifestStore,
        ILocalAccountBackend? accountBackend = null,
        Func<bool>? isPolicyServiceRunning = null,
        Func<ServiceRunningProbeState>? probePolicyServiceState = null)
    {
        accountBackend ??= WindowsAccountManager.DefaultBackend;
        var blocks = new List<string>();
        WorkspaceManifest manifest;

        try
        {
            manifest = manifestStore.LoadAndVerify(request.ManifestPath);
        }
        catch (Exception ex)
        {
            return new WorkspaceCleanupPreflightResult(false, null, [ex.Message]);
        }

        if (probePolicyServiceState is not null)
        {
            ServiceRunningProbeState svcState;
            try { svcState = probePolicyServiceState(); }
            catch { svcState = ServiceRunningProbeState.Unknown; }

            if (svcState == ServiceRunningProbeState.Running)
                blocks.Add("策略服务 ClaudeZone.Service 仍在运行，请先停止服务及受管线路后再执行清理。");
            else if (svcState == ServiceRunningProbeState.Unknown)
                blocks.Add("安全拦截（CZ-03）：无法确认策略服务是否已完全停止（状态未知），拒绝冒险执行清理，已零写入中止。");
        }
        else if (isPolicyServiceRunning is not null)
        {
            bool running;
            try { running = isPolicyServiceRunning(); }
            catch { running = true; blocks.Add("安全拦截（CZ-03）：探测策略服务状态抛出异常，未知状态下拒绝清理。"); }
            if (running && blocks.Count == 0)
                blocks.Add("策略服务 ClaudeZone.Service 仍在运行，请先停止服务及受管线路后再执行清理。");
        }

        if (string.IsNullOrWhiteSpace(manifest.WorkSid))
            blocks.Add("清单中缺少有效的 WorkSid，拒绝盲目清理。");

        if (request.AccountDisposition == AccountCleanupDisposition.DeleteAccount)
        {
            var acctPre = WindowsAccountManager.PreflightValidateAccountDeletion(
                manifest.WorkUsername, manifest.WorkSid, manifest.AccountCreatedByClaudeZone, accountBackend);
            if (!acctPre.Allowed)
                blocks.Add(acctPre.BlockingReason ?? "账户删除预检未通过。");
        }

        if (request.DeleteSharedFolder)
        {
            if (!manifest.SharedFolderCreatedByClaudeZone)
                blocks.Add("安全拦截（CZ-03）：共享目录并非由本软件新建，禁止删除！");
            else if (Directory.Exists(manifest.SharedFolderPath))
            {
                try { SharedFolderIsolator.AssertNoReparsePointInPath(manifest.SharedFolderPath, manifest.SharedFolderPath); }
                catch (Exception ex) { blocks.Add($"共享目录句柄安全预检失败：{ex.Message}"); }
            }
        }

        if (request.PurgeAllWfpObjects)
        {
            if (request.AccountDisposition is AccountCleanupDisposition.KeepProtected or AccountCleanupDisposition.DisableOnly)
            {
                blocks.Add("安全拦截（CZ-03）：当前策略要求保留专用账户保护态（KeepProtected/DisableOnly），禁止同时执行全机 WFP 清空（--purge-all-wfp）！");
            }
            IReadOnlyList<WorkspaceManifest> verified;
            try { verified = manifestStore.ListVerifiedManifests(); }
            catch (Exception)
            {
                blocks.Add("无法完整核实工作区清单，已阻止全局清理。");
                return new WorkspaceCleanupPreflightResult(false, manifest, [.. blocks]);
            }
            var others = verified
                .Where(m => !string.Equals(m.WorkspaceId, manifest.WorkspaceId, StringComparison.OrdinalIgnoreCase))
                .ToArray();
            if (others.Length > 0)
            {
                blocks.Add($"安全拦截（CZ-03）：检测到同机还存在其他 {others.Length} 个受管工作区（{string.Join(",", others.Select(o => o.WorkspaceId))}），禁止执行全机 WFP 清空（--purge-all-wfp）！");
            }
        }

        return new WorkspaceCleanupPreflightResult(blocks.Count == 0, manifest, [.. blocks]);
    }

    /// <summary>
    /// Safe ordered, readback-verified, idempotent cleanup &amp; recovery executor (CZ-03, CZ-45):
    /// 1) Runs 100% read-only PreflightCleanup — ANY failure (or Unknown service/session state) exits with ZERO WRITES!
    /// 2) On retry of CleanupIncomplete, skips already-completed steps and only executes unfinished items!
    /// 3) Restores pre-existing shared directory original ACL even when DeleteSharedFolder == false (keeping directory &amp; user files)!
    /// 4) Deletes manifest ONLY after independent readback confirms Account, ACL, WFP, and optional directory deletion are all clean!
    /// </summary>
    public static WorkspaceCleanupExecutionResult ExecuteCleanupTransactional(
        WorkspaceCleanupRequest request,
        IWorkspaceJournal manifestStore,
        ILocalAccountBackend? accountBackend = null,
        IWorkspaceProtectionBackend? protectionBackend = null,
        Func<bool>? isPolicyServiceRunning = null,
        Func<ServiceRunningProbeState>? probePolicyServiceState = null)
    {
        accountBackend ??= WindowsAccountManager.DefaultBackend;
        protectionBackend ??= new RealWorkspaceProtectionBackend();

        var preflight = PreflightCleanup(request, manifestStore, accountBackend, isPolicyServiceRunning, probePolicyServiceState);
        if (!preflight.Passed || preflight.VerifiedManifest is null)
        {
            return new WorkspaceCleanupExecutionResult(
                Succeeded: false,
                AnyWriteOccurred: false,
                CompletedSteps: [],
                ResidualWarnings: preflight.BlockingReasons);
        }

        var manifest = preflight.VerifiedManifest;
        var workSid = new SecurityIdentifier(manifest.WorkSid);
        var steps = new List<string>(manifest.CompletedRecoverySteps ?? []);
        var residuals = new List<string>();
        var journal = manifest.AclJournal.ToList();
        var wfpRemoved = manifest.WfpRemoved;

        // KeepProtected: zero writes, return cleanly without touching WFP/ACL or manifest state!
        if (request.AccountDisposition == AccountCleanupDisposition.KeepProtected)
        {
            steps.Add("已按 KeepProtected 策略保留账户及全部 WFP/ACL 保护（未撤防）。");
            return new WorkspaceCleanupExecutionResult(true, AnyWriteOccurred: false, [.. steps], []);
        }

        // R5 Item D (CZ-03/CZ-45): Strictly distinguish failed provisioning rollback from normal cleanup retry
        // so retrying a normal uninstall with DeleteSharedFolder=false NEVER deletes the user's retained shared folder!
        var recoveryOrigin = manifest.IncompleteOrigin != RecoveryOrigin.None
            ? manifest.IncompleteOrigin
            : (manifest.LifecycleState == WorkspaceLifecycleState.Provisioning
                ? RecoveryOrigin.ProvisionRollback
                : RecoveryOrigin.CleanupOperation);
        bool? pendingDeleteShared = recoveryOrigin == RecoveryOrigin.CleanupOperation
            ? request.DeleteSharedFolder
            : null;

        // Transition manifest to CleaningUp checkpoint (preserving IncompleteOrigin & PendingDeleteSharedFolder)
        manifest = manifestStore.UpdateExistingSigned(manifest with
        {
            LifecycleState = WorkspaceLifecycleState.CleaningUp,
            IncompleteOrigin = recoveryOrigin,
            PendingDeleteSharedFolder = pendingDeleteShared
        });

        if (request.AccountDisposition == AccountCleanupDisposition.DisableOnly)
        {
            var info = accountBackend.InspectAccount(manifest.WorkUsername);
            if (info.Exists && !info.IsDisabled)
            {
                accountBackend.SetAccountDisabled(manifest.WorkUsername, disabled: true);
                steps.Add($"已禁用专用账户 '{manifest.WorkUsername}'，并保留 WFP 与 ACL 保护。");
            }
            manifestStore.UpdateExistingSigned(manifest with
            {
                LifecycleState = WorkspaceLifecycleState.Active,
                CompletedRecoverySteps = [.. steps]
            });
            return new WorkspaceCleanupExecutionResult(true, AnyWriteOccurred: true, [.. steps], []);
        }

        // Step 1 (DeleteAccount): Disable & delete account FIRST while WFP/ACL protection is STILL active!
        if (request.AccountDisposition == AccountCleanupDisposition.DeleteAccount)
        {
            try
            {
                var info = accountBackend.InspectAccount(manifest.WorkUsername);
                if (info.Exists)
                {
                    if (!info.IsDisabled) accountBackend.SetAccountDisabled(manifest.WorkUsername, disabled: true);
                    WindowsAccountManager.DeleteLocalUserByVerifiedSid(manifest.WorkUsername, manifest.WorkSid, manifest.AccountCreatedByClaudeZone, accountBackend);
                }

                // Independent account readback verification (CZ-45)
                var postAcct = accountBackend.InspectAccount(manifest.WorkUsername);
                if (postAcct.Exists)
                {
                    residuals.Add($"删除账户复核失败（已保留 WFP/ACL 保护未撤防）：账户 '{manifest.WorkUsername}' 仍存在。");
                    manifestStore.UpdateExistingSigned(manifest with
                    {
                        LifecycleState = WorkspaceLifecycleState.CleanupIncomplete,
                        IncompleteOrigin = recoveryOrigin,
                        PendingDeleteSharedFolder = pendingDeleteShared,
                        CompletedRecoverySteps = [.. steps],
                        ResidualNotes = [.. residuals]
                    });
                    return new WorkspaceCleanupExecutionResult(false, AnyWriteOccurred: true, [.. steps], [.. residuals]);
                }

                if (!steps.Any(s => s.StartsWith($"AccountDeleted:{manifest.WorkUsername}", StringComparison.OrdinalIgnoreCase)))
                    steps.Add($"AccountDeleted:{manifest.WorkUsername}");
            }
            catch (Exception ex)
            {
                residuals.Add($"删除账户失败（已保留 WFP/ACL 保护未撤防）：{ex.Message}");
                manifestStore.UpdateExistingSigned(manifest with
                {
                    LifecycleState = WorkspaceLifecycleState.CleanupIncomplete,
                    IncompleteOrigin = recoveryOrigin,
                    PendingDeleteSharedFolder = pendingDeleteShared,
                    CompletedRecoverySteps = [.. steps],
                    ResidualNotes = [.. residuals]
                });
                return new WorkspaceCleanupExecutionResult(false, AnyWriteOccurred: true, [.. steps], [.. residuals]);
            }
        }

        // Step 2: Tear down WFP filters ONLY AFTER account is confirmed deleted (or explicit UnprotectAndKeep),
        // skipping if already verified removed on an earlier CleanupIncomplete retry!
        var liveWfpCheck = protectionBackend.InspectPersistentWfpPresent(workSid);
        if (!wfpRemoved || liveWfpCheck == true || request.PurgeAllWfpObjects)
        {
            try
            {
                if (request.PurgeAllWfpObjects)
                {
                    var res = protectionBackend.CleanupAllWfpObjects();
                    steps.Add($"WfpPurged:Deleted={res.DeletedFilterCount},SubLayer={res.SubLayerDeletedOrAbsent},Provider={res.ProviderDeletedOrAbsent}");
                    if (!res.PostAudit.IsZeroResidue)
                        residuals.Add(res.ResidualWarning ?? "WFP 全机清理后仍存在残留对象。");
                    else
                        wfpRemoved = true;
                }
                else
                {
                    var n = protectionBackend.RemovePersistentWfpBlock(workSid);
                    var postWfp = protectionBackend.InspectPersistentWfpPresent(workSid);
                    if (postWfp == true)
                    {
                        residuals.Add($"WFP 清理后回读确认 SID ({workSid.Value}) 持久阻断规则仍残留。");
                    }
                    else
                    {
                        wfpRemoved = true;
                        steps.Add($"WfpRemoved:{workSid.Value} ({n})");
                    }
                }
            }
            catch (Exception ex)
            {
                residuals.Add($"清理 WFP 失败：{ex.Message}");
            }
        }

        // Step 3: Tear down ACL journal entries cleanly in reverse order (skips entries already marked Restored == true!)
        for (var i = journal.Count - 1; i >= 0; i--)
        {
            var entry = journal[i];
            if (entry.Restored) continue;

            if (entry.Kind == WorkDesktop.JournalKind || string.Equals(entry.Kind, "WorkSidDeny", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    _ = protectionBackend.RestoreAclJournalEntry(entry, workSid);
                    var verified = protectionBackend.InspectAclEntryRestored(entry, workSid);
                    if (verified == false)
                    {
                        residuals.Add($"撤销隔离目录拒绝 ACL 后回读仍检测到残留（{entry.Path}）。");
                        continue;
                    }
                    journal[i] = entry with { Restored = true };
                    steps.Add($"AclRestored:{entry.Kind}:{entry.Path}");
                }
                catch (Exception ex)
                {
                    residuals.Add($"撤销 ACL 失败（{entry.Path}）：{ex.Message}");
                }
            }
            else if (string.Equals(entry.Kind, "SharedFolder", StringComparison.OrdinalIgnoreCase))
            {
                if (request.DeleteSharedFolder)
                {
                    // Handled explicitly in Step 4 below via DeleteSharedFolderVerified!
                    continue;
                }

                if (entry.ExistedBefore)
                {
                    // CZ-45 CRITICAL: Pre-existing directory kept with user files -> MUST restore original pre-change ACL!
                    try
                    {
                        var restored = protectionBackend.RestoreAclJournalEntry(entry, workSid);
                        if (!restored)
                        {
                            residuals.Add($"保留既有共享目录 '{entry.Path}' 时原 ACL 恢复返回 false（未确认恢复）。");
                            continue;
                        }
                        var verified = protectionBackend.InspectAclEntryRestored(entry, workSid);
                        if (verified == false)
                        {
                            residuals.Add($"保留既有共享目录 '{entry.Path}' 后原 ACL 回读校验不符。");
                            continue;
                        }
                        journal[i] = entry with { Restored = true };
                        steps.Add($"AclRestored:SharedFolder:{entry.Path}");
                    }
                    catch (Exception ex)
                    {
                        residuals.Add($"恢复既有共享目录原 ACL 失败（{entry.Path}）：{ex.Message}");
                    }
                }
                else if (recoveryOrigin == RecoveryOrigin.ProvisionRollback)
                {
                    // Retrying an incomplete provisioning rollback on a newly created folder: still invoke RestoreAclJournalEntry & verify!
                    try
                    {
                        var restored = protectionBackend.RestoreAclJournalEntry(entry, workSid);
                        if (!restored)
                        {
                            residuals.Add($"续跑回滚新建共享目录 '{entry.Path}' 返回 false（目录可能非空或未撤回）。");
                            continue;
                        }
                        var verified = protectionBackend.InspectAclEntryRestored(entry, workSid);
                        if (verified == false)
                        {
                            residuals.Add($"续跑回滚新建共享目录 '{entry.Path}' 后回读未通过。");
                            continue;
                        }
                        journal[i] = entry with { Restored = true };
                        steps.Add($"AclRestored:SharedFolder:{entry.Path}");
                    }
                    catch (Exception ex)
                    {
                        residuals.Add($"续跑回滚共享目录失败（{entry.Path}）：{ex.Message}");
                    }
                }
                else
                {
                    // Normal uninstall / cleanup retry with DeleteSharedFolder=false:
                    // Newly created shared folder intentionally retained by user (both empty and non-empty!)
                    journal[i] = entry with { Restored = true };
                    steps.Add($"SharedFolderRetainedByUser:{entry.Path}");
                }
            }
        }

        // Step 4: Delete newly created shared folder ONLY if explicitly requested
        if (request.DeleteSharedFolder)
        {
            try
            {
                if (Directory.Exists(manifest.SharedFolderPath))
                {
                    protectionBackend.DeleteSharedFolderVerified(manifest.SharedFolderPath);
                }
                var sharedEntry = journal.FirstOrDefault(e => string.Equals(e.Kind, "SharedFolder", StringComparison.OrdinalIgnoreCase));
                var verifyDeleted = sharedEntry is not null ? protectionBackend.InspectAclEntryRestored(sharedEntry, workSid) : null;
                if (verifyDeleted == false)
                {
                    residuals.Add($"删除共享目录后复核发现目录仍存在：{manifest.SharedFolderPath}");
                }
                else
                {
                    for (var i = 0; i < journal.Count; i++)
                    {
                        if (string.Equals(journal[i].Kind, "SharedFolder", StringComparison.OrdinalIgnoreCase))
                            journal[i] = journal[i] with { Restored = true };
                    }
                    steps.Add($"SharedFolderDeleted:{manifest.SharedFolderPath}");
                }
            }
            catch (Exception ex)
            {
                residuals.Add($"删除共享目录失败：{ex.Message}");
            }
        }

        // Final Readback Gate: ONLY delete manifest when ZERO residuals & every journal entry & WFP & account confirmed!
        var allJournalDone = journal.All(e => e.Restored);
        if (!allJournalDone)
            residuals.Add("仍有未确认恢复的 ACL 日志项，保留清单供续跑恢复。");

        if (residuals.Count == 0 && wfpRemoved)
        {
            manifestStore.DeleteManifest(manifest.WorkspaceId);
            steps.Add($"清理零残留，已移除工作区清单 '{manifest.WorkspaceId}'。");
            return new WorkspaceCleanupExecutionResult(true, AnyWriteOccurred: true, [.. steps], []);
        }

        manifestStore.UpdateExistingSigned(manifest with
        {
            AclJournal = [.. journal],
            WfpRemoved = wfpRemoved,
            LifecycleState = WorkspaceLifecycleState.CleanupIncomplete,
            IncompleteOrigin = recoveryOrigin,
            PendingDeleteSharedFolder = pendingDeleteShared,
            CompletedRecoverySteps = [.. steps],
            ResidualNotes = [.. residuals]
        });
        return new WorkspaceCleanupExecutionResult(false, AnyWriteOccurred: true, [.. steps], [.. residuals]);
    }
}
