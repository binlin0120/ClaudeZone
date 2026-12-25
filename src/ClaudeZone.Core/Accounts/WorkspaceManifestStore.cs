using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ClaudeZone.Core.Security;

namespace ClaudeZone.Core.Accounts;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum WorkspaceLifecycleState
{
    Provisioning,
    Active,
    CleaningUp,
    CleanupIncomplete
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RecoveryOrigin
{
    None,
    ProvisionRollback,
    CleanupOperation
}

public sealed record AclRollbackEntry(
    string Path,
    string Kind, // "SharedFolder" | "WorkSidDeny"
    bool ExistedBefore,
    string? OriginalSddl,
    string AppliedWorkSid,
    DateTimeOffset RecordedUtc,
    bool Committed = false,
    bool Restored = false);

public sealed record WorkspaceManifest(
    string SchemaVersion,
    string WorkspaceId,
    string CandidateVersion,
    DateTimeOffset CreatedUtc,
    string MainUsername,
    string MainSid,
    string WorkUsername,
    string WorkSid,
    bool AccountCreatedByClaudeZone,
    bool AccountOriginallyDisabled,
    string SharedFolderPath,
    bool SharedFolderCreatedByClaudeZone,
    AclRollbackEntry[] AclJournal,
    ulong[] PersistentWfpFilterIds,
    string IntegrityHmacSha256,
    WorkspaceLifecycleState LifecycleState = WorkspaceLifecycleState.Active,
    DateTimeOffset? UpdatedUtc = null,
    string[]? ResidualNotes = null,
    string[]? CompletedRecoverySteps = null,
    bool WfpRemoved = false,
    RecoveryOrigin IncompleteOrigin = RecoveryOrigin.None,
    bool? PendingDeleteSharedFolder = null);

/// <summary>
/// Trusted, integrity-protected, pre-write transactional manifest store (CZ-01, CZ-02, CZ-03, CZ-07, CZ-44).
/// - ReserveNewWorkspace uses exclusive FileMode.CreateNew BEFORE any OS mutation so duplicate WorkspaceId
///   can NEVER overwrite an existing managed workspace (CZ-44).
/// - UpdateExistingSigned verifies the existing manifest before atomically persisting checkpoint updates.
/// - Stored inside an Administrators+SYSTEM-only ACL directory with DPAPI-protected HMAC-SHA256 key.
/// </summary>
public interface IWorkspaceJournal
{
    string GetManifestPath(string workspaceId);
    WorkspaceManifest ReserveNewWorkspace(WorkspaceManifest manifest);
    WorkspaceManifest UpdateExistingSigned(WorkspaceManifest updated);
    bool DeleteManifest(string workspaceId);
    WorkspaceManifest LoadAndVerify(string manifestPath);
    IReadOnlyList<WorkspaceManifest> ListVerifiedManifests();
}

public sealed class WorkspaceManifestStore : IWorkspaceJournal
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly string _directory;
    private readonly string _hmacKeyPath;

    public WorkspaceManifestStore(string? directory = null)
    {
        _directory = Path.GetFullPath(directory ?? ProductConstants.ProtectedProgramDataRoot);
        _hmacKeyPath = Path.Combine(_directory, "manifest-integrity.dpapi");
    }

    public string ManifestDirectory => _directory;
    public string GetManifestPath(string workspaceId) => Path.Combine(_directory, $"workspace-{ValidateId(workspaceId)}.json");

    public void EnsureProtectedDirectory()
    {
        Directory.CreateDirectory(_directory);
        var info = new DirectoryInfo(_directory);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var currentSid = WindowsIdentity.GetCurrent().User;

        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        acl.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        if (currentSid is not null && !currentSid.Equals(systemSid))
            acl.AddAccessRule(new FileSystemAccessRule(currentSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        info.SetAccessControl(acl);
    }

    /// <summary>
    /// CZ-44: Exclusively reserves a brand-new WorkspaceId BEFORE any account/ACL/WFP mutation!
    /// Uses FileMode.CreateNew so duplicate/concurrent WorkspaceId is ALWAYS rejected without overwriting.
    /// </summary>
    public WorkspaceManifest ReserveNewWorkspace(WorkspaceManifest manifest)
    {
        ValidateId(manifest.WorkspaceId);
        EnsureProtectedDirectory();
        var target = GetManifestPath(manifest.WorkspaceId);
        if (File.Exists(target))
        {
            throw new InvalidOperationException(
                $"安全拦截（CZ-44）：工作区 ID '{manifest.WorkspaceId}' 的受管清单已存在（{target}），严禁隐式覆盖或复用同名工作区！请更换新的 WorkspaceId 或先按清单安全清理旧工作区。");
        }

        var key = LoadOrCreateIntegrityKey();
        try
        {
            var signed = SignManifest(manifest with { UpdatedUtc = DateTimeOffset.UtcNow }, key);
            var json = JsonSerializer.Serialize(signed, JsonOpts);
            try
            {
                using var fs = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                using var sw = new StreamWriter(fs, new UTF8Encoding(false));
                sw.Write(json);
                sw.Flush();
                fs.Flush(flushToDisk: true);
            }
            catch (IOException) when (File.Exists(target))
            {
                throw new InvalidOperationException(
                    $"安全拦截（CZ-44）：并发竞争检测到工作区 ID '{manifest.WorkspaceId}' 已被占用，已拒绝覆盖。");
            }
            return signed;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Updates an already-reserved, cryptographically verified workspace manifest atomically (checkpoint/journal/state update).
    /// Refuses to update if the existing file is missing or tampered!
    /// </summary>
    public WorkspaceManifest UpdateExistingSigned(WorkspaceManifest updated)
    {
        ValidateId(updated.WorkspaceId);
        var target = GetManifestPath(updated.WorkspaceId);
        var current = LoadAndVerify(target);
        if (!string.Equals(current.WorkspaceId, updated.WorkspaceId, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("清单 WorkspaceId 不匹配，拒绝更新。");

        var key = LoadOrCreateIntegrityKey();
        try
        {
            var signed = SignManifest(updated with { UpdatedUtc = DateTimeOffset.UtcNow }, key);
            var tmp = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var sw = new StreamWriter(fs, new UTF8Encoding(false)))
            {
                sw.Write(JsonSerializer.Serialize(signed, JsonOpts));
                sw.Flush();
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, target, overwrite: true);
            return signed;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Safe save wrapper: refuses duplicate IDs by default (allowOverwrite=false, CZ-44).
    /// </summary>
    public WorkspaceManifest SaveSigned(WorkspaceManifest manifest, bool allowOverwrite = false)
    {
        var target = GetManifestPath(manifest.WorkspaceId);
        if (!File.Exists(target))
            return ReserveNewWorkspace(manifest);
        if (!allowOverwrite)
            throw new InvalidOperationException($"安全拦截（CZ-44）：工作区 '{manifest.WorkspaceId}' 清单已存在，拒绝覆盖。");
        return UpdateExistingSigned(manifest);
    }

    public bool DeleteManifest(string workspaceId)
    {
        var target = GetManifestPath(workspaceId);
        if (!File.Exists(target)) return false;
        File.Delete(Wfp.SavedAppRules.FilePath(_directory,workspaceId));
        File.Delete(target);
        return true;
    }

    /// <summary>
    /// Loads and cryptographically verifies a manifest. Rejects missing, corrupted, or tampered files (CZ-03).
    /// </summary>
    public WorkspaceManifest LoadAndVerify(string manifestPath)
    {
        var full = Path.GetFullPath(manifestPath);
        if (!File.Exists(full))
            throw new FileNotFoundException($"找不到可信工作区清单：{full}。按安全红线拒绝在无清单时执行清理或修改。");

        if (!File.Exists(_hmacKeyPath))
            throw new InvalidOperationException("找不到本机清单完整性校验密钥，拒绝信任外部或未签名清单。");

        var raw = File.ReadAllText(full, Encoding.UTF8);
        var parsed = JsonSerializer.Deserialize<WorkspaceManifest>(raw, JsonOpts)
            ?? throw new InvalidOperationException("清单 JSON 格式损坏。");

        if (string.IsNullOrWhiteSpace(parsed.IntegrityHmacSha256))
            throw new InvalidOperationException("清单缺少完整性签名，已拒绝。");

        var key = DpapiSecretStore.UnprotectBytes(File.ReadAllBytes(_hmacKeyPath));
        try
        {
            var expected = ComputeHmac(parsed with { IntegrityHmacSha256 = "" }, key);
            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(expected),
                Encoding.ASCII.GetBytes(parsed.IntegrityHmacSha256)))
            {
                throw new InvalidOperationException("清单完整性校验失败（文件可能被篡改或来源不可信），已中止全部写入操作。");
            }
            if (!string.Equals(full, GetManifestPath(parsed.WorkspaceId), StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("工作区清单名称或所在目录与签名身份不一致。");
            return parsed;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public WorkspaceManifest? TryLoadByWorkspaceId(string workspaceId)
    {
        var path = GetManifestPath(workspaceId);
        return File.Exists(path) ? LoadAndVerify(path) : null;
    }

    public IReadOnlyList<WorkspaceManifest> ListVerifiedManifests()
    {
        if (!Directory.Exists(_directory)) return [];
        var list = new List<WorkspaceManifest>();
        foreach (var file in Directory.EnumerateFiles(_directory, "workspace-*.json"))
        {
            list.Add(LoadAndVerify(file)); // Unknown ownership must block a global cleanup.
        }
        return list;
    }

    private WorkspaceManifest SignManifest(WorkspaceManifest manifest, byte[] key)
    {
        var unsigned = manifest with { IntegrityHmacSha256 = "" };
        var sig = ComputeHmac(unsigned, key);
        return unsigned with { IntegrityHmacSha256 = sig };
    }

    private byte[] LoadOrCreateIntegrityKey()
    {
        if (File.Exists(_hmacKeyPath))
        {
            return DpapiSecretStore.UnprotectBytes(File.ReadAllBytes(_hmacKeyPath));
        }

        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var enc = DpapiSecretStore.ProtectBytes(key);
            var tmp = _hmacKeyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(enc, 0, enc.Length);
                fs.Flush(true);
            }
            File.Move(tmp, _hmacKeyPath, overwrite: true);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    private static string ComputeHmac(WorkspaceManifest unsigned, byte[] key)
    {
        var canonical = JsonSerializer.Serialize(unsigned, JsonOpts);
        using var hmac = new HMACSHA256(key);
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical)));
    }

    public static string ValidateId(string id)
    {
        if (string.IsNullOrWhiteSpace(id) || id.Length > 64 ||
            id.Any(c => !(char.IsLetterOrDigit(c) || c is '-' or '_')))
        {
            throw new ArgumentException("WorkspaceId 仅允许 1–64 位字母、数字、连字符和下划线。");
        }
        return id;
    }
}
