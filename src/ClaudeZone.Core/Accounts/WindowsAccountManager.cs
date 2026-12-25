using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ClaudeZone.Core.Accounts;

public sealed record AccountCreationPlan(
    string Username,
    string Comment);

public sealed record AccountProvisionResult(
    string Username,
    string Sid,
    bool CreatedNew,
    bool OriginallyDisabled,
    bool ProtectionVerified,
    bool Enabled);

public sealed record LocalAccountInfo(
    string Username,
    string Sid,
    bool Exists,
    bool IsDisabled,
    bool IsAdministrator,
    bool IsInBuiltinUsers);

public sealed record ActiveWindowsSessionInfo(
    uint SessionId,
    string Username,
    string Domain,
    int State);

public sealed record AccountDeletionPreflight(
    bool Allowed,
    bool AccountExists,
    string? LiveSid,
    string? BlockingReason);

public sealed record WtsRawSessionEntry(
    uint SessionId,
    int State);

public sealed record WtsStringQueryResult(
    bool Succeeded,
    string Value,
    int Win32ErrorCode);

/// <summary>
/// Testable abstraction over Wtsapi32 session enumeration and per-session user lookup (R5 Item B / CZ-03).
/// </summary>
public interface IWtsSessionReader
{
    IReadOnlyList<WtsRawSessionEntry> EnumerateSessions();
    WtsStringQueryResult QuerySessionUserName(uint sessionId);
    WtsStringQueryResult QuerySessionDomainName(uint sessionId);
}

public sealed class Win32WtsSessionReader : IWtsSessionReader
{
    public static readonly Win32WtsSessionReader Instance = new();

    public IReadOnlyList<WtsRawSessionEntry> EnumerateSessions() =>
        WindowsAccountManager.EnumerateWtsSessionsNative();

    public WtsStringQueryResult QuerySessionUserName(uint sessionId) =>
        WindowsAccountManager.QueryWtsStringNative(sessionId, 5);

    public WtsStringQueryResult QuerySessionDomainName(uint sessionId) =>
        WindowsAccountManager.QueryWtsStringNative(sessionId, 7);
}

/// <summary>
/// Testable abstraction over Win32 Netapi32/Wtsapi32 local account operations so integration tests
/// can inject failures at EVERY step (create, SID resolve, group add, enable, delete, WTS query) without touching real Windows users (CZ-01, CZ-03).
/// </summary>
public interface ILocalAccountBackend
{
    LocalAccountInfo InspectAccount(string username);
    void CreateDisabledStandardUser(string username, char[] passwordChars, string comment);
    SecurityIdentifier ResolveLocalUserSid(string username);
    void EnsureMemberOfBuiltinUsers(SecurityIdentifier userSid);
    void SetAccountDisabled(string username, bool disabled);
    void DeleteLocalUserRaw(string username);
    IReadOnlyList<ActiveWindowsSessionInfo> GetActiveSessionsForUser(string username);
}

public sealed class Win32LocalAccountBackend : ILocalAccountBackend
{
    private readonly IWtsSessionReader _sessionReader;

    public Win32LocalAccountBackend(IWtsSessionReader? sessionReader = null)
    {
        _sessionReader = sessionReader ?? Win32WtsSessionReader.Instance;
    }

    public LocalAccountInfo InspectAccount(string username) => WindowsAccountManager.InspectAccount(username);
    public void CreateDisabledStandardUser(string username, char[] passwordChars, string comment) => WindowsAccountManager.CreateDisabledStandardUserInternal(username, passwordChars, comment);
    public SecurityIdentifier ResolveLocalUserSid(string username) => WindowsAccountManager.ResolveLocalUserSid(username);
    public void EnsureMemberOfBuiltinUsers(SecurityIdentifier userSid) => WindowsAccountManager.EnsureMemberOfBuiltinUsersInternal(userSid);
    public void SetAccountDisabled(string username, bool disabled) => WindowsAccountManager.SetAccountDisabled(username, disabled);
    public void DeleteLocalUserRaw(string username) => WindowsAccountManager.DeleteLocalUserRawInternal(username);
    public IReadOnlyList<ActiveWindowsSessionInfo> GetActiveSessionsForUser(string username) => WindowsAccountManager.GetActiveSessionsForUser(username, _sessionReader);
}

/// <summary>
/// Manages local standard Windows accounts via native Netapi32 &amp; Wtsapi32 APIs (CZ-01, CZ-03).
/// R3 Hardening:
/// 1) NEVER hijacks, disables, enables, or deletes an existing unrelated Windows account!
/// 2) ALL post-creation steps (ResolveLocalUserSid, EnsureMemberOfBuiltinUsers, protection, manifest finalize, enable)
///    execute INSIDE one unified transactional try/catch so ANY step failure cleanly deletes the newly created account
///    with ZERO orphan accounts!
/// 3) PreflightValidateAccountDeletion performs 100% read-only checks (createdByClaudeZone, live SID match, non-admin,
///    zero active WTS sessions) BEFORE any cleanup tears down WFP or ACLs!
/// </summary>
public static class WindowsAccountManager
{
    private const uint NerrSuccess = 0;
    private const uint NerrUserExists = 2224;
    private const uint NerrUserNotFound = 2221;
    private const uint ErrorMemberInAlias = 1378;

    private const uint UserPrivUser = 1;
    private const uint UfScript = 0x0001;
    private const uint UfAccountDisable = 0x0002;
    private const uint UfNormalAccount = 0x0200;
    private const uint UfDontExpirePasswd = 0x10000;

    public static readonly ILocalAccountBackend DefaultBackend = new Win32LocalAccountBackend();

    [StructLayout(LayoutKind.Sequential)]
    private struct UserInfo1
    {
        public IntPtr usri1_name;
        public IntPtr usri1_password;
        public uint usri1_password_age;
        public uint usri1_priv;
        public IntPtr usri1_home_dir;
        public IntPtr usri1_comment;
        public uint usri1_flags;
        public IntPtr usri1_script_path;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UserInfo1008
    {
        public uint usri1008_flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LocalGroupMembersInfo0
    {
        public IntPtr lgrmi0_sid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WtsSessionInfoW
    {
        public uint SessionId;
        public IntPtr WinStationName;
        public int State; // 0=Active, 1=Connected, 4=Disconnected
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserAdd(string? servername, uint level, ref UserInfo1 buf, out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetInfo(string? servername, string username, uint level, out IntPtr bufptr);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserSetInfo(string? servername, string username, uint level, ref UserInfo1008 buf, out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserDel(string? servername, string username);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupAddMembers(string? servername, string groupname, uint level, ref LocalGroupMembersInfo0 buf, uint totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetLocalGroups(string? servername, string username, uint level, uint flags, out IntPtr bufptr, uint prefmaxlen, out uint entriesread, out uint totalentries);

    [DllImport("netapi32.dll")]
    private static extern uint NetApiBufferFree(IntPtr buffer);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSEnumerateSessionsW(IntPtr hServer, uint reserved, uint version, out IntPtr ppSessionInfo, out uint pCount);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformationW(IntPtr hServer, uint sessionId, int wtsInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    public static void ValidateAccountName(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
            throw new ArgumentException("专用账户名称不能为空。");
        if (username.Length > 20)
            throw new ArgumentException("Windows 本地账户名长度不得超过 20 个字符。");
        if (username.IndexOfAny(['"', '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '@', ' ']) >= 0)
            throw new ArgumentException("专用账户名称包含 Windows 禁止字符或空格。");
        if (username.EndsWith('.'))
            throw new ArgumentException("专用账户名称不能以句点结尾。");

        var reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount", "SYSTEM", "NETWORK SERVICE", "LOCAL SERVICE"
        };
        if (reserved.Contains(username))
            throw new ArgumentException($"不能使用系统保留账户名：{username}");
    }

    public static SecurityIdentifier ResolveLocalUserSid(string username)
    {
        var account = new NTAccount(System.Environment.MachineName, username);
        return (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
    }

    public static LocalAccountInfo InspectAccount(string username)
    {
        var rc = NetUserGetInfo(null, username, 1, out var ptr);
        if (rc == NerrUserNotFound)
        {
            return new LocalAccountInfo(username, "", Exists: false, IsDisabled: false, IsAdministrator: false, IsInBuiltinUsers: false);
        }
        if (rc != NerrSuccess)
        {
            throw new Win32Exception((int)rc, $"查询本地账户 '{username}' 失败（NetUserGetInfo={rc}）。");
        }

        try
        {
            var info = Marshal.PtrToStructure<UserInfo1>(ptr);
            var isDisabled = (info.usri1_flags & UfAccountDisable) != 0;
            var sid = ResolveLocalUserSid(username).Value;
            var groups = GetLocalGroupNames(username);
            var adminGroupName = ResolveWellKnownGroupShortName(WellKnownSidType.BuiltinAdministratorsSid);
            var usersGroupName = ResolveWellKnownGroupShortName(WellKnownSidType.BuiltinUsersSid);

            var isAdmin = info.usri1_priv == 2 ||
                          groups.Contains(adminGroupName) ||
                          groups.Contains("Administrators");
            var inUsers = groups.Contains(usersGroupName) ||
                          groups.Contains("Users");

            return new LocalAccountInfo(username, sid, Exists: true, IsDisabled: isDisabled, IsAdministrator: isAdmin, IsInBuiltinUsers: inUsers);
        }
        finally
        {
            NetApiBufferFree(ptr);
        }
    }

    /// <summary>
    /// Strict Protect-Before-Enable transactional provisioning (CZ-01).
    /// Covers EVERY post-create step (SID resolve, Users group, protection, pre-enable hook, enable, post-enable finalize)
    /// inside ONE rollback boundary so NO step failure can leave an orphan account!
    /// </summary>
    public static AccountProvisionResult ProvisionNewProtectedStandardAccount(
        AccountCreationPlan plan,
        char[] passwordChars,
        Func<SecurityIdentifier, bool> applyAndVerifyProtection,
        Action<SecurityIdentifier>? rollbackProtectionOnFailure = null,
        Action<SecurityIdentifier>? afterEnableFinalize = null,
        ILocalAccountBackend? backend = null,
        Action<string>? onRollbackError = null,
        Action<SecurityIdentifier>? onAccountCreatedAndSidResolved = null)
    {
        backend ??= DefaultBackend;
        ValidateAccountName(plan.Username);
        if (passwordChars is null || passwordChars.Length < 6)
            throw new ArgumentException("专用账户登录密码长度至少需要 6 位字符（且需符合系统密码策略）。");

        // CZ-01 hard gate: NEVER hijack, disable, enable, or alter an existing Windows user!
        var existing = backend.InspectAccount(plan.Username);
        if (existing.Exists)
        {
            throw new InvalidOperationException(
                $"安全拦截（CZ-01）：本地账户 '{plan.Username}'（SID={existing.Sid}）已存在。为防止接管或锁死既有用户，禁止复用同名存量账户；请更换全新专用账户名。");
        }

        var accountCreatedInThisTx = false;
        var accountEnabledInThisTx = false;
        SecurityIdentifier? createdSid = null;

        try
        {
            backend.CreateDisabledStandardUser(plan.Username, passwordChars, plan.Comment);
            accountCreatedInThisTx = true;

            createdSid = backend.ResolveLocalUserSid(plan.Username);
            // R5 Item A (CZ-45): persist verified WorkSid & ownership IMMEDIATELY after SID resolution,
            // BEFORE EnsureMemberOfBuiltinUsers, so early-stage failure + delete failure can still resume safely!
            onAccountCreatedAndSidResolved?.Invoke(createdSid);

            backend.EnsureMemberOfBuiltinUsers(createdSid);

            var protectedOk = applyAndVerifyProtection(createdSid);
            if (!protectedOk)
            {
                throw new InvalidOperationException("专用账户目录 ACL 或 WFP 阻断规则回读验真未通过，已回滚本次新建账户。");
            }

            backend.SetAccountDisabled(plan.Username, disabled: false);
            accountEnabledInThisTx = true;

            afterEnableFinalize?.Invoke(createdSid);

            return new AccountProvisionResult(plan.Username, createdSid.Value, CreatedNew: true, OriginallyDisabled: false, ProtectionVerified: true, Enabled: true);
        }
        catch
        {
            // Strict ordered rollback (CZ-01, CZ-45): re-disable -> undo protection -> delete ONLY our newly created account,
            // AND report EVERY rollback exception or residual account back to caller (NEVER swallow silently)!
            if (accountEnabledInThisTx)
            {
                try { backend.SetAccountDisabled(plan.Username, disabled: true); }
                catch (Exception rex) { onRollbackError?.Invoke($"回滚禁用新建账户 '{plan.Username}' 失败：{rex.Message}"); }
            }
            if (createdSid is not null)
            {
                try { rollbackProtectionOnFailure?.Invoke(createdSid); }
                catch (Exception rex) { onRollbackError?.Invoke($"回滚账户保护规则失败：{rex.Message}"); }
            }
            if (accountCreatedInThisTx)
            {
                try
                {
                    if (createdSid is not null)
                        DeleteLocalUserByVerifiedSid(plan.Username, createdSid.Value, createdByClaudeZone: true, backend);
                    else
                        backend.DeleteLocalUserRaw(plan.Username);
                }
                catch (Exception rex)
                {
                    onRollbackError?.Invoke($"回滚删除新建账户 '{plan.Username}' 失败：{rex.Message}");
                }

                // Mandatory post-rollback account readback (CZ-45)
                try
                {
                    var postAcct = backend.InspectAccount(plan.Username);
                    if (postAcct.Exists)
                    {
                        onRollbackError?.Invoke(
                            $"回滚复核异常（CZ-45）：新建账户 '{plan.Username}'（SID={postAcct.Sid}，Disabled={postAcct.IsDisabled}）在回滚后仍然存在！");
                    }
                }
                catch (Exception rex)
                {
                    onRollbackError?.Invoke($"回滚后无法复核新建账户 '{plan.Username}' 状态：{rex.Message}");
                }
            }
            throw;
        }
    }

    /// <summary>
    /// 100% read-only pre-flight validator before ANY cleanup write occurs (CZ-03).
    /// </summary>
    public static AccountDeletionPreflight PreflightValidateAccountDeletion(
        string username,
        string expectedSid,
        bool createdByClaudeZone,
        ILocalAccountBackend? backend = null)
    {
        backend ??= DefaultBackend;
        try { ValidateAccountName(username); }
        catch (Exception ex) { return new AccountDeletionPreflight(false, false, null, ex.Message); }

        if (!createdByClaudeZone)
            return new AccountDeletionPreflight(false, true, null, $"安全拦截（CZ-01/CZ-03）：账户 '{username}' 非本软件新建，严禁删除。");

        LocalAccountInfo info;
        try { info = backend.InspectAccount(username); }
        catch (Exception ex)
        {
            return new AccountDeletionPreflight(false, true, null,
                $"安全拦截（CZ-03）：无法查询账户 '{username}' 状态（{ex.Message}），未知状态下禁止继续清理。");
        }

        if (!info.Exists)
            return new AccountDeletionPreflight(true, AccountExists: false, null, null);

        if (!string.Equals(info.Sid, expectedSid, StringComparison.OrdinalIgnoreCase))
            return new AccountDeletionPreflight(false, true, info.Sid,
                $"安全拦截（CZ-03）：账户 '{username}' 当前 SID（{info.Sid}）与清单记录（{expectedSid}）不匹配（可能已被重建），严禁删除！");

        if (info.IsAdministrator)
            return new AccountDeletionPreflight(false, true, info.Sid, $"安全拦截（CZ-03）：账户 '{username}' 属于管理员组，严禁删除。");

        IReadOnlyList<ActiveWindowsSessionInfo> activeSessions;
        try
        {
            activeSessions = backend.GetActiveSessionsForUser(username);
        }
        catch (Exception ex)
        {
            return new AccountDeletionPreflight(false, true, info.Sid,
                $"安全拦截（CZ-03）：无法枚举账户 '{username}' 的活跃 WTS 会话（{ex.Message}），未知会话状态下禁止删除账户。");
        }

        if (activeSessions.Count > 0)
            return new AccountDeletionPreflight(false, true, info.Sid,
                $"安全拦截（CZ-03）：账户 '{username}' 仍有活跃登录会话（Session={string.Join(",", activeSessions.Select(s => s.SessionId))}），请先彻底注销后再执行清理。");

        return new AccountDeletionPreflight(true, AccountExists: true, info.Sid, null);
    }

    public static void DeleteLocalUserByVerifiedSid(
        string username,
        string expectedSid,
        bool createdByClaudeZone,
        ILocalAccountBackend? backend = null)
    {
        backend ??= DefaultBackend;
        var check = PreflightValidateAccountDeletion(username, expectedSid, createdByClaudeZone, backend);
        if (!check.Allowed)
            throw new InvalidOperationException(check.BlockingReason ?? "账户删除预检未通过。");
        if (!check.AccountExists)
            return;

        backend.DeleteLocalUserRaw(username);
    }

    public static void SetAccountDisabled(string username, bool disabled)
    {
        var rc = NetUserGetInfo(null, username, 1, out var ptr);
        if (rc != NerrSuccess)
            throw new Win32Exception((int)rc, $"读取账户 '{username}' 状态失败（{rc}）。");

        uint flags;
        try { flags = Marshal.PtrToStructure<UserInfo1>(ptr).usri1_flags; }
        finally { NetApiBufferFree(ptr); }

        if (disabled) flags |= UfAccountDisable;
        else flags &= ~UfAccountDisable;

        var update = new UserInfo1008 { usri1008_flags = flags };
        var setRc = NetUserSetInfo(null, username, 1008, ref update, out _);
        if (setRc != NerrSuccess)
            throw new Win32Exception((int)setRc, $"更新账户 '{username}' 启用状态失败（NetUserSetInfo={setRc}）。");
    }

    public static IReadOnlyList<ActiveWindowsSessionInfo> GetActiveSessionsForUser(string username) =>
        GetActiveSessionsForUser(username, sessionReader: null);

    /// <summary>
    /// Fail-closed active session inspector (R5 Item B / CZ-03):
    /// Distinguishes (1) confirmed user-less session (API succeeded with empty string),
    /// (2) confirmed user-owned session, and (3) per-session username query failure (throws Win32Exception,
    /// NEVER silently falls back to empty string!).
    /// </summary>
    public static IReadOnlyList<ActiveWindowsSessionInfo> GetActiveSessionsForUser(
        string username,
        IWtsSessionReader? sessionReader)
    {
        var reader = sessionReader ?? Win32WtsSessionReader.Instance;
        var sessions = reader.EnumerateSessions();
        var list = new List<ActiveWindowsSessionInfo>();

        foreach (var s in sessions)
        {
            // Non-occupancy WinStation states: 5=Idle, 6=Listen (e.g. RDP-Tcp), 7=Reset, 8=Down, 9=Init.
            // All occupancy states (0=Active, 1=Connected, 2=ConnectQuery, 3=Shadow, 4=Disconnected)
            // and any unknown future state MUST have their session user verified fail-closed.
            if (s.State is 5 or 6 or 7 or 8 or 9)
                continue;

            var userRes = reader.QuerySessionUserName(s.SessionId);
            if (!userRes.Succeeded)
            {
                throw new Win32Exception(
                    userRes.Win32ErrorCode,
                    $"无法查询候选会话所属用户（SessionId={s.SessionId}, State={s.State}, Win32={userRes.Win32ErrorCode}），拒绝在会话归属不明状态下继续操作。");
            }

            if (string.IsNullOrEmpty(userRes.Value))
                continue;

            if (string.Equals(userRes.Value, username, StringComparison.OrdinalIgnoreCase))
            {
                // Domain is informational once user match is already confirmed; never fail-open on domain lookup error.
                var domRes = reader.QuerySessionDomainName(s.SessionId);
                var domain = domRes.Succeeded ? domRes.Value : "";
                list.Add(new ActiveWindowsSessionInfo(s.SessionId, userRes.Value, domain, s.State));
            }
        }

        return list;
    }

    internal static IReadOnlyList<WtsRawSessionEntry> EnumerateWtsSessionsNative()
    {
        var list = new List<WtsRawSessionEntry>();
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var ptr, out var count) || ptr == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            // CZ-03: NEVER silently return empty list when WTS enumeration fails!
            throw new Win32Exception(err, $"WTSEnumerateSessionsW 失败（Win32={err}），无法确认是否存在活跃登录会话。");
        }
        try
        {
            var stride = Marshal.SizeOf<WtsSessionInfoW>();
            for (var i = 0; i < count; i++)
            {
                var s = Marshal.PtrToStructure<WtsSessionInfoW>(IntPtr.Add(ptr, i * stride));
                list.Add(new WtsRawSessionEntry(s.SessionId, s.State));
            }
        }
        finally { WTSFreeMemory(ptr); }
        return list;
    }

    internal static WtsStringQueryResult QueryWtsStringNative(uint sessionId, int infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, infoClass, out var buf, out var bytes))
        {
            var err = Marshal.GetLastWin32Error();
            return new WtsStringQueryResult(Succeeded: false, Value: "", Win32ErrorCode: err);
        }
        if (buf == IntPtr.Zero)
            return new WtsStringQueryResult(Succeeded: true, Value: "", Win32ErrorCode: 0);
        try
        {
            var value = bytes > 0 ? Marshal.PtrToStringUni(buf) ?? "" : "";
            return new WtsStringQueryResult(Succeeded: true, Value: value, Win32ErrorCode: 0);
        }
        finally { WTSFreeMemory(buf); }
    }

    private static HashSet<string> GetLocalGroupNames(string username)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rc = NetUserGetLocalGroups(null, username, 0, 0, out var ptr, 0xFFFFFFFF, out var read, out _);
        if (rc != NerrSuccess || ptr == IntPtr.Zero) return set;
        try
        {
            for (var i = 0; i < read; i++)
            {
                var namePtr = Marshal.ReadIntPtr(ptr, i * IntPtr.Size);
                var name = Marshal.PtrToStringUni(namePtr);
                if (!string.IsNullOrEmpty(name)) set.Add(name);
            }
        }
        finally { NetApiBufferFree(ptr); }
        return set;
    }

    private static string ResolveWellKnownGroupShortName(WellKnownSidType sidType)
    {
        var sid = new SecurityIdentifier(sidType, null);
        var name = ((NTAccount)sid.Translate(typeof(NTAccount))).Value;
        var slash = name.IndexOf('\\');
        return slash >= 0 ? name[(slash + 1)..] : name;
    }

    internal static void DeleteLocalUserRawInternal(string username)
    {
        var rc = NetUserDel(null, username);
        if (rc != NerrSuccess && rc != NerrUserNotFound)
            throw new Win32Exception((int)rc, $"删除本地账户 '{username}' 失败（NetUserDel={rc}）。");
    }

    internal static void CreateDisabledStandardUserInternal(string username, char[] passwordChars, string comment)
    {
        var namePtr = IntPtr.Zero;
        var commentPtr = IntPtr.Zero;
        var pwdBuffer = new char[passwordChars.Length + 1];
        Array.Copy(passwordChars, pwdBuffer, passwordChars.Length);
        pwdBuffer[passwordChars.Length] = '\0';
        var pwdHandle = GCHandle.Alloc(pwdBuffer, GCHandleType.Pinned);

        try
        {
            namePtr = Marshal.StringToHGlobalUni(username);
            commentPtr = Marshal.StringToHGlobalUni(comment);

            var info = new UserInfo1
            {
                usri1_name = namePtr,
                usri1_password = pwdHandle.AddrOfPinnedObject(),
                usri1_priv = UserPrivUser,
                usri1_home_dir = IntPtr.Zero,
                usri1_comment = commentPtr,
                usri1_flags = UfScript | UfNormalAccount | UfDontExpirePasswd | UfAccountDisable,
                usri1_script_path = IntPtr.Zero
            };

            var rc = NetUserAdd(null, 1, ref info, out _);
            if (rc == NerrUserExists)
                throw new InvalidOperationException($"安全拦截（CZ-01）：并发竞争检测到账户 '{username}' 已存在，已中止。");
            if (rc != NerrSuccess)
                throw new Win32Exception((int)rc, $"创建本地标准账户 '{username}' 失败（NetUserAdd={rc}，请确认管理员权限及密码复杂度要求）。");
        }
        finally
        {
            Array.Clear(pwdBuffer, 0, pwdBuffer.Length);
            if (pwdHandle.IsAllocated) pwdHandle.Free();
            if (namePtr != IntPtr.Zero) Marshal.FreeHGlobal(namePtr);
            if (commentPtr != IntPtr.Zero) Marshal.FreeHGlobal(commentPtr);
        }
    }

    internal static void EnsureMemberOfBuiltinUsersInternal(SecurityIdentifier userSid)
    {
        var usersGroupName = ResolveWellKnownGroupShortName(WellKnownSidType.BuiltinUsersSid);
        var sidBytes = new byte[userSid.BinaryLength];
        userSid.GetBinaryForm(sidBytes, 0);
        var sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
        try
        {
            Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
            var member = new LocalGroupMembersInfo0 { lgrmi0_sid = sidPtr };
            var rc = NetLocalGroupAddMembers(null, usersGroupName, 0, ref member, 1);
            if (rc != NerrSuccess && rc != ErrorMemberInAlias)
                throw new Win32Exception((int)rc, $"将新建专用账户加入标准 Users 组失败（NetLocalGroupAddMembers={rc}）。");
        }
        finally
        {
            Marshal.FreeHGlobal(sidPtr);
        }
    }
}
