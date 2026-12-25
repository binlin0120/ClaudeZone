using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ClaudeZone.Core.Accounts;

public sealed record ExposedDirectoryEntry(
    string Path,
    string Kind,
    bool HasBroadUsersReadAccess,
    bool HasWorkSidExplicitDeny,
    string? ScanError = null);

public sealed record SharedAclAuditResult(
    string SharedRootPath,
    int ScannedFiles,
    int ScannedDirectories,
    string[] MissingInheritanceItems,
    string[] ConflictingExplicitAceItems,
    string[] ReparsePointBlockedItems,
    string[] BoundaryEscapeBlockedItems,
    int RepairedItems,
    bool VerifiedAfterRepair);

/// <summary>
/// Hardened Unique Shared Folder & WorkSID Isolation Manager (CZ-02, CZ-03, CZ-07, CZ-17, R11).
/// Key hardening guarantees:
/// - Rejects volume roots (D:\), OS directories, user profile roots, product install dir, and overlapping paths as SharedFolder!
/// - Refuses to blindly overwrite an existing non-empty directory's DACL unless empty/dedicated & pre-journaled!
/// - Uses handle-based final path verification (GetFinalPathNameByHandleW + FILE_FLAG_OPEN_REPARSE_POINT) to block TOCTOU symlink swaps!
/// - VerifyUniqueSharedFolderAcl checks AuthenticatedUsers + Users + Everyone + inheritance flags + extraneous Allow ACEs!
/// - Repair strips conflicting explicit non-inherited ACEs, restores inheritance, AND re-verifies effective access!
/// - Precise rollback restores exact pre-journaled SDDL or removes ONLY the exact WorkSID Deny ACE added by ClaudeZone!
/// </summary>
public static class SharedFolderIsolator
{
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileAttributeReparsePoint = 0x00000400;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        StringBuilder lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public ulong CreationTime;
        public ulong LastAccessTime;
        public ulong LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    private static readonly HashSet<string> SystemCriticalRootFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows", "Program Files", "Program Files (x86)", "ProgramData", "Users",
        "$Recycle.Bin", "System Volume Information", "PerfLogs", "Recovery",
        "Documents and Settings", "MSOCache", "Intel", "AMD", "ClaudeZone"
    };

    private const FileSystemRights WorkDenyRights =
        FileSystemRights.ReadData |
        FileSystemRights.ListDirectory |
        FileSystemRights.Write |
        FileSystemRights.AppendData |
        FileSystemRights.ReadExtendedAttributes |
        FileSystemRights.WriteExtendedAttributes |
        FileSystemRights.ExecuteFile |
        FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ReadAttributes;

    public static bool IsVolumeRoot(string fullPath)
    {
        var norm = Path.GetFullPath(fullPath).TrimEnd('\\');
        var root = (Path.GetPathRoot(norm) ?? "").TrimEnd('\\');
        return norm.Length > 0 && string.Equals(norm, root, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsProtectedOsPath(string fullPath)
    {
        var normalized = Path.GetFullPath(fullPath).TrimEnd('\\');
        var sysDrive = (Path.GetPathRoot(System.Environment.SystemDirectory) ?? "C:\\").TrimEnd('\\');

        if (string.Equals(normalized, sysDrive, StringComparison.OrdinalIgnoreCase))
            return true;

        if (normalized.StartsWith(sysDrive + "\\", StringComparison.OrdinalIgnoreCase))
        {
            var rel = normalized[(sysDrive.Length + 1)..];
            var firstSegment = rel.Split('\\', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (SystemCriticalRootFolders.Contains(firstSegment))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Validates whether a candidate path is safe to designate as the Unique Shared Folder (CZ-02).
    /// Rejects: volume roots (D:\), OS directories, user profile directories, ProgramData/product directories,
    /// UNC paths, traversal segments, and non-empty pre-existing directories (unless explicitly empty/new).
    /// </summary>
    public static void ValidateCandidateSharedFolderPath(string candidatePath, IEnumerable<string>? blockedOverlapPaths = null, bool allowExistingEmptyDirectory = true)
    {
        AssertNoReparsePointInPath(candidatePath);
        var full = Path.GetFullPath(candidatePath).TrimEnd('\\');

        if (IsVolumeRoot(full))
            throw new InvalidOperationException($"安全拦截（CZ-02）：禁止将整个磁盘卷根目录（{full}\\）设为共享文件夹，请指定独立专用子目录。");

        if (IsProtectedOsPath(full))
            throw new InvalidOperationException($"安全拦截（CZ-02）：禁止将系统核心目录（{full}）设为共享文件夹。");

        var userProfile = Path.GetFullPath(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile)).TrimEnd('\\');
        if (PathsOverlap(full, userProfile))
            throw new InvalidOperationException($"安全拦截（CZ-02）：共享文件夹不得与主账户个人目录（{userProfile}）重叠。");

        var appBase = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd('\\');
        if (PathsOverlap(full, appBase))
            throw new InvalidOperationException($"安全拦截（CZ-02）：共享文件夹不得与程序安装目录（{appBase}）重叠，禁止将可执行程序置于双账户可写目录。");

        var progData = Path.GetFullPath(ProductConstants.ProtectedProgramDataRoot).TrimEnd('\\');
        if (PathsOverlap(full, progData))
            throw new InvalidOperationException("安全拦截（CZ-02）：共享文件夹不得与受保护清单目录重叠。");

        if (blockedOverlapPaths is not null)
        {
            foreach (var b in blockedOverlapPaths)
            {
                if (!string.IsNullOrWhiteSpace(b) && PathsOverlap(full, Path.GetFullPath(b).TrimEnd('\\')))
                    throw new InvalidOperationException($"安全拦截（CZ-02）：路径 '{full}' 与受限路径 '{b}' 存在重叠。");
            }
        }

        if (Directory.Exists(full))
        {
            if (!allowExistingEmptyDirectory || Directory.EnumerateFileSystemEntries(full).Any())
            {
                throw new InvalidOperationException(
                    $"安全拦截（CZ-02）：目标共享目录 '{full}' 已存在或非空，为防止覆盖既有权限，请指定尚未创建的新目录（或空专用子目录）。");
            }
        }
    }

    /// <summary>
    /// Unified strict validator for explicit WorkSID isolation targets (CZ-02):
    /// Rejects volume roots (D:\), protected OS paths, user profile root, app dir, ProgramData, and ANY overlap with sharedFolderPath!
    /// </summary>
    public static void ValidateIsolationTargetPath(string candidatePath, string sharedFolderPath)
    {
        AssertNoReparsePointInPath(candidatePath);
        var full = Path.GetFullPath(candidatePath).TrimEnd('\\');
        if (IsVolumeRoot(full))
            throw new InvalidOperationException($"安全拦截（CZ-02）：禁止直接对整块磁盘卷根目录（{full}\\）写入拒绝规则，请指定明确的非系统独立子目录。");
        if (IsProtectedOsPath(full))
            throw new InvalidOperationException($"安全拦截（CZ-02）：禁止将系统核心目录（{full}）列入隔离目标。");

        var appBase = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd('\\');
        if (PathsOverlap(full, appBase))
            throw new InvalidOperationException($"安全拦截（CZ-02）：隔离目录 '{full}' 不得与程序安装目录重叠。");

        var progData = Path.GetFullPath(ProductConstants.ProtectedProgramDataRoot).TrimEnd('\\');
        if (PathsOverlap(full, progData))
            throw new InvalidOperationException("安全拦截（CZ-02）：隔离目录不得与受保护清单目录重叠。");

        if (!string.IsNullOrWhiteSpace(sharedFolderPath) && PathsOverlap(full, Path.GetFullPath(sharedFolderPath).TrimEnd('\\')))
            throw new InvalidOperationException($"安全拦截（CZ-02）：隔离目录 '{full}' 与唯一共享文件夹 '{sharedFolderPath}' 存在父子或同路径重叠！");

        if (!Directory.Exists(full))
            throw new DirectoryNotFoundException($"隔离目标目录不存在：{full}");
    }

    /// <summary>
    /// Restores exact original SDDL for pre-existing empty directories, deletes newly created empty dirs,
    /// or removes ONLY ClaudeZone's exact WorkSID Deny ACE (CZ-02, CZ-03).
    /// </summary>
    public static bool RestoreFromJournalEntry(AclRollbackEntry entry, SecurityIdentifier workSid)
    {
        var full = Path.GetFullPath(entry.Path);
        if (string.Equals(entry.Kind, "WorkSidDeny", StringComparison.OrdinalIgnoreCase))
        {
            return RemoveExactClaudeZoneWorkSidDeny(full, workSid);
        }
        if (string.Equals(entry.Kind, "SharedFolder", StringComparison.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(full)) return true;
            VerifyHandleNoReparseAndWithinRoot(full, full);
            if (!entry.ExistedBefore)
            {
                if (!Directory.EnumerateFileSystemEntries(full).Any())
                {
                    Directory.Delete(full, recursive: false);
                    return true;
                }
                return false;
            }
            if (!string.IsNullOrWhiteSpace(entry.OriginalSddl))
            {
                var info = new DirectoryInfo(full);
                var origSd = new CommonSecurityDescriptor(isContainer: true, isDS: false, entry.OriginalSddl);
                var acl = info.GetAccessControl(AccessControlSections.Access);
                foreach (FileSystemAccessRule existing in acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
                    acl.RemoveAccessRuleSpecific(existing);

                var wasProtected = (origSd.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;
                acl.SetAccessRuleProtection(isProtected: wasProtected, preserveInheritance: false);
                if (origSd.DiscretionaryAcl is not null)
                {
                    foreach (GenericAce ace in origSd.DiscretionaryAcl)
                    {
                        if (ace.IsInherited) continue;
                        if (ace is CommonAce ca && ca.SecurityIdentifier is not null)
                        {
                            var rights = (FileSystemRights)ca.AccessMask;
                            var inh = InheritanceFlags.None;
                            if ((ca.AceFlags & AceFlags.ContainerInherit) != 0) inh |= InheritanceFlags.ContainerInherit;
                            if ((ca.AceFlags & AceFlags.ObjectInherit) != 0) inh |= InheritanceFlags.ObjectInherit;
                            var prop = PropagationFlags.None;
                            if ((ca.AceFlags & AceFlags.InheritOnly) != 0) prop |= PropagationFlags.InheritOnly;
                            if ((ca.AceFlags & AceFlags.NoPropagateInherit) != 0) prop |= PropagationFlags.NoPropagateInherit;
                            var type = ca.AceQualifier == AceQualifier.AccessDenied ? AccessControlType.Deny : AccessControlType.Allow;
                            acl.AddAccessRule(new FileSystemAccessRule(ca.SecurityIdentifier, rights, inh, prop, type));
                        }
                    }
                }
                info.SetAccessControl(acl);
                return true;
            }
        }
        return false;
    }

    public static bool PathsOverlap(string pathA, string pathB)
    {
        var a = pathA.TrimEnd('\\') + "\\";
        var b = pathB.TrimEnd('\\') + "\\";
        return a.StartsWith(b, StringComparison.OrdinalIgnoreCase) ||
               b.StartsWith(a, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Walks every segment and uses handle-based inspection (FILE_FLAG_OPEN_REPARSE_POINT + GetFinalPathNameByHandleW)
    /// to verify zero Symlink/Junction/ReparsePoint and strict boundary containment (CZ-07).
    /// </summary>
    public static void AssertNoReparsePointInPath(string targetPath, string? mustStayUnderRoot = null)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
            throw new ArgumentException("路径不能为空。");
        if (targetPath.Contains("..", StringComparison.Ordinal))
            throw new InvalidOperationException("检测到非法路径穿越片段（..），已拒绝。");

        var full = Path.GetFullPath(targetPath);
        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root) || full.StartsWith(@"\\", StringComparison.Ordinal))
            throw new ArgumentException("必须使用本地固定磁盘绝对路径，禁止 UNC 网络路径。");

        var trimmed = full.TrimEnd('\\');
        var current = root.TrimEnd('\\');
        var normReqRoot = string.IsNullOrWhiteSpace(mustStayUnderRoot)
            ? null
            : Path.GetFullPath(mustStayUnderRoot).TrimEnd('\\');

        if (trimmed.Length > current.Length)
        {
            var parts = trimmed[(current.Length + 1)..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
            foreach (var part in parts)
            {
                current = current + "\\" + part;
                if (Directory.Exists(current) || File.Exists(current))
                {
                    // Check EVERY ancestor segment for ReparsePoint, and enforce boundary containment
                    // once we reach or descend inside mustStayUnderRoot (or on the final target)!
                    var enforceRoot = normReqRoot is not null &&
                        (string.Equals(current, trimmed, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(current, normReqRoot, StringComparison.OrdinalIgnoreCase) ||
                         current.StartsWith(normReqRoot + "\\", StringComparison.OrdinalIgnoreCase))
                        ? normReqRoot
                        : null;
                    VerifyHandleNoReparseAndWithinRoot(current, enforceRoot);
                }
            }
        }
    }

    public static string VerifyHandleNoReparseAndWithinRoot(string existingPath, string? requiredRoot)
    {
        using var handle = CreateFileW(
            existingPath,
            dwDesiredAccess: 0, // Query metadata only, safe without write lock
            dwShareMode: 7,     // Read | Write | Delete
            IntPtr.Zero,
            dwCreationDisposition: 3, // OPEN_EXISTING
            FileFlagBackupSemantics | FileFlagOpenReparsePoint,
            IntPtr.Zero);

        if (handle.IsInvalid)
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"无法通过内核句柄核验对象 '{existingPath}'。");

        if (!GetFileInformationByHandle(handle, out var info))
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"无法读取对象句柄属性 '{existingPath}'。");

        if ((info.FileAttributes & FileAttributeReparsePoint) != 0)
            throw new InvalidOperationException($"安全拦截：对象 '{existingPath}' 是符号链接或目录联接（ReparsePoint），已拒绝。");

        var sb = new StringBuilder(1024);
        var len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
        if (len == 0 || len >= sb.Capacity)
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"无法解析规范句柄路径 '{existingPath}'。");

        var finalPath = NormalizeWin32FinalPath(sb.ToString());
        if (!string.IsNullOrWhiteSpace(requiredRoot))
        {
            var normRoot = Path.GetFullPath(requiredRoot).TrimEnd('\\');
            if (!string.Equals(finalPath.TrimEnd('\\'), normRoot, StringComparison.OrdinalIgnoreCase) &&
                !finalPath.StartsWith(normRoot + "\\", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"安全拦截（CZ-07）：对象句柄最终解析路径 '{finalPath}' 越出授权根目录 '{normRoot}'！");
            }
        }
        return finalPath;
    }

    public static AclRollbackEntry CapturePreChangeJournal(string path, string kind, SecurityIdentifier workSid)
    {
        var full = Path.GetFullPath(path);
        var existed = Directory.Exists(full);
        string? sddl = null;
        if (existed)
        {
            sddl = new DirectoryInfo(full).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        }
        return new AclRollbackEntry(full, kind, existed, sddl, workSid.Value, DateTimeOffset.UtcNow);
    }

    public static AclRollbackEntry ConfigureUniqueSharedFolder(
        string sharedFolderPath,
        SecurityIdentifier mainSid,
        SecurityIdentifier workSid,
        bool allowExistingEmptyDir = true)
    {
        ValidateCandidateSharedFolderPath(sharedFolderPath);
        var full = Path.GetFullPath(sharedFolderPath);
        var existed = Directory.Exists(full);
        if (existed && !allowExistingEmptyDir)
            throw new InvalidOperationException($"目录 '{full}' 已存在。");

        var journal = CapturePreChangeJournal(full, "SharedFolder", workSid);

        Directory.CreateDirectory(full);
        VerifyHandleNoReparseAndWithinRoot(full, full);

        var info = new DirectoryInfo(full);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        acl.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inheritAll, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, inheritAll, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(mainSid, FileSystemRights.FullControl, inheritAll, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(workSid, FileSystemRights.Modify, inheritAll, PropagationFlags.None, AccessControlType.Allow));

        info.SetAccessControl(acl);

        if (!VerifyUniqueSharedFolderAcl(full, mainSid, workSid))
            throw new InvalidOperationException("唯一共享文件夹 ACL 严格回读验真失败。");

        return journal;
    }

    internal static bool VerifyRestrictedDirectory(string path, SecurityIdentifier workSid)
    {
        AssertNoReparsePointInPath(path, path);
        var acl = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
        return acl.GetAccessRules(true, false, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
            .Any(r => r.IdentityReference.Equals(workSid) && r.AccessControlType == AccessControlType.Deny &&
                (r.FileSystemRights & WorkDenyRights) == WorkDenyRights && r.PropagationFlags == PropagationFlags.None &&
                r.InheritanceFlags == (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit));
    }

    /// <summary>
    /// Strict shared-root ACL verification (CZ-17):
    /// Checks inheritance protection, ZERO Deny ACEs, MainSID+WorkSID explicit OI|CI Modify/FullControl,
    /// ZERO broad Allow ACEs (Users, AuthenticatedUsers, Everyone), and ZERO unauthorized extraneous Allow SIDs!
    /// </summary>
    public static bool VerifyUniqueSharedFolderAcl(
        string sharedFolderPath,
        SecurityIdentifier mainSid,
        SecurityIdentifier workSid)
    {
        var full = Path.GetFullPath(sharedFolderPath);
        if (!Directory.Exists(full)) return false;

        var acl = new DirectoryInfo(full).GetAccessControl(AccessControlSections.Access);
        if (!acl.AreAccessRulesProtected) return false;

        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>()
            .ToArray();

        if (rules.Any(r => r.AccessControlType == AccessControlType.Deny))
            return false;

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var allowedIdentities = new HashSet<SecurityIdentifier> { systemSid, adminsSid, mainSid, workSid };

        // Reject AuthenticatedUsers, Users, Everyone, or ANY extraneous unauthorized third-party SID!
        if (rules.Any(r => r.AccessControlType == AccessControlType.Allow &&
                           r.IdentityReference is SecurityIdentifier sid &&
                           !allowedIdentities.Contains(sid)))
        {
            return false;
        }

        const InheritanceFlags requiredInherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        var hasMainAllow = rules.Any(r =>
            r.IdentityReference.Equals(mainSid) &&
            r.AccessControlType == AccessControlType.Allow &&
            r.PropagationFlags == PropagationFlags.None && (r.InheritanceFlags & requiredInherit) == requiredInherit &&
            (r.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify);

        var hasWorkAllow = rules.Any(r =>
            r.IdentityReference.Equals(workSid) &&
            r.AccessControlType == AccessControlType.Allow &&
            r.PropagationFlags == PropagationFlags.None && (r.InheritanceFlags & requiredInherit) == requiredInherit &&
            (r.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify);

        return hasMainAllow && hasWorkAllow;
    }

    public static AclRollbackEntry ApplyWorkSidDenyIsolation(string targetPath, SecurityIdentifier workSid)
    {
        AssertNoReparsePointInPath(targetPath);
        var full = Path.GetFullPath(targetPath);
        if (IsProtectedOsPath(full))
            throw new InvalidOperationException($"安全拦截：拒绝在系统必需路径 '{full}' 上添加拒绝规则。");
        if (!Directory.Exists(full))
            throw new DirectoryNotFoundException($"目标目录不存在：{full}");

        var journal = CapturePreChangeJournal(full, "WorkSidDeny", workSid);

        var info = new DirectoryInfo(full);
        var acl = info.GetAccessControl(AccessControlSections.Access);
        acl.AddAccessRule(new FileSystemAccessRule(
            workSid,
            WorkDenyRights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Deny));
        info.SetAccessControl(acl);
        return journal;
    }

    /// <summary>
    /// Precise rollback of ONLY the exact WorkSID Deny ACE added by ClaudeZone (CZ-03).
    /// Matches exact WorkSid + exact WorkDenyRights + ContainerInherit|ObjectInherit so unrelated pre-existing rules are untouched.
    /// </summary>
    public static bool RemoveExactClaudeZoneWorkSidDeny(string targetPath, SecurityIdentifier workSid)
    {
        var full = Path.GetFullPath(targetPath);
        if (!Directory.Exists(full)) return false;

        var info = new DirectoryInfo(full);
        var acl = info.GetAccessControl(AccessControlSections.Access);
        var exactRule = new FileSystemAccessRule(
            workSid,
            WorkDenyRights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Deny);

        var existedBefore = acl.GetAccessRules(true, false, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>()
            .Any(r => r.IdentityReference.Equals(workSid) &&
                      r.AccessControlType == AccessControlType.Deny &&
                      r.FileSystemRights == WorkDenyRights &&
                      r.InheritanceFlags == (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit));

        if (!existedBefore) return false;

        acl.RemoveAccessRuleSpecific(exactRule);
        info.SetAccessControl(acl);
        return true;
    }

    /// <summary>
    /// Hardened handle-verified audit & repair inside the authorized shared root (CZ-07, CZ-17).
    /// When applyRepair=true:
    /// 1) Re-verifies every item via non-following kernel handle within authorized root;
    /// 2) Strips conflicting explicit ACEs AND restores inheritance;
    /// 3) Re-reads ACL to verify effective MainSID+WorkSID access and zero unauthorized third-party ACEs!
    /// </summary>
    public static SharedAclAuditResult AuditAndRepairSharedFolder(
        string authorizedSharedRoot,
        SecurityIdentifier mainSid,
        SecurityIdentifier workSid,
        bool applyRepair)
    {
        var root = Path.GetFullPath(authorizedSharedRoot).TrimEnd('\\');
        AssertNoReparsePointInPath(root, root);

        var missing = new List<string>();
        var explicitConflicts = new List<string>();
        var reparseBlocked = new List<string>();
        var boundaryBlocked = new List<string>();
        var scannedFiles = 0;
        var scannedDirs = 0;
        var repaired = 0;

        var queue = new Queue<DirectoryInfo>();
        queue.Enqueue(new DirectoryInfo(root));

        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            try { VerifyHandleNoReparseAndWithinRoot(current.FullName, root); }
            catch (InvalidOperationException) { boundaryBlocked.Add(current.FullName); continue; }

            foreach (var entry in current.EnumerateFileSystemInfos())
            {
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    reparseBlocked.Add(entry.FullName);
                    continue;
                }

                try { VerifyHandleNoReparseAndWithinRoot(entry.FullName, root); }
                catch (InvalidOperationException ex)
                {
                    if (ex.Message.Contains("ReparsePoint")) reparseBlocked.Add(entry.FullName);
                    else boundaryBlocked.Add(entry.FullName);
                    continue;
                }

                if (entry is DirectoryInfo subDir)
                {
                    scannedDirs++;
                    var sec = subDir.GetAccessControl(AccessControlSections.Access);
                    var (needsInherit, hasExplicitConflict) = InspectChildAcl(sec, mainSid, workSid);
                    if (needsInherit) missing.Add(subDir.FullName);
                    if (hasExplicitConflict) explicitConflicts.Add(subDir.FullName);

                    if ((needsInherit || hasExplicitConflict) && applyRepair)
                    {
                        VerifyHandleNoReparseAndWithinRoot(subDir.FullName, root);
                        RepairChildSecurity(sec);
                        subDir.SetAccessControl(sec);
                        var recheck = subDir.GetAccessControl(AccessControlSections.Access);
                        var (afterInh, afterExp) = InspectChildAcl(recheck, mainSid, workSid);
                        if (!afterInh && !afterExp) repaired++;
                    }
                    queue.Enqueue(subDir);
                }
                else if (entry is FileInfo file)
                {
                    scannedFiles++;
                    var sec = file.GetAccessControl(AccessControlSections.Access);
                    var (needsInherit, hasExplicitConflict) = InspectChildAcl(sec, mainSid, workSid);
                    if (needsInherit) missing.Add(file.FullName);
                    if (hasExplicitConflict) explicitConflicts.Add(file.FullName);

                    if ((needsInherit || hasExplicitConflict) && applyRepair)
                    {
                        VerifyHandleNoReparseAndWithinRoot(file.FullName, root);
                        RepairChildSecurity(sec);
                        file.SetAccessControl(sec);
                        var recheck = file.GetAccessControl(AccessControlSections.Access);
                        var (afterInh, afterExp) = InspectChildAcl(recheck, mainSid, workSid);
                        if (!afterInh && !afterExp) repaired++;
                    }
                }
            }
        }

        // CZ-17: Mandatory FULL second re-traversal after repair & strict requirement that ZERO reparse/boundary escapes exist!
        var verifiedOk = false;
        if (reparseBlocked.Count == 0 && boundaryBlocked.Count == 0 && VerifyUniqueSharedFolderAcl(root, mainSid, workSid))
        {
            if (!applyRepair)
            {
                verifiedOk = missing.Count == 0 && explicitConflicts.Count == 0;
            }
            else
            {
                var postMissing = 0;
                var postConflict = 0;
                var postBlocked = 0;
                var verifyQ = new Queue<DirectoryInfo>();
                verifyQ.Enqueue(new DirectoryInfo(root));
                while (verifyQ.Count > 0)
                {
                    var cur = verifyQ.Dequeue();
                    try { VerifyHandleNoReparseAndWithinRoot(cur.FullName, root); }
                    catch { postBlocked++; continue; }

                    foreach (var entry in cur.EnumerateFileSystemInfos())
                    {
                        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) { postBlocked++; continue; }
                        try { VerifyHandleNoReparseAndWithinRoot(entry.FullName, root); }
                        catch { postBlocked++; continue; }

                        FileSystemSecurity sec = entry is DirectoryInfo d
                            ? d.GetAccessControl(AccessControlSections.Access)
                            : ((FileInfo)entry).GetAccessControl(AccessControlSections.Access);
                        var (ni, ce) = InspectChildAcl(sec, mainSid, workSid);
                        if (ni) postMissing++;
                        if (ce) postConflict++;
                        if (entry is DirectoryInfo sub) verifyQ.Enqueue(sub);
                    }
                }
                verifiedOk = postBlocked == 0 && postMissing == 0 && postConflict == 0;
            }
        }

        return new SharedAclAuditResult(
            SharedRootPath: root,
            ScannedFiles: scannedFiles,
            ScannedDirectories: scannedDirs,
            MissingInheritanceItems: [.. missing],
            ConflictingExplicitAceItems: [.. explicitConflicts],
            ReparsePointBlockedItems: [.. reparseBlocked],
            BoundaryEscapeBlockedItems: [.. boundaryBlocked],
            RepairedItems: repaired,
            VerifiedAfterRepair: verifiedOk);
    }

    public static IReadOnlyList<ExposedDirectoryEntry> ScanExposedPersonalLocations(SecurityIdentifier? workSid = null)
    {
        var results = new List<ExposedDirectoryEntry>();
        var sysDrive = (Path.GetPathRoot(System.Environment.SystemDirectory) ?? "C:\\").TrimEnd('\\');

        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
            var root = drive.RootDirectory.FullName.TrimEnd('\\');

            if (!string.Equals(root, sysDrive, StringComparison.OrdinalIgnoreCase))
            {
                var (broad, denied, err) = InspectDirectoryExposure(drive.RootDirectory.FullName, workSid);
                results.Add(new ExposedDirectoryEntry(drive.RootDirectory.FullName, "非系统数据盘根目录", broad, denied, err));
            }
            else
            {
                try
                {
                    foreach (var dir in drive.RootDirectory.EnumerateDirectories())
                    {
                        if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (SystemCriticalRootFolders.Contains(dir.Name)) continue;

                        var (broad, denied, err) = InspectDirectoryExposure(dir.FullName, workSid);
                        results.Add(new ExposedDirectoryEntry(dir.FullName, "系统盘根目录非系统文件夹", broad, denied, err));
                    }
                }
                catch (Exception ex)
                {
                    results.Add(new ExposedDirectoryEntry(sysDrive + "\\", "系统盘根目录枚举异常", false, false, ex.Message));
                }
            }
        }
        return results;
    }

    private static (bool needsInherit, bool hasExplicitConflict) InspectChildAcl(
        FileSystemSecurity sec, SecurityIdentifier mainSid, SecurityIdentifier workSid)
    {
        var explicitRules = sec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>().ToArray();
        var allRules = sec.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>().ToArray();

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var allowed = new HashSet<SecurityIdentifier> { systemSid, adminsSid, mainSid, workSid };

        var hasDeny = allRules.Any(r => r.AccessControlType == AccessControlType.Deny);
        var hasThirdPartyAllow = allRules.Any(r =>
            r.AccessControlType == AccessControlType.Allow &&
            r.IdentityReference is SecurityIdentifier sid &&
            !allowed.Contains(sid));

        var mainOk = !hasDeny && allRules.Any(r =>
            r.IdentityReference.Equals(mainSid) &&
            r.AccessControlType == AccessControlType.Allow &&
            (r.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify);

        var workOk = !hasDeny && allRules.Any(r =>
            r.IdentityReference.Equals(workSid) &&
            r.AccessControlType == AccessControlType.Allow &&
            (r.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify);

        var needsInherit = sec.AreAccessRulesProtected || !mainOk || !workOk;
        var hasExplicitConflict = explicitRules.Length > 0 && (hasDeny || hasThirdPartyAllow || !mainOk || !workOk);
        return (needsInherit, hasExplicitConflict);
    }

    private static void RepairChildSecurity(FileSystemSecurity sec)
    {
        // Strip all explicit ACEs (including moved-in Deny or 3rd-party Allow ACEs) and re-enable inheritance cleanly!
        var explicitRules = sec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>().ToArray();
        foreach (var r in explicitRules)
            sec.RemoveAccessRuleSpecific(r);

        sec.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
    }

    private static (bool hasBroadRead, bool hasWorkDeny, string? error) InspectDirectoryExposure(string path, SecurityIdentifier? workSid)
    {
        try
        {
            var acl = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>().ToArray();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var authSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
            var worldSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);

            var broad = rules.Any(r =>
                r.AccessControlType == AccessControlType.Allow &&
                (r.IdentityReference.Equals(usersSid) || r.IdentityReference.Equals(authSid) || r.IdentityReference.Equals(worldSid)) &&
                (r.FileSystemRights & FileSystemRights.ReadData) != 0);

            var denied = workSid is not null && rules.Any(r =>
                r.AccessControlType == AccessControlType.Deny &&
                r.IdentityReference.Equals(workSid));

            return (broad, denied, null);
        }
        catch (Exception ex)
        {
            // CZ-17: Never silently convert ACL read failure into "not exposed"!
            return (false, false, ex.Message);
        }
    }

    private static string NormalizeWin32FinalPath(string raw)
    {
        if (raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            return @"\\" + raw[8..];
        if (raw.StartsWith(@"\\?\", StringComparison.Ordinal))
            return raw[4..];
        return raw;
    }
}
