using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace ClaudeZone.Core.Accounts;

// Only provision a fresh, still disabled local account. Never edit Default or an existing user's desktop.
public static class WorkDesktop
{
    internal const string JournalKind = "PublicDesktopList";
    private const string Marker = "desktop-v1.txt";
    internal static string Common => System.Environment.GetFolderPath(System.Environment.SpecialFolder.CommonDesktopDirectory);

    // The profile service validates the character count on the RPC boundary. On Windows 11
    // a larger buffer (e.g. 1024) is rejected with RPC_X_BAD_STUB_DATA before a path is returned.
    private const int ProfilePathChars = 260; // MAX_PATH, including the terminator

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CreateProfile(string sid, string name, [Out] StringBuilder path, uint size);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern bool DeleteProfileW(string sid, string? path, string? computer);

    internal delegate int CreateProfileCall(string sid, string name, StringBuilder path, uint size);

    internal static string CreateProfilePath(string sid, string name, CreateProfileCall create)
    {
        var path = new StringBuilder(ProfilePathChars);
        var result = create(sid, name, path, (uint)path.Capacity);
        if (result != 0) throw new IOException($"Windows 未能为新账户准备个人文件夹（0x{result:X8}）。");
        if (path.Length == 0 || path.Length >= ProfilePathChars || !Path.IsPathFullyQualified(path.ToString()))
            throw new IOException("Windows 没有返回完整的新账户目录。");
        return path.ToString();
    }

    internal static void Prepare(string name, SecurityIdentifier sid, string root, Action<string> created)
    {
        using var caller = WindowsIdentity.GetCurrent();
        if (WindowsAccountManager.InspectAccount(name) is not { IsDisabled: true, IsAdministrator: false } account ||
            account.Sid != sid.Value || caller.User == null || sid.Equals(caller.User)) throw new InvalidOperationException("专用账户状态已变化。");
        var profile = CreateProfilePath(sid.Value, name, CreateProfile);
        CheckProfile(sid, profile);
        created(profile);
        var desktop = Path.Combine(profile, "Desktop");
        SharedFolderIsolator.AssertNoReparsePointInPath(desktop, profile);
        Directory.CreateDirectory(desktop);
        if (!WriteLauncher(desktop, root, fresh: true)) throw new IOException("无法创建专用桌面入口。");
        WriteComputer(desktop);
        var local = Path.Combine(profile, "AppData", "Local", "ClaudeZone");
        SharedFolderIsolator.AssertNoReparsePointInPath(local, profile);
        Directory.CreateDirectory(local);
        using var marker = new FileStream(Path.Combine(local, Marker), FileMode.CreateNew, FileAccess.Write);
        marker.Write(Encoding.UTF8.GetBytes(sid.Value));
    }

    private static void CheckProfile(SecurityIdentifier sid, string profile)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid.Value);
        if (!Path.IsPathFullyQualified(profile) || SharedFolderIsolator.IsVolumeRoot(profile) ||
            !string.Equals(key?.GetValue("ProfileImagePath") as string, profile, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetDirectoryName(profile), Path.GetDirectoryName(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile)), StringComparison.OrdinalIgnoreCase) ||
            new[] { "Default", "Public", "Default User", "All Users", System.Environment.UserName }.Contains(Path.GetFileName(profile), StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("新账户的个人目录未通过核对。");
        SharedFolderIsolator.AssertNoReparsePointInPath(profile, profile);
    }

    internal static void UndoFreshProfile(SecurityIdentifier sid, string profile, string name)
    {
        CheckProfile(sid, profile);
        var user = WindowsAccountManager.InspectAccount(name);
        if (!user.IsDisabled || user.Sid != sid.Value || user.IsAdministrator || WindowsAccountManager.GetActiveSessionsForUser(name).Count != 0 ||
            !DeleteProfileW(sid.Value, profile, null)) throw new IOException("新建账户的个人目录未能回滚。");
    }

    internal static void WriteComputer(string desktop)
    {
        var path = Path.Combine(desktop, "此电脑.lnk");
        if (File.Exists(path)) return;
        var windows = System.Environment.GetFolderPath(System.Environment.SpecialFolder.Windows);
        var temp = Path.Combine(desktop, $".zone-{Guid.NewGuid():N}.lnk");
        try
        {
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
            dynamic link = shell.CreateShortcut(temp);
            link.TargetPath = Path.Combine(windows, "explorer.exe");
            link.Arguments = "shell:MyComputerFolder";
            link.IconLocation = Path.Combine(windows, "System32", "imageres.dll") + ",-109";
            link.Save();
            File.Move(temp, path);
        }
        finally { File.Delete(temp); }
    }

    // Run in the verified work session, never as the administrator. Only collect stock first-login
    // browser shortcuts, once. Keep the originals in a folder in the user's own Start menu.
    public static void RefreshPersonalLauncher(string root, string expectedSid)
    {
        using var caller = WindowsIdentity.GetCurrent();
        if (caller.User?.Value != expectedSid || new WindowsPrincipal(caller).IsInRole(WindowsBuiltInRole.Administrator)) return;
        var marker = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData), "ClaudeZone", Marker);
        if (!File.Exists(marker) || File.ReadAllText(marker) != expectedSid) return;
        var desktop = System.Environment.GetFolderPath(System.Environment.SpecialFolder.DesktopDirectory);
        if (!WriteLauncher(desktop, root) || File.Exists(marker + ".done")) return;
        var programs = System.Environment.GetFolderPath(System.Environment.SpecialFolder.Programs);
        if (!Directory.Exists(programs)) return;
        CollectBrowserLinks(desktop, Path.Combine(programs, "Claude Zone - 原桌面快捷方式"));
        using var done = new FileStream(marker + ".done", FileMode.CreateNew, FileAccess.Write);
    }

    internal static void CollectBrowserLinks(string desktop, string folder)
    {
        foreach (var (name, exe) in new[] { ("Microsoft Edge", "msedge.exe"), ("Google Chrome", "chrome.exe"), ("Firefox", "firefox.exe") })
        {
            var file = name + ".lnk";
            var source = Path.Combine(desktop, file);
            var dest = Path.Combine(folder, file);
            if (!File.Exists(source) || File.Exists(dest) || File.GetAttributes(source).HasFlag(FileAttributes.ReparsePoint)) continue;
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
            dynamic link = shell.CreateShortcut(source);
            if (!string.Equals(Path.GetFileName((string)link.TargetPath), exe, StringComparison.OrdinalIgnoreCase) ||
                !string.IsNullOrEmpty((string)link.Arguments)) continue;
            Directory.CreateDirectory(folder);
            File.Move(source, dest);
        }
    }

    public static bool WriteLauncher(string desktop, string root, bool fresh = false)
    {
        var cli = Path.Combine(root, "ClaudeZone.Cli.exe");
        var app = Path.Combine(root, "app", "ClaudeZone.App.exe");
        if (!File.Exists(cli) || !File.Exists(app) || !Directory.Exists(desktop)) return false;
        var path = Path.Combine(desktop, "Claude Zone.lnk");
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
        if (File.Exists(path))
        {
            if (fresh || File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) return false;
            dynamic previous = shell.CreateShortcut(path);
            if (!string.Equals(Path.GetFileName((string)previous.TargetPath), "ClaudeZone.Cli.exe", StringComparison.OrdinalIgnoreCase) ||
                (string)previous.Arguments != "desktop-launch") return false;
            if (string.Equals((string)previous.TargetPath, cli, StringComparison.OrdinalIgnoreCase)) return true;
        }
        var temp = Path.Combine(desktop, $".zone-{Guid.NewGuid():N}.lnk");
        try
        {
            dynamic link = shell.CreateShortcut(temp);
            link.TargetPath = cli;
            link.Arguments = "desktop-launch";
            link.WorkingDirectory = root;
            link.IconLocation = app + ",0";
            link.Description = "Claude Zone";
            link.Save();
            File.Move(temp, path, overwrite: !fresh);
            return true;
        }
        finally { File.Delete(temp); }
    }

    // Deny enumeration of this folder only. Never change a public shortcut or propagate to its children.
    internal static bool SetListRule(string path, SecurityIdentifier sid, bool hide)
    {
        SharedFolderIsolator.AssertNoReparsePointInPath(path, path);
        var dir = new DirectoryInfo(path);
        var acl = dir.GetAccessControl(AccessControlSections.Access);
        var rule = new FileSystemAccessRule(sid, FileSystemRights.ListDirectory, InheritanceFlags.None,
            PropagationFlags.None, AccessControlType.Deny);
        var present = ListRulePresent(acl, sid);
        if (present == hide) return true;
        if (hide) acl.AddAccessRule(rule);
        else acl.RemoveAccessRuleSpecific(rule);
        dir.SetAccessControl(acl);
        return ListRulePresent(dir.GetAccessControl(AccessControlSections.Access), sid) == hide;
    }

    internal static bool ListRulePresent(DirectorySecurity acl, SecurityIdentifier sid) =>
        acl.GetAccessRules(true, false, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
            .Any(r => r.IdentityReference.Equals(sid) && r.AccessControlType == AccessControlType.Deny &&
                r.FileSystemRights == FileSystemRights.ListDirectory && r.InheritanceFlags == InheritanceFlags.None &&
                r.PropagationFlags == PropagationFlags.None);
}
