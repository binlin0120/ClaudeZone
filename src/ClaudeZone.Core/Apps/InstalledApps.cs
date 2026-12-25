using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Xml.Linq;
using ClaudeZone.Core.Wfp;
using Microsoft.Win32;

namespace ClaudeZone.Core.Apps;

public sealed record InstalledApp(string Image, string Name, string? AppId = null, string? Launcher = null,
    string? Shortcut = null, string? Arguments = null, string? WorkingDirectory = null)
{
    public string Key => AppId ?? Shortcut ?? Image;
    public string Location => AppId != null ? $"Windows 应用 · {AppId}" : Shortcut != null ? $"快捷方式 · {Image}" : Image;
    public bool Matches(string term) => Name.Contains(term, StringComparison.OrdinalIgnoreCase) ||
        Image.Contains(term, StringComparison.OrdinalIgnoreCase) || Key.Contains(term, StringComparison.OrdinalIgnoreCase) ||
        Name.Replace(" ","").Contains(term.Replace(" ",""),StringComparison.OrdinalIgnoreCase) ||
        (AppId == InstalledApps.StoreId && "微软商店 Microsoft Store".Contains(term,StringComparison.OrdinalIgnoreCase)) ||
        (InstalledApps.WeChatImage(Image) && "微信 Weixin WeChat".Contains(term,StringComparison.OrdinalIgnoreCase));
}

public static class InstalledApps
{
    public const string StoreId = "Microsoft.WindowsStore_8wekyb3d8bbwe!App";
    private const string Current = @"Software\Microsoft\Windows\CurrentVersion\";
    private static readonly StringComparer Paths = StringComparer.OrdinalIgnoreCase;
    internal static bool WeChatImage(string image) => Paths.Equals(Path.GetFileName(image),"Weixin.exe") ||
        Paths.Equals(Path.GetFileName(image),"WeChat.exe");

    internal static string? IconPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var path = value.Trim();
        var comma = path.LastIndexOf(',');
        if (comma > 0 && int.TryParse(path[(comma+1)..], out _)) path = path[..comma].TrimEnd();
        path = path.Trim('"');
        string name = Path.GetFileNameWithoutExtension(path).ToLowerInvariant();
        if (name.StartsWith("unins") || name.StartsWith("claudezone.") || name.Contains("卸载") ||
            name is "setup" or "update" or "updater" or "installer" or "msiexec" or "rundll32" or "explorer" or "cmd" or "powershell" or "pwsh") return null;
        return path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) ? path : null;
    }

    public static InstalledApp? FromFile(string path, string? name = null)
    {
        if (!WfpPolicyEngine.LocalImage(path)) return null;
        var file = Path.GetFileName(path);
        if (WeChatImage(path)) return new(path,"微信");
        if (Paths.Equals(file,"GameViewer.exe"))
        {
            var dir = Path.GetDirectoryName(path)!;
            var root = Paths.Equals(Path.GetFileName(dir),"bin") ? Path.GetDirectoryName(dir)! : dir;
            var client = Path.Combine(root,"bin",file);
            var launcher = Path.Combine(root,file);
            if (WfpPolicyEngine.LocalImage(client) && WfpPolicyEngine.LocalImage(launcher) &&
                FileVersionInfo.GetVersionInfo(client).ProductName == "网易UU远程")
                return new(client,"UU 远程",Launcher:launcher);
        }
        return new(path, string.IsNullOrWhiteSpace(name) ? Path.GetFileNameWithoutExtension(file) : name.Trim());
    }

    public static ProcessStartInfo StartInfo(InstalledApp app, ushort port, bool direct)
    {
        var exe = app.Launcher ?? app.Image;
        if (app.AppId != null || port < 1024 || !WfpPolicyEngine.LocalImage(exe) || !WfpPolicyEngine.LocalImage(app.Image))
            throw new InvalidDataException("应用位置已变化，请重新扫描。");
        var wd = app.WorkingDirectory;
        var args = app.Arguments ?? "";
        var psi = new ProcessStartInfo(exe) { UseShellExecute=false,
            WorkingDirectory=wd is {Length:>=3} && char.IsAsciiLetter(wd[0]) && wd[1..3]==":\\" &&
                new DriveInfo(wd[..3]).DriveType==DriveType.Fixed && Directory.Exists(wd) ? wd : Path.GetDirectoryName(exe)! };
        foreach (var key in new[]{"ALL_PROXY","HTTP_PROXY","HTTPS_PROXY","NO_PROXY","GIT_HTTP_PROXY"}) psi.Environment.Remove(key);
        var proxy = $"http://127.0.0.1:{port}";
        if (!direct) psi.Environment["HTTP_PROXY"] = psi.Environment["HTTPS_PROXY"] = proxy;
        psi.Environment["NO_PROXY"] = direct ? "*" : "localhost,127.0.0.1,::1";
        if (Path.GetFileNameWithoutExtension(exe).ToLowerInvariant() is "code" or "code - insiders" or "cursor" or "chrome" or "msedge" or "brave" or "vivaldi" or "opera" or "chromium")
        {
            if (args.Contains("--proxy-",StringComparison.OrdinalIgnoreCase) || args.Contains("--no-proxy-server",StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("快捷方式已指定代理，请选择不带代理参数的入口。");
            args = ((direct ? "--no-proxy-server" : "--proxy-server="+proxy) + " " + args).TrimEnd();
        }
        psi.Arguments = args;
        return psi;
    }

    private static void Try(Action action)
    {
        try { action(); }
        catch (Exception ex) when (ex is SystemException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        { Debug.WriteLine($"Application scan: {ex.GetType().Name}"); }
    }

    public static InstalledApp[] Scan(string? workSid = null)
    {
        Dictionary<string,InstalledApp> apps = new(Paths);
        void Add(string? raw, string? name = null)
        {
            if (IconPath(raw) is not { } path || FromFile(path,name) is not { } app) return;
            apps.TryAdd(app.Image,app);
        }
        Try(() => ReadShell(Add, app => apps[app.Image] = app));
        void Read(RegistryKey hive, string prefix)
        {
            foreach (var client in new[]{"Weixin","WeChat"}) Try(() =>
            {
                using var wx=hive.OpenSubKey(prefix+@"Software\Tencent\"+client);
                if (wx?.GetValue("InstallPath",null,RegistryValueOptions.DoNotExpandEnvironmentNames) is string dir)
                    Add(Path.Combine(dir.Trim('"'),client+".exe"));
            });
            foreach (var type in new[]{"Uninstall","App Paths"}) Try(() =>
            {
                using var root = hive.OpenSubKey(prefix+Current+type);
                foreach (var sub in root?.GetSubKeyNames() ?? []) Try(() =>
                {
                    using var entry = root!.OpenSubKey(sub);
                    if (entry == null || entry.GetValue("SystemComponent") is 1) return;
                    string? ReadValue(string key) => entry.GetValue(key,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if (type == "App Paths") { Add(ReadValue("")); return; }
                    var name = ReadValue("DisplayName");
                    if (string.IsNullOrWhiteSpace(name)) return;
                    Add(ReadValue("DisplayIcon"),name);
                    var dir = ReadValue("InstallLocation")?.Trim('"');
                    if (dir != null && name.IndexOfAny(Path.GetInvalidFileNameChars()) == -1)
                        Add(Path.Combine(dir,name+".exe"),name);
                });
            });
        }
        foreach (var view in new[]{ RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser,view);
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,view);
            Read(user,""); Read(machine,"");
            if (workSid != null && new System.Security.Principal.SecurityIdentifier(workSid).Value == workSid)
            {
                using var users = RegistryKey.OpenBaseKey(RegistryHive.Users,view);
                Read(users,workSid+"\\");
            }
        }
        Try(() => ReadShortcuts(apps));
        // A per-user uninstall entry may only exist on the other desktop.
        foreach (var image in new[]{"GameViewer","WeChat","Weixin"})
        foreach (var process in Process.GetProcessesByName(image))
            using (process) Try(() => Add(process.MainModule?.FileName));
        return apps.Values.OrderBy(x=>x.Name,StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static void ReadShortcuts(Dictionary<string,InstalledApp> apps)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true)!)!;
        var options = new EnumerationOptions { RecurseSubdirectories=true, MaxRecursionDepth=6,
            AttributesToSkip=FileAttributes.ReparsePoint, IgnoreInaccessible=true };
        try
        {
            foreach (var folder in new[]{System.Environment.SpecialFolder.Programs,System.Environment.SpecialFolder.CommonPrograms}) Try(() =>
            {
                var dir = System.Environment.GetFolderPath(folder);
                if (string.IsNullOrEmpty(dir) || dir.StartsWith('\\')) return;
                foreach (var file in Directory.EnumerateFiles(dir,"*.lnk",options)) Try(() =>
                {
                    dynamic link = shell.CreateShortcut(file);
                    try
                    {
                        string? path = IconPath((string?)link.TargetPath);
                        var name = Path.GetFileNameWithoutExtension(file);
                        if (path == null || name.Contains("卸载") || name.Contains("uninstall",StringComparison.OrdinalIgnoreCase) ||
                            FromFile(path,name) is not { } app) return;
                        string args = link.Arguments;
                        string working = link.WorkingDirectory;
                        if (!string.IsNullOrWhiteSpace(args) || !string.IsNullOrEmpty(working) && !Paths.Equals(working,Path.GetDirectoryName(path)))
                        {
                            if (apps.TryGetValue(app.Image,out var old) && old.AppId == null && Paths.Equals(old.Name,app.Name)) apps.Remove(app.Image);
                            app = app with { Shortcut=file, Arguments=args, WorkingDirectory=working };
                        }
                        apps.TryAdd(app.Key,app);
                    }
                    finally { Marshal.ReleaseComObject(link); }
                });
            });
        }
        finally { Marshal.ReleaseComObject(shell); }
    }

    private static void ReadShell(Action<string?,string?> add, Action<InstalledApp> package)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application",true)!)!;
        try
        {
            dynamic folder = shell.NameSpace("shell:AppsFolder");
            dynamic items = folder.Items();
            foreach (dynamic item in items)
            {
                try { Try(() =>
                {
                    string name = item.Name;
                    string? id = item.ExtendedProperty("System.AppUserModel.ID") as string;
                    string? root = item.ExtendedProperty("System.AppUserModel.PackageInstallPath") as string;
                    if (string.IsNullOrEmpty(root) || id == null || !id.Contains('!'))
                    {
                        add(item.ExtendedProperty("System.Link.TargetParsingPath") as string,name);
                        return;
                    }
                    if (!Path.IsPathFullyQualified(root) || root.StartsWith('\\') || new DriveInfo(root[..3]).DriveType != DriveType.Fixed) return;
                    var manifest = XElement.Load(Path.Combine(root,"AppxManifest.xml"));
                    var ns = manifest.Name.Namespace;
                    var exe = manifest.Element(ns+"Applications")?.Elements(ns+"Application")
                        .FirstOrDefault(e => (string?)e.Attribute("Id") == id.Split('!')[1])?.Attribute("Executable")?.Value;
                    if (string.IsNullOrEmpty(exe) || Path.IsPathRooted(exe)) return;
                    var image = Path.Combine(root,exe);
                    if (WfpPolicyEngine.LocalImage(image)) package(new(image,name,id));
                }); }
                finally { Marshal.ReleaseComObject(item); }
            }
        }
        finally { Marshal.ReleaseComObject(shell); }
    }
}
