using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.SystemCheck;
using Microsoft.Win32;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

internal static class Program
{
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    static extern int MessageBoxW(IntPtr window, string text, string title, uint flags);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern void SHChangeNotify(int change, uint flags, string path, IntPtr unused);
    const int ShcneUpdateDir = 0x1000;
    const uint ShcnfPathW = 0x0005;
    const string Prefix = "ClaudeZone/";
    const string Manifest = "MANIFEST-SHA256.txt";
    [STAThread]
    static int Main(string[] args)
    {
        bool dialog = args.Length == 0 || args is ["--confirmed",_];
        bool machine = dialog || args is ["--install-machine"] or ["--verify-machine"];
        bool verifyOnly = args is ["--verify-machine"] or ["--verify", _];
        try
        {
            if (!machine && args is not ["--install" or "--verify", _]) return 2;
            string root = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!,"ClaudeZone");
            string parent = machine ? root : Path.TrimEndingDirectorySeparator(Path.GetFullPath(args[1]));
            if (!machine && (parent+"\\").StartsWith(root+"\\",StringComparison.OrdinalIgnoreCase)) return 2;
            var version = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];
            string target = Path.Combine(parent,"ClaudeZone-"+version);
            bool upgrade = dialog && UpdateSession.IsUpgrade(parent,target);
            bool limited = dialog && WindowsEditionChecker.InspectCurrentHost().IsSingleLanguageLocked;
            if (args.Length==0)
            {
                string notice = limited ? "\n\n当前 Windows 是单语言版。可以安装程序，但不能部署双账户独立环境。" : "";
                if (upgrade) notice += "\n\n更新时会自动关闭两个账户的 Zone 窗口，短暂断开线路，再打开新版并尝试恢复已验证的连接。请先保存工作，等待下载等任务完成。无需注销或重启电脑。";
                if (MessageBoxW(0,$"安装到：\n{target}\n\n只需在主账户安装一次。安装器会自动创建或修复桌面和开始菜单中的 Claude Zone 快捷方式。{notice}\n\n现在安装吗？",$"Claude Zone {version}",limited ? 0x134u : 0x124u) != 6) return 3;
            }
            using var user=WindowsIdentity.GetCurrent();
            if (machine && !verifyOnly && !new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
            {
                if (args.Length!=0) return 5;
                using var elevated=Process.Start(new ProcessStartInfo(Environment.ProcessPath!,"--confirmed "+user.User!.Value)
                    {UseShellExecute=true,Verb="runas",WorkingDirectory=Environment.SystemDirectory})!;
                elevated.WaitForExit();
                return elevated.ExitCode;
            }
            if (args is ["--confirmed",var origin] && origin!=user.User?.Value)
                throw new IOException("请使用原主账户确认安装，不要换用其他账户授权。");
            if (machine) { CheckParents(target); CheckRoot(parent,verifyOnly); }
            using var installLock = machine && !verifyOnly ? new FileStream(Path.Combine(parent,".install.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None,1,FileOptions.DeleteOnClose) : null;
            using var package = Assembly.GetExecutingAssembly().GetManifestResourceStream("package.zip")!;
            var expected = Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>().Single(m=>m.Key=="PackageHash").Value;
            if (Convert.ToHexString(SHA256.HashData(package)) != expected) throw new InvalidDataException("内置压缩包校验失败。");
            package.Position = 0;
            using var zip = new ZipArchive(package,ZipArchiveMode.Read);
            var manifest = zip.GetEntry(Prefix+Manifest) ?? throw new InvalidDataException("缺少清单。");
            using var reader = new StreamReader(manifest.Open());
            var files = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            while (reader.ReadLine() is { } line) files.Add(line[66..].Replace('\\','/'),line[..64]);
            using (var stream = manifest.Open()) files.Add(Manifest,Convert.ToHexString(SHA256.HashData(stream)));
            if (files.Count != zip.Entries.Count || !files.ContainsKey("ClaudeZone.Cli.exe") || !files.ContainsKey("使用说明.txt")) throw new InvalidDataException("文件集错误。");
            CheckParents(target);
            if (machine && !verifyOnly && Directory.EnumerateDirectories(parent,"ClaudeZone-*").Any(d=>
                Version.TryParse(Path.GetFileName(d)["ClaudeZone-".Length..],out var installed) && installed>Version.Parse(version) && File.Exists(Path.Combine(d,"ClaudeZone.Cli.exe"))))
                throw new IOException("本机已安装更高版本，请从桌面打开新版。");
            if (Directory.Exists(target) || verifyOnly) Verify(target,files);
            else
            {
                Directory.CreateDirectory(parent);
                string stage = Path.Combine(parent,".cz-stage-"+Guid.NewGuid().ToString("N"));
                if (Directory.Exists(stage)) throw new IOException("临时目录已存在。");
                Directory.CreateDirectory(stage);
                var created = new List<string>();
                try
                {
                    foreach (var (relative,_) in files)
                    {
                        var path = Resolve(stage,relative);
                        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                        CheckParents(path);
                        using var src = (zip.GetEntry(Prefix+relative) ?? throw new InvalidDataException(relative)).Open();
                        using var dst = new FileStream(path, FileMode.CreateNew,FileAccess.Write,FileShare.None);
                        created.Add(path);
                        src.CopyTo(dst);
                    }
                    Verify(stage,files);
                    Directory.Move(stage,target);
                }
                catch
                {
                    // Only remove the files we created. Never recursively delete a user directory.
                    foreach (var path in created) { CheckParents(path); File.Delete(path); }
                    foreach (var path in created.Select(Path.GetDirectoryName).Distinct().OrderByDescending(s=>s!.Length))
                    {
                        for (var dir=new DirectoryInfo(path!); dir != null && dir.FullName!=stage; dir=dir.Parent)
                        {
                            if (!dir.Exists || dir.EnumerateFileSystemInfos().Any()) break;
                            dir.Delete(false);
                        }
                    }
                    if (!Directory.EnumerateFileSystemEntries(stage).Any()) Directory.Delete(stage,false);
                    throw;
                }
            }
            if (upgrade)
            {
                var result=UpdateSession.Switch(target,()=>InstallLinks(target));
                MessageBoxW(0,result+"\n\n安装位置："+target,"Claude Zone 更新",0x40);
                return 0;
            }
            if (machine && !verifyOnly) InstallLinks(target);
            if (machine && verifyOnly) VerifyLinks(target);
            if (dialog)
            {
                string next = limited ? "当前 Windows 是单语言版，无法部署双账户独立环境。" : "首次使用请进入“账户与共享”，点击“开始部署”。专用账户无需重复安装。";
                MessageBoxW(0,$"桌面和开始菜单快捷方式已就绪。\n\n双击桌面上的 Claude Zone 打开程序。{next}\n\n使用说明：设置 → 常规 → 下载使用说明。\n安装位置：{target}","Claude Zone 安装完成",0x40);
            }
            return 0;
        }
        catch (System.ComponentModel.Win32Exception e) when (e.NativeErrorCode==1223) { return 3; }
        catch (Exception e)
        {
            if (dialog) MessageBoxW(0,"安装未完成，请核对以下信息：\n"+e.Message,"Claude Zone",0x10);
            else Console.Error.WriteLine(e.Message);
            return 1;
        }
    }
    static void CheckRoot(string root,bool verifyOnly)
    {
        var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var acl=new DirectorySecurity();
        acl.SetOwner(admins);
        acl.SetAccessRuleProtection(true,false);
        foreach(var id in new[]{WellKnownSidType.BuiltinAdministratorsSid,WellKnownSidType.LocalSystemSid,WellKnownSidType.BuiltinUsersSid})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(id,null),
                id==WellKnownSidType.BuiltinUsersSid ? FileSystemRights.ReadAndExecute : FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        var dir=new DirectoryInfo(root);
        if (!verifyOnly && !dir.Exists) dir.Create(acl);
        CheckParents(root);
        var actual=dir.GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
        if (!admins.Equals(actual.GetOwner(typeof(SecurityIdentifier))) || !actual.AreAccessRulesProtected ||
            actual.GetSecurityDescriptorSddlForm(AccessControlSections.Access)!=acl.GetSecurityDescriptorSddlForm(AccessControlSections.Access))
            throw new IOException($"{root} 已存在且权限不符合要求。请先核对原目录，本次没有更改它的权限。");
    }

    static IEnumerable<string> LinkFolders()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        using var owner=WindowsIdentity.GetCurrent();
        foreach (var workspace in new WorkspaceManifestStore().ListVerifiedManifests())
        {
            if (!workspace.AccountCreatedByClaudeZone || workspace.LifecycleState!=WorkspaceLifecycleState.Active ||
                workspace.MainSid!=owner.User?.Value || workspace.WorkSid==workspace.MainSid) continue;
            var sid=new SecurityIdentifier(workspace.WorkSid);
            using var profile=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+sid.Value);
            if (profile?.GetValue("ProfileImagePath") is not string root || !Path.IsPathFullyQualified(root)) continue;
            var marker=Path.Combine(root,@"AppData\Local\ClaudeZone\desktop-v1.txt");
            var desktop=Path.Combine(root,"Desktop");
            var path=Path.Combine(desktop,"Claude Zone.lnk");
            CheckParents(marker);
            CheckParents(path);
            if (!File.Exists(marker) || new FileInfo(marker).Length>256 || File.ReadAllText(marker)!=sid.Value || !Directory.Exists(desktop)) continue;
            if (!File.Exists(path))
            {
                yield return desktop;
                continue;
            }
            if (new FileInfo(path).Length>65536) continue;
            dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true)!)!;
            dynamic link=shell.CreateShortcut(path);
            if ((string)link.Description=="Claude Zone" && (string)link.Arguments=="desktop-launch" &&
                string.Equals(Path.GetFileName((string)link.TargetPath),"ClaudeZone.Cli.exe",StringComparison.OrdinalIgnoreCase)) yield return desktop;
        }
    }

    static void VerifyLinks(string target, IEnumerable<string>? locations = null)
    {
        foreach (var folder in locations ?? LinkFolders())
        {
            var path=Path.Combine(folder,"Claude Zone.lnk");
            CheckParents(path);
            if (!File.Exists(path)) throw new IOException("找不到快捷方式："+path);
            dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true)!)!;
            dynamic link=shell.CreateShortcut(path);
            if (!string.Equals((string)link.TargetPath,Path.Combine(target,"ClaudeZone.Cli.exe"),StringComparison.OrdinalIgnoreCase) ||
                (string)link.Arguments!="desktop-launch") throw new IOException("快捷方式版本不匹配："+path);
        }
    }

    static void InstallLinks(string target)
    {
        var locations=LinkFolders().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var changes=new List<(string Path,byte[]? Original)>();
        try
        {
            foreach(var folder in locations)
            {
                if (string.IsNullOrEmpty(folder)) throw new IOException("找不到公共快捷方式目录。");
                var path=Path.Combine(folder,"Claude Zone.lnk");
                CheckParents(path);
                byte[]? original=File.Exists(path)?File.ReadAllBytes(path):null;
                if (!WorkDesktop.WriteLauncher(folder,target,fresh: original == null)) throw new IOException($"请核对已有的同名快捷方式：{path}");
                changes.Add((path,original));
            }
            VerifyLinks(target,locations);
        }
        catch
        {
            foreach(var (path,original) in changes.AsEnumerable().Reverse())
            {
                CheckParents(path);
                if (original==null) File.Delete(path);
                else
                {
                    var temp=path+"."+Guid.NewGuid().ToString("N");
                    using (var output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)) output.Write(original);
                    File.Move(temp,path,true);
                }
            }
            throw;
        }
        foreach (var folder in locations) SHChangeNotify(ShcneUpdateDir, ShcnfPathW, folder, IntPtr.Zero);
    }

    static string Resolve(string root,string name)
    {
        var p=Path.GetFullPath(Path.Combine(root,name));
        if (!p.StartsWith(root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase) || name.Contains(':')) throw new InvalidDataException("载荷路径异常。");
        return p;
    }
    static void CheckParents(string path)
    {
        for (string? current=path; current!=null; current=Path.GetDirectoryName(current))
        {
            try { if ((File.GetAttributes(current)&FileAttributes.ReparsePoint)!=0) throw new IOException("不允许链接目录。"); }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }
    }
    static void Verify(string root,Dictionary<string,string> files)
    {
        foreach (var (name,hash) in files)
        {
            var path=Resolve(root,name);
            CheckParents(path);
            using var f=File.OpenRead(path);
            if (Convert.ToHexString(SHA256.HashData(f))!=hash) throw new InvalidDataException("文件与清单不一致："+name);
        }
    }
}
