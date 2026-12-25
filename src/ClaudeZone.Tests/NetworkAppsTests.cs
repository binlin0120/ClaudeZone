using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Tests;

internal static class NetworkAppsTests
{
    private static void Check(bool ok) { if (!ok) throw new Exception("Proxy lifecycle assertion"); }
    internal static void DirectScope()
    {
        foreach (var image in new[]{@"C:\Program Files\Claude\claude.exe",@"D:\Code\claude.exe",
            @"C:\Program Files\Google\Chrome\Application\chrome.exe",@"D:\Browser\msedge.exe",@"C:\Tools\node.exe",
            @"D:\Games\GameViewer.exe",@"D:\Games\bin\GameViewerServer.exe",@"C:\Temp\WinStore.App.exe",
            @"D:\Test\msedgewebview2.exe",@"C:\Tools\cowork-svc.exe",@"D:\Anthropic\helper.exe",@"D:\Test\WeChatAppEx.exe"})
            foreach (var mode in Enum.GetValues<AppMode>().Where(m=>m.AllowsDirect())) Check(!WfpPolicyEngine.DirectCandidate(image,mode));
        Check(WfpPolicyEngine.DirectCandidate(@"D:\Apps\Weixin.exe",AppMode.ClientDirect));
        Check(WfpPolicyEngine.DirectCandidate(@"D:\Apps\Example.exe",AppMode.ClientDirect));
        Check(new InstalledApp(@"D:\Apps\Weixin.exe","Weixin").Matches("微信"));
        if (!OperatingSystem.IsWindows()) return;
        Check(!AppImageLease.CoworkImage(@"D:\Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\resources\cowork-svc.exe",false));
        var report=CoworkCompatibilityInspector.InspectCurrentHost() with {
            ScanComplete=true, DetectedCoworkServices=[new("CoworkVMService","Cowork","LocalSystem",true,2)] };
        Check(report.DescribeRules(null)==report.LocalSummary && report.DescribeRules(2)==report.LocalSummary);
        Check(report.DescribeRules(1).Contains("已禁止"));
        var root=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"),"bin");
        var fake=Path.Combine(root,"GameViewer.exe");
        Directory.CreateDirectory(root);
        try
        {
            File.Copy(Path.Combine(System.Environment.SystemDirectory,"where.exe"),fake);
            Check(WfpPolicyEngine.DirectCandidate(fake,AppMode.UuDirect));
            try { using var lease=AppImageLease.Open(fake,AppMode.UuDirect); throw new Exception("Wrong executable accepted"); }
            catch (InvalidDataException) { }
            var renamed=Path.Combine(root,"Weixin.exe");
            File.Move(fake,renamed);
            fake=renamed;
            try { using var lease=AppImageLease.Open(fake,AppMode.ClientDirect); throw new Exception("Fake Weixin accepted"); }
            catch (InvalidDataException) { }
        }
        finally { File.Delete(fake); Directory.Delete(root); Directory.Delete(Path.GetDirectoryName(root)!); }
    }
    internal static void Discovery()
    {
        const string path=@"D:\应用,测试\GameViewer.exe";
        Check(InstalledApps.IconPath($"\"{path}\",-11")==path);
        Check(InstalledApps.IconPath(path+" -argument")==null && InstalledApps.IconPath(@"C:\Example\unins001.exe,0")==null);
        Check(new InstalledApp(path,"UU 远程").Matches("uu远程"));
        Check(new InstalledApp(path,"Microsoft Store",InstalledApps.StoreId).Matches("微软商店"));
        if (!OperatingSystem.IsWindows()) return;
        var app = new InstalledApp(System.Environment.ProcessPath!,"Sample",Arguments:"--open \"C:\\My Files\\测试.txt\"");
        var start=InstalledApps.StartInfo(app,18443,false);
        Check(!start.UseShellExecute && start.Arguments==app.Arguments && start.Environment["HTTPS_PROXY"]=="http://127.0.0.1:18443");
        var direct=InstalledApps.StartInfo(app,18443,true);
        Check(direct.Arguments==app.Arguments && !direct.Environment.ContainsKey("HTTPS_PROXY"));
    }

    internal static void StoreScope()
    {
        var original=new AccountProxy.Settings(9,null,null);
        var value=original;
        AccountProxy.Ownership? saved=null;
        void Sync(ushort? port,bool store)=>AccountProxy.Sync(port,()=>value,v=>value=v,()=>saved,v=>saved=v,store);
        Sync(18443,true);
        Check(value.Bypass!.Contains(";storeedge.microsoft.com") && !value.Bypass.Contains('*'));
        Sync(18443,false);
        Check(value==AccountProxy.Target(18443));
        Sync(null,false);
        Check(value==original && saved==null);
    }
    internal static void Lifecycle()
    {
        var original = new AccountProxy.Settings(9,"inactive:8080","*.local");
        var value = original;
        AccountProxy.Ownership? state = null;
        int changes=0;
        void Sync(ushort? port) => AccountProxy.Sync(port,()=>value,x=>{ value=x; changes++; },()=>state,x=>state=x);
        Sync(18443); Sync(18443);
        Check(value.Server == "127.0.0.1:18443" && changes==1 && state?.Original==original);
        Sync(20555);
        Check(value.Server == "127.0.0.1:20555" && state?.Original==original);
        Sync(null); Sync(null);
        Check(changes==3 && state==null && value==original);
        try { AccountProxy.Sync(18443,()=>value,x=>{value=x; if(x!=original)throw new IOException();},()=>state,x=>state=x); throw new Exception(); }
        catch(IOException) { Check(state==null && value==original); }
    }
    internal static void Conflicts()
    {
        foreach(var flags in new[]{3,5,7,13})
            AccountProxy.Sync(18443,()=>new(flags,"private",null),_=>throw new Exception(),()=>null,_=>throw new Exception());
        AccountProxy.Ownership? state = new(new(1,null,null),AccountProxy.Target(18443));
        AccountProxy.Sync(null,()=>new(3,"external",null),_=>throw new Exception(),()=>state,x=>state=x);
        Check(state==null);
        Check(!PolicyRbacAuthorizer.Authorize(new PipeCallerIdentity(1,"sid",3,false),PolicyOperation.SetApplicationRule,new("sid",3,"work",true)).Allowed);
    }
}
