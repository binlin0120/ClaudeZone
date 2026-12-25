using System.Diagnostics;
using System.Security.Principal;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Ipc;

internal static class UpdateSession
{
    public static bool IsUpgrade(string parent,string target) => Directory.Exists(parent) &&
        Directory.EnumerateDirectories(parent,"ClaudeZone-*").Any(dir =>
            !dir.Equals(target,StringComparison.OrdinalIgnoreCase) && File.Exists(Path.Combine(dir,"ClaudeZone.Cli.exe")));

    private static ServiceStatusSnapshot? Inspect(WorkspaceManifest[] owned)
    {
        var services=Process.GetProcessesByName("ClaudeZone.Service");
        try
        {
            if (services.Length==0) return null;
            if (services.Length!=1) throw new IOException("检测到多个后台服务，请先核对工作区。");
            var service=services[0];
            var version=Upgrade.InstalledVersion(service.MainModule?.FileName,"ClaudeZone.Service.exe");
            var status=PolicyPipeClient.GetStatusAsync(timeoutMs:5000).GetAwaiter().GetResult().Snapshot;
            if (version==null || Version.Parse(version)>Version.Parse(BuildInfo.CandidateVersion) ||
                status is not { CallerElevated:true, WorkspaceBound:true } || status.ServerProcessId!=service.Id ||
                status.Version!=version || service.SessionId!=Process.GetCurrentProcess().SessionId ||
                !owned.Any(m=>m.WorkspaceId==status.WorkspaceId && m.WorkSid==status.AuthorizedWorkSid))
                throw new IOException("未能确认旧版服务归属。请在原主账户运行更高版本的安装包。");
            return status;
        }
        finally { foreach(var service in services) service.Dispose(); }
    }

    public static string Switch(string target,Action installLinks)
    {
        using var owner=WindowsIdentity.GetCurrent();
        var manifests=new WorkspaceManifestStore().ListVerifiedManifests();
        var owned=manifests.Where(m=>m.AccountCreatedByClaudeZone && m.LifecycleState==WorkspaceLifecycleState.Active &&
            m.MainSid==owner.User?.Value && m.WorkSid!=m.MainSid).ToArray();
        if (owned.Length==0 && manifests.Count!=0) throw new IOException("请在创建工作区的主账户运行更新。");
        var before=Inspect(owned);
        if (before?.Version==BuildInfo.CandidateVersion)
        {
            installLinks();
            return "当前已是此版本，已修复快捷方式，线路保持不变。";
        }
        var workspace=before==null ? (owned.Length==1 ? owned[0] : null) : owned.Single(m=>m.WorkspaceId==before.WorkspaceId);
        if (DesktopRuntime.Select([("portable",Path.Combine(target,"runtime"))])==null) throw new IOException("新版桌面运行环境不完整。");
        if (!Upgrade.CloseLocalWindows()) throw new IOException("主账户的 Zone 正忙。请完成操作后重试，未切换服务。");
        installLinks();
        var latest=Inspect(owned);
        if (latest?.ServerProcessId!=before?.ServerProcessId || latest?.WorkspaceId!=before?.WorkspaceId ||
            latest?.AuthorizedWorkSid!=before?.AuthorizedWorkSid || latest?.LiveRoute.RunId!=before?.LiveRoute.RunId)
            throw new IOException("线路或工作区刚刚发生变化，未切换服务。请重试。");
        string key="idle";
        int pid=0;
        if (latest!=null && workspace!=null)
        {
            key=Upgrade.ResumeKey(latest.LiveRoute,workspace.WorkspaceId,workspace.WorkSid);
            using var old=Process.GetProcessById(latest.ServerProcessId);
            var result=PolicyPipeClient.SendAsync(new PolicyPipeRequest(PolicyOperation.ShutdownService,
                WorkspaceId:workspace.WorkspaceId), timeoutMs:12000,expectedServerPid:old.Id).GetAwaiter().GetResult();
            if (!result.Ok || !old.WaitForExit(10000)) throw new IOException("旧服务尚未确认退出。为避免同时启动两条线路，已暂停更新。请核对网络状态后重试。");
            using var host=Process.Start(new ProcessStartInfo(Path.Combine(target,"ClaudeZone.Service.exe")) {
                WorkingDirectory=target,UseShellExecute=false,CreateNoWindow=true,
                ArgumentList={"--auto-work-session","--workspace-id",workspace.WorkspaceId}
            }) ?? throw new IOException("请重新打开 Zone 连接已有工作区。");
            pid=host.Id;
            if (!WaitForService(host,workspace)) throw new IOException("新版已安装，未确认工作区服务。请重新打开 Zone 连接已有工作区并验证线路。");
        }
        var opened=DesktopRuntime.Launch(target,false,afterUpdate:[pid.ToString(),key])==0;
        var message=opened ? (key=="idle" ? "已打开新版，上次未确认连接的线路不会自动启动。" : "已打开新版，正在检查上次的线路。请以主账户的验证结果为准。") : "请从主账户桌面打开新版，核对工作区和线路。";
        if (workspace==null) return message;
        try
        {
            var sessions=WindowsAccountManager.GetActiveSessionsForUser(workspace.WorkUsername);
            if (sessions.Count==0) return message+"\n专用账户未登录，下次登录后从桌面打开新版。";
            if (sessions.Count==1 && OpenWorker(target,workspace,sessions[0])) return message+"\n专用账户已重新打开新版。";
        }
        catch (Exception) { /* A disconnected desktop can disappear during handoff. */ }
        return message+"\n专用账户暂时无法自动打开。切换过去后，请关闭旧窗口，从桌面打开新版。";
    }

    private static bool WaitForService(Process host,WorkspaceManifest workspace)
    {
        var timer=Stopwatch.StartNew();
        while (timer.ElapsedMilliseconds<12000 && !host.WaitForExit(200))
        {
            try
            {
                var state=PolicyPipeClient.GetStatusAsync(workspaceId:workspace.WorkspaceId,timeoutMs:2000).GetAwaiter().GetResult().Snapshot;
                if (state is { WorkspaceBound:true, CallerElevated:true } && state.ServerProcessId==host.Id &&
                    state.Version==BuildInfo.CandidateVersion && state.Commit==BuildInfo.CommitSha &&
                    state.WorkspaceId==workspace.WorkspaceId && state.AuthorizedWorkSid==workspace.WorkSid) return true;
            }
            catch (Exception e) when(e is IOException or TimeoutException or OperationCanceledException) { }
        }
        return false;
    }

    // No stored password, no scheduled trigger or elevation. The interactive user runs
    // the verified CLI and closes only local Zone windows on their own desktop.
    private static bool OpenWorker(string target, WorkspaceManifest workspace,ActiveWindowsSessionInfo session)
    {
        var account=WindowsAccountManager.InspectAccount(workspace.WorkUsername);
        if (session.SessionId==0 || session.State is not (0 or 4) || account.Sid!=workspace.WorkSid ||
            account.IsAdministrator || account.IsDisabled || !account.Exists ||
            !session.Domain.Equals(Environment.MachineName,StringComparison.OrdinalIgnoreCase)) return false;
        const int interactive=3, createOnly=2, useSession=4;
        dynamic scheduler=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true)!)!;
        scheduler.Connect();
        dynamic folder=scheduler.GetFolder(@"\");
        dynamic task=scheduler.NewTask(0);
        task.Principal.UserId=workspace.WorkSid;
        task.Principal.LogonType=interactive;
        task.Principal.RunLevel=0;
        task.Settings.DisallowStartIfOnBatteries=false;
        task.Settings.StopIfGoingOnBatteries=false;
        task.Settings.ExecutionTimeLimit="PT0S";
        dynamic action=task.Actions.Create(0);
        action.Path=Path.Combine(target,"ClaudeZone.Cli.exe");
        action.WorkingDirectory=target;
        action.Arguments=$"desktop-refresh {workspace.WorkSid} {session.SessionId}";
        string name="ClaudeZone-Refresh-"+Guid.NewGuid().ToString("N");
        dynamic registered=folder.RegisterTaskDefinition(name,task,createOnly,workspace.WorkSid,null,interactive,null);
        try
        {
            dynamic instance=registered.RunEx(null,useSession,(int)session.SessionId,null);
            for (int i=0;i<180;i++)
            {
                Thread.Sleep(250);
                if (registered.GetInstances(0).Count==0 && registered.LastTaskResult!=0x41303)
                    return registered.LastTaskResult==0;
            }
            return false;
        }
        finally { folder.DeleteTask(name,0); }
    }
}
