using System.IO;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Security;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private const string ResumeMarker = ":zone-resume:";
    private bool _resumeHandoff;
    private bool UpdateAllowsResume(ResumeChoice? saved)
    {
        var args = System.Environment.GetCommandLineArgs();
        if (args.Length < 2 || args[1] != "--after-update") return true;
        if (args is [_,_,var pid,var key] && int.TryParse(pid,out int service) && service>0 &&
            Elevated() && Bound && _lastServiceStatus?.ServerProcessId==service && saved!=null &&
            key == ClaudeZone.Core.Apps.Upgrade.Fingerprint(saved.Setup.Workspace,saved.Worker,
                saved.Route.RouteId,saved.Route.ExpectedExitIPv4!,saved.Port)) return true;
        if (args is [_,_,_,not "idle"] && Elevated())
        {
            RouteValidationOutput.Text="更新完成，未找到与之前一致的线路。请确认节点后点击“连接并验证”。";
            ShowPage(2);
        }
        return false;
    }
    private int _stopRevision;
    private sealed record ResumeChoice(SetupChoice Setup, string Owner, string Worker, SavedRouteRecord Route, ushort Port);
    private string ResumePath => Path.Combine(_appDataDir,"verified-startup.json");
    private ResumeChoice? ReadResume()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            if (!File.Exists(ResumePath) || JsonSerializer.Deserialize<ResumeChoice>(File.ReadAllText(ResumePath)) is not
                { Route: { LastVerifiedUtc: not null } r, Port: >=1024 } saved || saved.Setup != CurrentChoice() ||
                saved.Owner != id.User?.Value || saved.Worker == saved.Owner || string.IsNullOrWhiteSpace(saved.Worker) ||
                string.IsNullOrWhiteSpace(r.ExpectedExitIPv4) || r.LastVerifiedExitIPv4 != r.ExpectedExitIPv4 ||
                !_routeStore.LoadAll().Contains(r)) return null;
            return saved;
        }
        catch (Exception) { return null; }
    }
    private void ForgetResume()
    {
        ++_stopRevision;
        try { File.Delete(ResumePath); }
        catch (Exception) { MessageBox.Show(this,"未能清除下次启动的连接记录，请检查本地文件权限。", "自动连接"); }
    }
    private static bool SameEndpoints(SavedRouteRecord r, ProxyEndpoint a, ProxyEndpoint? b) =>
        r.FirstHopProtocol == a.Protocol && r.FirstHopHost.Equals(a.Host,StringComparison.OrdinalIgnoreCase) && r.FirstHopPort == a.Port &&
        r.FinalHopProtocol == b?.Protocol && string.Equals(r.FinalHopHost,b?.Host,StringComparison.OrdinalIgnoreCase) && r.FinalHopPort == (b?.Port ?? 0);
    private void RememberVerified(SetupChoice setup,string name,ProxyEndpoint a,ProxyEndpoint? b,string? secret,string exit,ushort port)
    {
        if (!Elevated() || IsWorkDesktop || _serviceBoundWorkSid is not {Length:>0} worker || setup.Mode == WorkspaceMode.SingleAccountSoft) return;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var saved = new SavedRouteRecord(name,name,a.Protocol,a.Host,a.Port,null,b?.Protocol,b?.Host,b?.Port ?? 0,null,
                exit,_serviceObservedCountry,null,null,RouteIsBackupCheck.IsChecked == true,null,DateTimeOffset.UtcNow,exit,secret);
            var previous = _routeStore.LoadAll().Find(x=>x.RouteId==name);
            if (previous != null && SameEndpoints(previous,a,b))
                saved=saved with { DisplayName=previous.DisplayName, ExpectedCity=previous.ExpectedCity,
                    ExpectedWindowsTimeZone=previous.ExpectedWindowsTimeZone, LastLatencyMs=previous.LastLatencyMs };
            _routeStore.Save(saved);
            SaveJson(ResumePath,new ResumeChoice(setup,identity.User!.Value,worker,saved,port));
            RefreshSavedRoutesList();
        }
        catch (Exception) { ForgetResume(); RouteValidationOutput.Text = "已连接，但未保存自动连接记录。请检查文件权限。"; }
    }
    internal static bool MayStartSavedRoute(bool adminOwner, bool boundCurrentService, bool active, bool gateway,
        string? tripReason, bool sameRecord) => adminOwner && boundCurrentService && !active && !gateway &&
            string.IsNullOrEmpty(tripReason) && sameRecord;
    private bool CanResume(ResumeChoice choice) => _lastServiceStatus is { } status &&
        MayStartSavedRoute(!IsWorkDesktop && Elevated() && status.CallerElevated,
            Bound && !NeedsServiceUpdate && _serviceBoundWorkSid == choice.Worker,
            status.LiveRoute.Active,status.LiveRoute.GatewayRunning,status.LiveRoute.LastTripReason,ReadResume()==choice);

    // Only an explicit, previously verified owner selection can start a route. Never guess from list order.
    private async Task<bool> ResumeStartupAsync()
    {
        if (_knownWorkDesktop || _deploying || _connecting || _selectedMode == WorkspaceMode.SingleAccountSoft ||
            !IsLoaded || _serviceGatewayRunning || _lastServiceStatus?.LiveRoute.Active == true || NeedsServiceUpdate ||
            !UpdateAllowsResume(ReadResume()) || ReadResume() is not { } saved) return false;
        try
        {
            if (WindowsAccountManager.InspectAccount(saved.Setup.User).Sid != saved.Worker) return false;
            var revision = _stopRevision;
            if (!Bound || !Elevated())
            {
                await DeployAsync(true);
                if (!IsLoaded || _monitorLifetime.IsCancellationRequested) return true;
                if (!Bound || !Elevated()) { if (!_deploying) ShowPage(1); return false; }
            }
            if (revision != _stopRevision || !CanResume(saved) || !UpdateAllowsResume(saved) || _connecting || _deploying || !string.IsNullOrEmpty(FirstHopBox.Text)) return false;
            RefreshSavedRoutesList();
            var index = _displayedRoutes.IndexOf(saved.Route);
            if (index < 0) return false;
            SavedRoutesList.SelectedIndex = index;
            GatewayPortBox.Text = saved.Port.ToString();
            RouteValidationOutput.Text = "正在恢复上次已验证的线路…";
            if (_resumeHandoff) ShowPage(0);
            await ConnectRouteAsync(saved);
            if (IsLoaded && !_serviceRouteLeaseActive && revision == _stopRevision && Page0.Visibility == Visibility.Visible) ShowPage(2);
        }
        catch (Exception) { RouteValidationOutput.Text = "无法自动连接，请检查已保存的节点和工作区。"; }
        return false;
    }
}
