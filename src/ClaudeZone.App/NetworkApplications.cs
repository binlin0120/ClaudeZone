using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private string AppListPath => Path.Combine(_appDataDir,"network-apps.json");
    private bool _scanned;
    private string? _lastRun;
    private string? _probeRun;
    private DateTimeOffset _nextStoreCheck;
    private async Task CheckStoreEventsAsync(string sid)
    {
        _nextStoreCheck=DateTimeOffset.UtcNow.AddMinutes(1);
        try
        {
            var issue=await Task.Run(()=>RecentConflict(sid));
            if (_monitorLifetime.IsCancellationRequested || _lastServiceStatus?.AuthorizedWorkSid!=sid) return;
            StoreIssue.Text=issue;
            StoreIssue.Visibility=issue.Length==0 ? Visibility.Collapsed : Visibility.Visible;
        }
        catch (Exception ex) { Debug.WriteLine(ex.GetType().Name); StoreIssue.Visibility=Visibility.Collapsed; }
    }

    internal static string RecentConflict(string sid)
    {
        var query=new EventLogQuery("Microsoft-Windows-AppXDeploymentServer/Operational",PathType.LogName,
            "*[System[(EventID=459) and TimeCreated[timediff(@SystemTime) <= 3600000]]]") { ReverseDirection=true };
        using var reader=new EventLogReader(query);
        for (var i=0;i<32;i++)
        {
            using var ev=reader.ReadEvent();
            if (ev==null) break;
            if (ev.UserId?.Value!=sid) continue;
            var values=ev.Properties;
            if (values.Count<4 || values[1].Value is not string package ||
                string.IsNullOrWhiteSpace(package) ||
                values[3].Value is not int code || unchecked((uint)code)!=0x80073D25) continue;
            return $"近期记录 · {ev.TimeCreated:MM-dd HH:mm} 安装 {package.Split('_')[0]} 失败（0x80073D25）。当时另一登录账户已有不同版本。若仍失败，请先在另一账户更新到同一版本，再重试。";
        }
        return "";
    }
    private async Task CheckWorkerAsync(string run,ushort port)
    {
        var token = _monitorLifetime.Token;
        WorkerProbe.Visibility=Visibility.Visible;
        WorkerProbe.Text="正在核对本账户应用和商店连接…";
        try
        {
            var apps=await Task.Run(()=>InstalledApps.Scan(),token);
            if (_probeRun!=run || token.IsCancellationRequested) return;
            var store=apps.FirstOrDefault(x=>x.AppId==InstalledApps.StoreId);
            var uu=apps.FirstOrDefault(x=>x.Launcher!=null);
            foreach(var app in new[]{store,uu}.OfType<InstalledApp>())
            {
                var existing=NetworkApps.Items.OfType<InstalledApp>().FirstOrDefault(x=>x.Image.Equals(app.Image,StringComparison.OrdinalIgnoreCase));
                if(existing==null) continue;
                bool selected=ReferenceEquals(existing,NetworkApps.SelectedItem);
                NetworkApps.Items.Remove(existing);
                var resolved=IncludeImage(app);
                if(selected) NetworkApps.SelectedItem=resolved;
            }
            var reach="未检测到商店";
            if(store!=null && ModeOf(store.Image)!=AppMode.Block)
            {
                using var client=new HttpClient(new HttpClientHandler { Proxy=new WebProxy($"http://127.0.0.1:{port}"),
                    AllowAutoRedirect=false,UseCookies=false }) { Timeout=TimeSpan.FromSeconds(8) };
                try
                {
                    using var response=await client.GetAsync("https://storeedge.microsoft.com/",HttpCompletionOption.ResponseHeadersRead,token);
                    reach=$"商店服务器可达（HTTP {(int)response.StatusCode}），未验证商店应用";
                }
                catch (HttpRequestException ex) { reach=$"商店服务连接失败（{ex.HttpRequestError}）"; }
                catch (OperationCanceledException) { reach="商店服务连接超时"; }
            }
            else if (store!=null) reach="商店已禁用联网";
            if (_probeRun!=run || token.IsCancellationRequested) return;
            WorkerProbe.Text=$"本账户 {apps.Length} 个入口 · Zone 网关测试：{reach}";
            Directory.CreateDirectory(_appDataDir);
            SaveJson(Path.Combine(_appDataDir,"application-check.json"),new { CheckedUtc=DateTimeOffset.UtcNow, Count=apps.Length,
                Store=store!=null, UuClient=uu!=null, ChatGpt=apps.Any(x=>x.AppId?.StartsWith("OpenAI.ChatGPT_",StringComparison.OrdinalIgnoreCase)==true),
                Proxy=AccountProxyState.Text, GatewayTest=reach });
        }
        catch (Exception ex) { Debug.WriteLine(ex.GetType().Name); if (_probeRun==run) WorkerProbe.Text="本账户应用检查未完成"; }
    }
    private AppMode ModeOf(string image) => _lastServiceStatus?.ApplicationRules?.FirstOrDefault(r =>
        string.Equals(r.Image,image,StringComparison.OrdinalIgnoreCase))?.Mode ?? AppMode.Zone;

    private InstalledApp[] SavedApps()
    {
        if (!File.Exists(AppListPath)) return [];
        try
        {
            var saved = JsonSerializer.Deserialize<string[]>(File.ReadAllText(AppListPath)) ?? [];
            var catalog = InstalledApps.Scan().ToDictionary(a=>a.Key,StringComparer.OrdinalIgnoreCase);
            return saved.Where(k=>!string.IsNullOrWhiteSpace(k)).Select(k=>catalog.GetValueOrDefault(k) ?? InstalledApps.FromFile(k))
                .OfType<InstalledApp>().DistinctBy(a=>a.Key,StringComparer.OrdinalIgnoreCase).ToArray();
        }
        catch (Exception ex) { Debug.WriteLine(ex.GetType().Name); return []; }
    }

    private InstalledApp IncludeImage(InstalledApp app)
    {
        var item = NetworkApps.Items.OfType<InstalledApp>().FirstOrDefault(x => x.Key.Equals(app.Key,StringComparison.OrdinalIgnoreCase));
        if (item == app) return item;
        if (item != null) NetworkApps.Items.Remove(item);
        NetworkApps.Items.Add(app);
        return app;
    }

    private Task<InstalledApp[]>? _loadingApps;
    private async Task LoadAddedAsync()
    {
        if (_scanned) return;
        var saved=await (_loadingApps??=Task.Run(SavedApps));
        if (_scanned) return;
        _scanned=true;
        foreach (var app in saved) IncludeImage(app);
        if (NetworkApps.SelectedIndex < 0 && NetworkApps.Items.Count > 0) NetworkApps.SelectedIndex=0;
    }

    private async void PickImage_Click(object sender,RoutedEventArgs e)
    {
        await LoadAddedAsync();
        if (!IsVisible) return;
        var dlg = new AppPicker(NetworkApps.Items.OfType<InstalledApp>(),Elevated() ? _lastServiceStatus?.AuthorizedWorkSid : null) { Owner=this };
        if (dlg.ShowDialog()!=true || dlg.Choice is not { } app) return;
        try
        {
            NetworkApps.SelectedItem = IncludeImage(app);
            Directory.CreateDirectory(_appDataDir);
            SaveJson(AppListPath,NetworkApps.Items.OfType<InstalledApp>().Select(x=>x.Key).ToArray());
            AppAction.Text = app.Launcher != null ? "已选中客户端。后台服务和其他账户的连接单独运行。" : "已选中，联网规则未改变。";
        }
        catch (Exception) { AppAction.Text="未能保存，请检查文件及访问权限。"; }
    }

    private void NetworkApp_Changed(object sender,SelectionChangedEventArgs e)
    {
        if (NetworkApps.SelectedItem is not InstalledApp item) return;
        ImageLocation.ToolTip = ImageLocation.Text = item.Image;
        WebDirect.Visibility=WfpPolicyEngine.DirectCandidate(item.Image,AppMode.Direct)? Visibility.Visible : Visibility.Collapsed;
        UuDirect.Visibility=WfpPolicyEngine.DirectCandidate(item.Image,AppMode.UuDirect)? Visibility.Visible : Visibility.Collapsed;
        ClientDirect.Visibility=WfpPolicyEngine.DirectCandidate(item.Image,AppMode.ClientDirect)? Visibility.Visible : Visibility.Collapsed;
        AppPolicy.SelectedIndex = (int)ModeOf(item.Image);
        AppConnection.Text = "等待采样";
        AppAction.Text = "";
        OpenNetworkApp.IsEnabled = _serviceRouteLeaseActive && ModeOf(item.Image) != AppMode.Block;
    }

    private void AccountProxy_Click(object sender,RoutedEventArgs e)
    {
        try
        {
            if (!AccountProxy.Authorized(_lastServiceStatus)) return;
            AccountProxy.Enabled = UseAccountProxy.IsChecked == true;
            SyncAccountProxy(_lastServiceStatus,_serviceRouteLeaseActive);
        }
        catch (Exception) { AccountProxyState.Text="无法更改本账户代理。"; }
    }

    private void SyncAccountProxy(ServiceStatusSnapshot? status,bool valid)
    {
        try
        {
            var worker = AccountProxy.Authorized(status);
            var admin = status?.CallerElevated == true && Elevated() && Bound && !NeedsServiceUpdate;
            RuleControls.Visibility = admin ? Visibility.Visible : Visibility.Collapsed;
            RuleControls.IsEnabled = admin && valid;
            OpenNetworkApp.Visibility = UseAccountProxy.Visibility = worker ? Visibility.Visible : Visibility.Collapsed;
            if ((admin || worker) && status?.AuthorizedWorkSid is { } sid)
            {
                if (DateTimeOffset.UtcNow>=_nextStoreCheck) _=CheckStoreEventsAsync(sid);
            }
            else { StoreIssue.Visibility=Visibility.Collapsed; _nextStoreCheck=default; }
            var skipped = status?.SkippedApplicationRules ?? [];
            if (admin) AccountProxyState.Text=skipped.Length == 0
                ? "Claude 和专用浏览器仅走 Zone。其他应用的规则会在重连时自动核对。选“跟随 Zone”并保存可取消规则。"
                : $"{skipped.Length} 条规则未恢复：{string.Join("、",skipped.Select(x=>Path.GetFileName(x.Image)))}。请核对路径后重新保存，或选“跟随 Zone”删除旧规则。";
            else if (!Elevated() && (worker || _knownWorkDesktop))
            {
                UseAccountProxy.IsChecked = AccountProxy.Enabled;
                AccountProxyState.Text = AccountProxy.Update(status,valid);
                if (worker && valid && status?.LiveRoute is { RunId:{Length:>0} run, ListenPort:ushort port } && _probeRun!=run)
                {
                    _probeRun=run;
                    _=CheckWorkerAsync(run,port);
                }
            }
            else AccountProxyState.Text="等待专用账户与服务连接";
            if (!worker || !valid) { _probeRun=null; WorkerProbe.Visibility=Visibility.Collapsed; }
            foreach (var rule in (status?.ApplicationRules ?? []).Concat(skipped))
                if (!NetworkApps.Items.OfType<InstalledApp>().Any(x=>x.Image.Equals(rule.Image,StringComparison.OrdinalIgnoreCase)))
                    IncludeImage(new(rule.Image,Path.GetFileNameWithoutExtension(rule.Image)));
            if (_lastRun != status?.LiveRoute.RunId)
            {
                _lastRun = status?.LiveRoute.RunId;
                AppPolicy.SelectedIndex = NetworkApps.SelectedItem is InstalledApp item ? (int)ModeOf(item.Image) : 0;
                AppAction.Text="";
            }
        }
        catch(Exception) { AccountProxyState.Text="代理设置未核实，请检查 Windows 代理设置。"; }
    }

    private async Task ObserveSelectedAsync(int gateway,int port,long epoch)
    {
        await LoadAddedAsync();
        if (NetworkApps.SelectedItem is not InstalledApp item || _lastServiceStatus?.AuthorizedWorkSid is not { } sid) return;
        if (gateway <= 0 || epoch != _trafficEpoch || _lastServiceStatus.ApplicationRules == null)
        { OpenNetworkApp.IsEnabled=false; AppConnection.Text="线路与规则待核对"; return; }
        var mode = ModeOf(item.Image);
        OpenNetworkApp.IsEnabled = gateway > 0 && mode != AppMode.Block;
        string sample;
        try { sample = await Task.Run(()=>AppTraffic.Observe(item.Image,sid,gateway,port)); }
        catch (Exception) { sample="暂时无法核实"; }
        if (epoch != _trafficEpoch || !ReferenceEquals(item,NetworkApps.SelectedItem) || mode != ModeOf(item.Image)) return;
        var title = mode switch { AppMode.Block=>"已禁止联网", AppMode.Direct=>"已允许网页直连", AppMode.UuDirect or AppMode.ClientDirect=>"已允许直连", _=>"跟随 Zone" };
        AppConnection.Text=$"规则：{title} · TCP 观察：{sample}";
    }

    private async void ApplyNetworkRule_Click(object sender,RoutedEventArgs e)
    {
        if (!Elevated() || NetworkApps.SelectedItem is not InstalledApp item || _lastServiceStatus is not { CallerElevated:true } s || !Bound || NeedsServiceUpdate) return;
        var mode = (AppMode)AppPolicy.SelectedIndex;
        if (mode == ModeOf(item.Image) && s.SkippedApplicationRules?.Any(x=>x.Image.Equals(item.Image,StringComparison.OrdinalIgnoreCase)) != true) { AppAction.Text="当前已使用此规则。"; return; }
        if (mode is AppMode.UuDirect or AppMode.ClientDirect && MessageBox.Show(this,$"允许专用账户的 {item.Name} 直连并记住此规则吗？重连时会重新核对程序身份。\n{item.Image}\n\n该程序可使用所有 TCP、UDP 出站端口，远端可能看到本机真实 IP。其他程序不继承此规则。", "允许应用直连",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
        var notice=Path.GetFileName(item.Image).Equals("WinStore.App.exe",StringComparison.OrdinalIgnoreCase)
            ? "\nZone 管理的专用账户代理将临时跳过 storeedge.microsoft.com、da.xboxservices.com、displaycatalog.mp.microsoft.com 和 storeedgefd.dsx.mp.microsoft.com。其他应用仍受原防火墙规则限制。" : "";
        if (mode == AppMode.Direct && MessageBox.Show(this,$"允许专用账户中的以下程序使用真实网络并记住此规则吗？重连时会重新核对程序身份。\n{item.Image}\n\n仅限 TCP 80 和 443。目标网站可能看到本机真实 IP。子程序不继承此规则。{notice}", "允许网页直连",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
        try
        {
            var result=await PolicyPipeClient.SendAsync(new(PolicyOperation.SetApplicationRule,WorkspaceId:s.WorkspaceId,
                ApplicationRule:new(item.Image,mode),ExpectedRun:s.LiveRoute.RunId,RememberRule:true),timeoutMs:15000,ct:_monitorLifetime.Token,expectedServerPid:s.ServerProcessId);
            await RefreshMonitorAsync(true);
            if (ReferenceEquals(NetworkApps.SelectedItem,item)) AppAction.Text=result.Message;
        }
        catch (Exception) { AppAction.Text="无法核对规则，请刷新后查看当前状态。"; }
    }

    private async void OpenNetworkApp_Click(object sender,RoutedEventArgs e)
    {
        if (NetworkApps.SelectedItem is not InstalledApp item || Elevated()) return;
        try
        {
            if (!await QueryServiceStatusAsync(true) || !AccountProxy.Authorized(_lastServiceStatus) || !_serviceRouteLeaseActive ||
                !ReferenceEquals(NetworkApps.SelectedItem,item) || !WfpPolicyEngine.LocalImage(item.Image) || ModeOf(item.Image)==AppMode.Block)
            { AppAction.Text="请检查线路、应用位置和联网规则。"; return; }
            if (item.AppId != null) DesktopPackage.ActivateRegistered(item);
            else
            {
                using var process=Process.Start(InstalledApps.StartInfo(item,_serviceAuthoritativePort,ModeOf(item.Image).AllowsDirect()));
                if (process == null) { AppAction.Text="未能启动"; return; }
            }
            AppAction.Text="已请求启动，等待实际连接。";
        }
        catch (InvalidDataException ex) { AppAction.Text=ex.Message; }
        catch (Exception ex) { AppAction.Text=$"启动失败，请重新扫描应用。（0x{ex.HResult:X8}）"; }
    }
}
