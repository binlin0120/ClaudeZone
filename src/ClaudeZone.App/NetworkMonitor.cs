using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Security;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private readonly CancellationTokenSource _monitorLifetime = new();
    private readonly DispatcherTimer _monitor = new() { Interval = TimeSpan.FromSeconds(5) };
    private readonly DispatcherTimer _expiry = new();
    private long _statusSequence;
    private DateTimeOffset _networkChangedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _nextNetworkRead;
    private int _intervalSeconds = 120;
    private bool _reading, _readAgain, _measuring;
    private string? _preferencesPath;

    private bool _useEdge;
    private string BrowserName => _useEdge ? "Edge" : "Chrome";
    private record Preferences(bool Dark, int Interval, bool Edge = false);

    private void BrowserChoice_Changed(object sender, SelectionChangedEventArgs e)
    {
        var edge = ((ComboBox)sender).SelectedIndex == 1;
        if (_useEdge == edge) return;
        _useEdge = edge;
        BrowserTitle.Text = "专用 " + BrowserName;
        System.Windows.Automation.AutomationProperties.SetName(LaunchChromeBusinessBtn, BrowserTitle.Text);
        BrowserIcon.Source = new System.Windows.Media.Imaging.BitmapImage(new Uri(
            "pack://application:,,,/ClaudeZone.App;component/Brand/" + (edge ? "scan-search.png" : "chrome.png")));
        SaveAppearance();
        if (!IsLoaded || _preferencesPath == null) return;
        ResetBrowserCheck();
        RenderMonitor();
    }
    internal record NetworkInfo(string Name, string Internet, string Color);

    private void RestoreAppearance()
    {
        var path = Path.Combine(_appDataDir, "appearance.json");
        if (IsLoaded && File.Exists(path))
        {
            try
            {
                if (JsonSerializer.Deserialize<Preferences>(File.ReadAllText(path)) is { } preferences)
                {
                    var index = Array.IndexOf(new[] { 30, 60, 120, 300 }, preferences.Interval);
                    PollInterval.SelectedIndex = index >= 0 ? index : 2;
                    BrowserChoice.SelectedIndex = preferences.Edge ? 1 : 0;
                    ChangeTheme(preferences.Dark);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
            { FooterMessage.Text = "无法读取外观偏好，已使用默认设置。"; }
        }
        _preferencesPath = path;
    }

    private void SaveAppearance()
    {
        if (_preferencesPath is null) return;
        try
        {
            Directory.CreateDirectory(_appDataDir);
            File.WriteAllText(_preferencesPath, JsonSerializer.Serialize(new Preferences(ThemeManager.IsDark, _intervalSeconds, _useEdge)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { FooterMessage.Text = "无法保存外观偏好，本次设置仅在当前窗口生效。"; }
    }

    private void ChangeTheme(bool dark)
    {
        ThemeManager.ApplyTheme(dark);
        ThemeGlyph.Text = dark ? "\uE706" : "\uE708";
        SaveAppearance();
    }

    private void PollInterval_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (((ComboBox)sender).SelectedItem is ComboBoxItem item && int.TryParse(item.Tag?.ToString(), out var seconds))
        {
            _intervalSeconds = seconds;
            _nextNetworkRead = default;
            SaveAppearance();
        }
    }

    // NLM reports Windows' existing connectivity assessment; the UI never dials an external endpoint.
    internal static NetworkInfo ReadNetwork()
    {
        object? manager = null;
        try
        {
            var type = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"), true)!;
            manager = Activator.CreateInstance(type)!;
            dynamic nlm = manager;
            if (!nlm.IsConnected) return new("未连接", "已断开", "DangerBrush");
            var online = (bool)nlm.IsConnectedToInternet;
            string? profile = null;
            foreach (dynamic network in nlm.GetNetworks(1))
            {
                try
                {
                    bool connected = network.IsConnectedToInternet;
                    if (connected || profile is null) profile = network.GetName();
                    if (connected) break;
                }
                finally { Marshal.ReleaseComObject((object)network); }
            }
            return new(string.IsNullOrWhiteSpace(profile) ? "已连接" : profile,
                online ? "已连通" : "仅本地", online ? "SuccessBrush" : "WarnBrush");
        }
        catch (Exception)
        {
            // A working adapter alone cannot prove Internet access.
            return new("未知", "未确认", "TextSecondaryBrush");
        }
        finally { if (manager is not null) Marshal.ReleaseComObject(manager); }
    }

    private void StartMonitor()
    {
        NetworkChange.NetworkAvailabilityChanged += NetworkChanged;
        NetworkChange.NetworkAddressChanged += NetworkChanged;
        WorkspaceIdTextBox.TextChanged += WorkspaceChanged;
        _monitor.Tick += MonitorTick;
        _trafficExpiry.Tick += TrafficExpired;
        _expiry.Tick += ExpireLease;
        _monitor.Start();
        _ = RefreshMonitorAsync(true);
    }

    private void StopMonitor()
    {
        _monitorLifetime.Cancel();
        _trafficExpiry.Stop();
        NetworkChange.NetworkAvailabilityChanged -= NetworkChanged;
        NetworkChange.NetworkAddressChanged -= NetworkChanged;
        WorkspaceIdTextBox.TextChanged -= WorkspaceChanged;
        _monitor.Stop();
        _expiry.Stop();
    }

    private void NetworkChanged(object? sender, EventArgs args) => Dispatcher.InvokeAsync(() =>
    {
        if (_monitorLifetime.IsCancellationRequested) return;
        _networkChangedAt = DateTimeOffset.UtcNow;
        NetworkValue.Text = InternetValue.Text = "检测中";
        WorkspaceChanged(this, null);
    });

    private void WorkspaceChanged(object sender, TextChangedEventArgs? args)
    {
        ++_statusSequence;
        ApplySnapshot(null, true);
        RenderMonitor();
        _ = RefreshMonitorAsync(true);
    }

    private void ExpireLease(object? sender, EventArgs e)
    {
        _expiry.Stop();
        ApplySnapshot(_lastServiceStatus, true);
        RenderMonitor();
    }

    private async void MonitorTick(object? sender, EventArgs e) => await RefreshMonitorAsync(false);
    private async void ReadStatus_Click(object sender, RoutedEventArgs e) => await RefreshMonitorAsync(true);

    private async Task RefreshMonitorAsync(bool force)
    {
        if (_monitorLifetime.IsCancellationRequested) return;
        if (_reading) { _readAgain |= force; return; }
        _reading = true;
        try
        {
            var now = DateTimeOffset.UtcNow;
            if (force || now >= _nextNetworkRead)
            {
                var before = _networkChangedAt;
                var info = await Task.Run(ReadNetwork).WaitAsync(TimeSpan.FromSeconds(3), _monitorLifetime.Token);
                if (before != _networkChangedAt || _monitorLifetime.IsCancellationRequested) return;
                NetworkValue.Text = info.Name;
                NetworkTile.ToolTip = info.Name;
                Status(InternetValue, info.Internet, info.Color);
                InternetTile.ToolTip = $"Windows 连通性评估 · {DateTime.Now:HH:mm:ss}，不代表专用应用放行";
                _nextNetworkRead = now.AddSeconds(_intervalSeconds);
            }
            if (!Bound && now >= _nextDiscovery && Page1.Visibility != Visibility.Visible)
            {
                _nextDiscovery = now.AddSeconds(15);
                await DiscoverWorkAccountAsync();
            }
            if (now < _appInspectionAt || now >= _appInspectionAt.AddMinutes(2)) await RefreshAppsAsync();
            var connected = await QueryServiceStatusAsync(monitor: true);
            if (connected && IsWorkDesktop && _serviceRouteLeaseActive && !_runningTask && !_startingApp &&
                (now < _clockCheckedAt || now >= _clockCheckedAt.AddMinutes(2)))
                await RefreshClockForLaunchAsync();
            if (!_monitorLifetime.IsCancellationRequested)
            {
                RenderMonitor();
                await RefreshTrafficAsync();
            }
        }
        catch (OperationCanceledException) when (_monitorLifetime.IsCancellationRequested) { }
        catch (Exception error)
        {
            ApplySnapshot(null, true);
            Status(InternetValue, "未确认", "WarnBrush");
            NetworkValue.Text = "未知";
            _expiry.Stop();
            LaunchChromeBusinessBtn.IsEnabled = LaunchClaudeDesktopBtn.IsEnabled = LaunchTerminalBtn.IsEnabled = false;
            LaunchChromeVerifyBtn.IsEnabled = false;
            UpdateBrowserConfirmControls();
            Status(ServiceValue, "未确认", "WarnBrush");
            Status(PermitValue, "未确认", "WarnBrush");
            Status(CardNetworkStatus, "未确认", "WarnBrush");
            RouteValue.Text = DelayValue.Text = "—";
            TimeTile.ToolTip = Redaction.SafeError(error);
        }
        finally
        {
            _reading = false;
            if (_readAgain) { _readAgain = false; _ = RefreshMonitorAsync(true); }
        }
    }

    private static void Status(TextBlock label, string text, string color)
    {
        label.Text = text;
        label.SetResourceReference(TextBlock.ForegroundProperty, color);
    }

    internal static bool IsCurrent(LiveRouteSnapshot? route, DateTimeOffset now, DateTimeOffset changed) =>
        route is { Active: true, GatewayRunning: true, IsLeaseCurrentlyValid: true, ListenPort: > 0 }
        && route.LeaseExpiresUtc > now && route.VerifiedAtUtc > changed && route.VerifiedAtUtc <= now
        && !string.IsNullOrWhiteSpace(route.MeasuredExitIPv4);

    internal static int? ProbeDuration(LiveRouteSnapshot route)
    {
        var values = (route.ProbeSources ?? []).Where(p => p.Ok && p.ElapsedMs > 0 && p.ObservedIp == route.MeasuredExitIPv4)
            .Select(p => p.ElapsedMs!.Value).Order().ToArray();
        if (values.Length == 0) return null;
        return (int)Math.Round(((double)values[(values.Length-1)/2]+values[values.Length/2])/2);
    }

    private static string RouteHint(string? reason) => reason switch
    {
        "retry_no_probe" => "出口检测站暂时没有响应。已暂停联网，10 秒后自动重新验证一次。",
        "initial_INSUFFICIENT_PROBE_CONSENSUS" or "reverify_INSUFFICIENT_PROBE_CONSENSUS" => "没有足够的检测站确认出口。请在主账户重新连接或更换节点。",
        "retry_single_probe" => "只有一个检测站响应。专用账户已暂停联网，10 秒后自动重新验证一次。",
        "restart_route" => "正在重新验证线路，验证通过后才会放行。",
        "initial_SINGLE_PROBE_REJECTED" or "reverify_SINGLE_PROBE_REJECTED" => "只有一个检测站确认出口，暂未放行。请稍后在主账户重新连接。",
        "host_network_or_route_changed" => "电脑网络已变化，请在主账户重新连接线路。",
        null or "" => "等待主账户连接并验证线路。",
        _ => "专用账户尚未放行，请在主账户查看线路并重新连接。"
    };

    private void RenderMonitor()
    {
        var route = _lastServiceStatus?.LiveRoute;
        var now = DateTimeOffset.UtcNow;
        var valid = IsCurrent(route, now, _networkChangedAt);
        if (!valid && _serviceRouteLeaseActive) ApplySnapshot(_lastServiceStatus, true);
        _expiry.Stop();
        if (valid)
        {
            _expiry.Interval = route!.LeaseExpiresUtc!.Value - now + TimeSpan.FromMilliseconds(1);
            _expiry.Start();
        }
        Status(ServiceValue, _serviceConnected ? "● 运行中" : "● 未连接", _serviceConnected ? "SuccessBrush" : "WarnBrush");
        ServiceTile.ToolTip = SidebarServiceStateText.Text;
        RouteValue.Text = route?.RouteId ?? "未连接";
        RouteTile.ToolTip = valid ? $"{route!.RouteId} · 出口 {route.MeasuredExitIPv4} · {route.ObservedCountry ?? "未知地区"}\n点击管理线路" : "查看线路与网络设置";
        UpdateBrowserConfirmControls();
        UpdateLaunchGateControls();
        var (state, color) = valid && NeedsServiceUpdate ? ("版本不符", "WarnBrush")
            : valid && !IsWorkDesktop ? ("线路正常", "SuccessBrush")
            : valid && LaunchChromeBusinessBtn.IsEnabled ? ("已放行", "SuccessBrush")
            : valid ? (GateSummary.Text, "WarnBrush") : !_serviceConnected ? ("未确认", "TextSecondaryBrush")
            : route?.LastTripReason is "retry_single_probe" or "retry_no_probe" or "restart_route" ? ("复查中", "WarnBrush")
            : route?.LastTripReason is not null ? ("已撤销", "DangerBrush")
            : _serviceGatewayRunning ? ("待验证", "WarnBrush") : ("未放行", "WarnBrush");
        Status(PermitValue, "● " + state, color);
        Status(CardNetworkStatus, state, color);
        PermitTile.ToolTip = valid && IsWorkDesktop ? LaunchGateStatusText.Text : valid ? $"网络验证时间 {route!.VerifiedAtUtc?.ToLocalTime():HH:mm:ss}，应用启动仍需独立检查" :
            RouteHint(route?.LastTripReason);
        var elapsed = valid ? ProbeDuration(route!) : null;
        DelayValue.Text = _measuring ? "复验中…" : elapsed is null ? "—" : $"{elapsed} ms";
        DelayTile.ToolTip = valid ? "本轮成功出口请求的耗时中位数（含连接与响应），点击立即复验线路" : "暂无有效线路实测";
        TimeValue.Text = DateTime.Now.ToString("HH:mm:ss");
        TimeTile.ToolTip = "最近状态回读时间，点击立即刷新";
        MeasureExitButton.IsEnabled = !_serviceGatewayRunning && !_measuringExit && (_activeLoadedSecretId == null || Elevated());
        var supported = _edition?.IsSingleLanguageLocked == false;
        var bound = supported && _serviceConnected && !string.IsNullOrEmpty(_serviceBoundWorkSid);
        Status(CardAccountStatus, !supported ? (_edition is null ? "未检查" : "不支持") : bound ? "账户已绑定" : "待核验",
            bound ? "SuccessBrush" : "WarnBrush");
    }

    private async void Measure_Click(object sender, RoutedEventArgs e)
    {
        if (_measuring) return;
        if (!IsCurrent(_lastServiceStatus?.LiveRoute, DateTimeOffset.UtcNow, _networkChangedAt))
        {
            ShowPage(2);
            return;
        }
        _measuring = true;
        DelayValue.Text = "复验中…";
        var workspace = WorkspaceIdTextBox.Text.Trim();
        try
        {
            var response = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(PolicyOperation.TriggerReverify,
                WorkspaceId: workspace), timeoutMs: 15000, ct: _monitorLifetime.Token);
            if (!response.Ok && WorkspaceIdTextBox.Text.Trim() == workspace) HeaderLiveStatus.Text = "线路复验未通过：" + response.Message;
        }
        catch (Exception error) { HeaderLiveStatus.Text = "复验未完成：" + Redaction.SafeError(error); }
        finally
        {
            _measuring = false;
            await RefreshMonitorAsync(true);
        }
    }
}
