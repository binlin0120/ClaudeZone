using System.IO;
using System.Security.Principal;
using System.Windows;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private CancellationTokenSource? _browserRun;
    private DateTimeOffset _browserNext;
    private VerificationStatus _browserStatus = VerificationStatus.NotChecked;
    private string _browserNote = "线路连接后自动检查。";
    private long _browserEpoch;

    private bool BrowserNeedsRegion => NeedsRegionChoice || (!_manualTemplate && string.IsNullOrWhiteSpace(_serviceObservedCountry));

    private bool BrowserReady() => !BrowserNeedsRegion && _browserStatus == VerificationStatus.Passed && _browserConfirmation is { Status: VerificationStatus.Passed } proof &&
        proof.BoundEpoch == _evidenceStore.ActiveEpoch && proof.BoundRouteId == _serviceRouteId &&
        proof.MeasuredGatewayExitIPv4 == _serviceMeasuredExitIPv4 && proof.ConfirmedUtc.AddMinutes(5) > DateTimeOffset.UtcNow &&
        IsCurrent(_lastServiceStatus?.LiveRoute, DateTimeOffset.UtcNow, _networkChangedAt);

    private void ShowBrowserCheck_Click(object sender, RoutedEventArgs e)
    {
        ShowPage(2);
        BrowserPanel.UpdateLayout();
        BrowserPanel.BringIntoView();
    }

    private void RetryBrowser_Click(object sender, RoutedEventArgs e)
    {
        if (_browserRun != null) return;
        ResetBrowserCheck();
        UpdateBrowserConfirmControls();
    }

    private void ResetBrowserCheck()
    {
        _browserRun?.Cancel();
        _browserNext = default;
        _browserConfirmation = null;
        _browserStatus = VerificationStatus.NotChecked;
        _browserNote = "等待自动检查。";
        BrowserTileState.Text = "等待检查";
        BrowserConfirmStatusText.Text = _browserNote;
        RetryBrowserBtn.Visibility = Visibility.Collapsed;
        RecordBrowserState();
    }

    private void RecordBrowserState()
    {
        var time = _browserConfirmation?.ConfirmedUtc ?? DateTimeOffset.UtcNow;
        _evidenceStore.TryRecordResult(_evidenceStore.ActiveEpoch, new EvidenceCheckItem("08", "dns", "浏览器自动检查",
            _browserStatus, _browserNote, "", time, time.AddMinutes(5), BrowserName));
    }

    private void DisplayBrowserState(VerificationStatus status, string note, string tile)
    {
        if (_browserStatus == status && _browserNote == note && BrowserTileState.Text == tile) return;
        _browserStatus = status;
        _browserNote = note;
        BrowserTileState.Text = tile;
        Status(BrowserConfirmStatusText, note, status switch {
            VerificationStatus.Passed => "SuccessBrush", VerificationStatus.Failed => "WarnBrush", _ => "TextSecondaryBrush"
        });
        RetryBrowserBtn.Visibility = status == VerificationStatus.Failed ? Visibility.Visible : Visibility.Collapsed;
        RecordBrowserState();
        RedrawEvidenceGridFromStore();
    }

    private void UpdateBrowserConfirmControls()
    {
        var session = _lastServiceStatus;
        var now = DateTimeOffset.UtcNow;
        var ready = Bound && IsCurrent(session?.LiveRoute, now, _networkChangedAt);
        BrowserPanel.Visibility = ready ? Visibility.Visible : Visibility.Collapsed;
        if (_monitorLifetime.IsCancellationRequested) return;
        if (!ready || session == null)
        {
            DisplayBrowserState(VerificationStatus.NotChecked, "连接线路后自动检查出口、语言和时区。", "等待连接");
            return;
        }
        MeasuredExitDisplayText.Text = $"浏览器自动检查  ·  线路出口 {_serviceMeasuredExitIPv4}";
        using var user = WindowsIdentity.GetCurrent();
        if (session.CallerElevated || user.User?.Value != session.AuthorizedWorkSid)
        {
            DisplayBrowserState(VerificationStatus.NotChecked, "切换到专用账户，打开 Claude Zone 后会自动检查出口、语言和时区。", "等待专用账户");
            return;
        }
        if (NeedsServiceUpdate || session.AuthorizedWorkSessionId != session.CallerSessionId)
        {
            DisplayBrowserState(VerificationStatus.NotChecked, NeedsServiceUpdate ? "请在主账户停止线路并切换新版服务。" : "等待 Windows 确认专用账户已登录。", "等待登录确认");
            return;
        }
        if (BrowserNeedsRegion)
        {
            DisplayBrowserState(VerificationStatus.NotChecked, "请先在环境切换中选择出口城市。", "待选择城市");
            return;
        }
        if (_browserEpoch != _evidenceStore.ActiveEpoch) ResetBrowserCheck();
        if (_browserRun != null || now < _browserNext || !IsLoaded || _edition == null ||
            TemplateCombo.SelectedItem is not RegionEnvironmentTemplate template) return;
        _browserEpoch = _evidenceStore.ActiveEpoch;
        _browserRun = CancellationTokenSource.CreateLinkedTokenSource(_monitorLifetime.Token);
        _ = CheckBrowserAsync(_browserRun, template, _browserEpoch);
    }

    private async Task CheckBrowserAsync(CancellationTokenSource run, RegionEnvironmentTemplate template, long epoch)
    {
        var ct = run.Token;
        var edge = _useEdge;
        var exit = _serviceMeasuredExitIPv4!;
        var route = _serviceRouteId!;
        bool Current() => !BrowserNeedsRegion && edge == _useEdge && !ct.IsCancellationRequested && epoch == _evidenceStore.ActiveEpoch &&
            ReferenceEquals(template, TemplateCombo.SelectedItem) && _serviceRouteId == route && _serviceMeasuredExitIPv4 == exit &&
            IsCurrent(_lastServiceStatus?.LiveRoute, DateTimeOffset.UtcNow, _networkChangedAt);
        _browserConfirmation = null;
        LaunchChromeBusinessBtn.IsEnabled = false;
        try
        {
            for (var attempt = 0; attempt < 2 && Current(); attempt++)
            {
                DisplayBrowserState(VerificationStatus.Checking, attempt == 0 ? $"正在用专用 {BrowserName} 检查出口、网页语言和时区…" : "上次检查未完成，正在自动重试…", "检查中…");
                try
                {
                    if (attempt == 1) await Task.Delay(2000, ct);
                    var auth = await AuthorizeLaunchLiveAsync(LaunchPurpose.RestrictedVerification);
                    if (!Current()) return;
                    if (!auth.Allowed) throw new UnauthorizedAccessException();
                    var result = await BrowserProbe.RunAsync(auth.Port, template, attempt == 1, ct, edge);
                    if (!Current()) return;
                    if (!await QueryServiceStatusAsync(monitor: true)) throw new IOException();
                    if (!Current()) return;
                    var evidence = result.Compare(exit, template, route, epoch);
                    _browserConfirmation = evidence;
                    _browserNext = evidence.ConfirmedUtc.AddMinutes(evidence.Status == VerificationStatus.Passed ? 5 : 1);
                    DisplayBrowserState(evidence.Status, $"专用 {BrowserName} · {evidence.StatusNote}（仅检查专用窗口）", result.Summary(template, evidence));
                    return;
                }
                catch (Exception error)
                {
                    if (!Current()) return;
                    if (attempt == 0 && error is not (FileNotFoundException or UnauthorizedAccessException)) continue;
                    _browserNext = DateTimeOffset.UtcNow.AddMinutes(2);
                    DisplayBrowserState(VerificationStatus.Failed, error switch {
                        FileNotFoundException => $"没有找到 {BrowserName}，请在设置中选择已安装的浏览器。",
                        UnauthorizedAccessException => "暂时无法启动检查，请核对专用账户、共享目录和线路状态。",
                        OperationCanceledException => "浏览器检查超时，稍后会自动重试。",
                        _ => "浏览器未能核实出口，稍后会自动重试。"
                    }, error switch {
                        FileNotFoundException => "未找到浏览器",
                        UnauthorizedAccessException => "检查未获准",
                        OperationCanceledException => "检查超时",
                        _ => "出口待复核"
                    });
                }
            }
        }
        finally
        {
            run.Dispose();
            _browserRun = null;
            if (!_monitorLifetime.IsCancellationRequested) RenderMonitor();
        }
    }
}
