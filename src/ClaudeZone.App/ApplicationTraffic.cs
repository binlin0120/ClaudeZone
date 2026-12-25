using System.Diagnostics;
using System.IO;
using System.Windows;
using ClaudeZone.Core;
using ClaudeZone.Core.Environment;
using System.Windows.Threading;
using ClaudeZone.Core.Apps;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private readonly DispatcherTimer _trafficExpiry = new() { Interval = TimeSpan.FromSeconds(12) };
    private long _trafficEpoch;

    private CancellationTokenSource? _desktopTransfer;

    private bool _installingDesktop;
    private string DeploymentReceipt => Path.Combine(_appDataDir, "DesktopInstaller", "provisioned.json");

    private bool DesktopNeedsLogon()
    {
        try
        {
            var at = DesktopProvisioning.Receipt();
            if (at == 0 && File.Exists(DeploymentReceipt))
                at = System.Text.Json.JsonSerializer.Deserialize<long>(File.ReadAllText(DeploymentReceipt));
            using var current = Process.GetCurrentProcess();
            return at <= DateTimeOffset.UtcNow.ToFileTime() && DesktopProvisioning.RequiresSignOut(at,
                InteractiveLogon.Read((uint)current.SessionId)?.LogonFileTime);
        }
        catch (Exception) { return false; } // A receipt is a UI hint, never proof of installation.
    }

    private string DesktopLogonHint() => "Windows 已完成整机部署，当前账户还没有启动入口。\n" + ReloginSteps(System.Environment.UserName);

    private void DisplayDesktop(AppDetectionResult desktop)
    {
        if (_desktopTransfer != null || _installingDesktop) return;
        if (!IsWorkDesktop && Elevated())
        {
            DesktopSubtitle.Text = "确认整机安装";
            LaunchClaudeDesktopBtn.ToolTip = "读取专用账户下载的官网包，核对签名后由你确认安装。";
            return;
        }
        var pending = !desktop.DirectReady && DesktopNeedsLogon();
        DesktopSubtitle.Text = desktop.DirectReady ? "打开官网版" : pending ? "需注销后重新登录" : desktop.StoreOnly ? "另装官网版" : "安装官网版";
        LaunchClaudeDesktopBtn.ToolTip = desktop.DirectReady ? DesktopProvisioning.CoworkStatus() + " 请到「网络与验证」查看实际连接。" :
            pending ? DesktopLogonHint() : "通过专用线路下载，随后在主账户的 Zone 里确认安装。";
    }

    private async Task PrepareDesktopAsync(ushort port)
    {
        using var transfer = CancellationTokenSource.CreateLinkedTokenSource(_monitorLifetime.Token);
        _desktopTransfer = transfer;
        DesktopSubtitle.Text = "连接官网 · 点此取消";
        LaunchClaudeDesktopBtn.ToolTip = "正在通过专用线路下载，点击取消。";
        FooterMessage.Text = "正在获取 Claude 官网完整包，无需运行 Claude Setup.exe。";
        var progress = new Progress<TransferStatus>(p =>
        {
            if (_desktopTransfer != transfer || _installingDesktop || transfer.IsCancellationRequested) return;
            DesktopSubtitle.Text = p.Checking ? "正在核对签名…" : $"{p.Percent:F0}% · 点此取消";
            FooterMessage.Text = p.Checking ? "正在核对 Windows 签名和官网版身份…" : p.Summary;
        });
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(transfer.Token);
            timeout.CancelAfter(TimeSpan.FromMinutes(30));
            await DesktopInstaller.PrepareAsync(port, Path.Combine(_appDataDir, "DesktopInstaller"), progress, timeout.Token);
            transfer.Token.ThrowIfCancellationRequested();
            FooterMessage.Text = "官网包已验证，请切到主账户确认安装。";
            MessageBox.Show(this, "官网安装包已就绪。\n\n点击左下角「切换账户」，登录主账户。在 Claude Zone 首页点击「Claude Desktop → 确认整机安装」。\n\n这里无需输入管理员 PIN 或密码。",
                "下一步：切换到主账户", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (OperationCanceledException)
        {
            FooterMessage.Text = transfer.IsCancellationRequested ? "下载已取消或线路已变化。请在检查通过后重新点击。" : "官网下载超时，请稍后重试。";
        }
        catch (Exception error)
        {
            if (!_monitorLifetime.IsCancellationRequested) MessageBox.Show(this, error switch
            {
                InvalidDataException e => e.Message,
                IOException or UnauthorizedAccessException => "无法保存安装包。请关闭旧安装窗口并检查磁盘空间。",
                _ => "未能通过专用线路下载官网完整包。请检查网络放行状态后重试。"
            }, "Claude Desktop 安装");
        }
        finally
        {
            _desktopTransfer = null;
            if (!_monitorLifetime.IsCancellationRequested) DisplayDesktop(ClaudeAppsManager.DetectClaudeDesktop());
        }
    }

    private bool CanManageDesktop => !IsWorkDesktop && Bound && !NeedsServiceUpdate &&
        _lastServiceStatus is { CallerElevated: true, AuthorizedWorkSid: { Length: > 0 } sid } snap &&
        snap.WfpAudit.HasActivePersistentDualStackBlockForSid(sid) && Elevated();

    private void DesktopDiagnostic(string stage, int code, bool launch = false)
    {
        try
        {
            var folder = Path.Combine(_appDataDir, "DesktopInstaller");
            Directory.CreateDirectory(folder);
            File.WriteAllText(Path.Combine(folder, launch ? "last-launch.log" : "last-deployment.log"),
                $"{DateTimeOffset.UtcNow:O} {BuildInfo.CandidateVersion} {stage} 0x{code:X8}");
        }
        catch (Exception) { /* Logging must not change the deployment outcome. */ }
    }

    private async Task ManageDesktopAsync()
    {
        if (!CanManageDesktop || _installingDesktop) return;
        var bound = _lastServiceStatus!;
        var sid = bound.AuthorizedWorkSid!;
        _installingDesktop = true;
        DesktopSubtitle.Text = "正在验签…";
        LaunchClaudeDesktopBtn.ToolTip = FooterMessage.Text = "正在核对专用账户的官网包和签名…";
        var phase = "Package";
        try
        {
            DesktopDiagnostic(phase, 0);
            var result = await DesktopProvisioning.RunAsync(sid, async () =>
            {
                if (MessageBox.Show(this,
                    "已验证专用账户下载的 Claude 官网包。\n\n安装官网版和 Cowork 系统服务后，这台电脑的所有 Windows 账户都会获得官网版入口，包括主账户。商店版会保留。\n\n现在为整台电脑安装吗？",
                    "确认整机安装", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return false;
                phase = "Binding";
                var check = await ClaudeZone.Core.Ipc.PolicyPipeClient.GetStatusAsync(workspaceId: bound.WorkspaceId,
                    timeoutMs: 3500, ct: _monitorLifetime.Token);
                if (!check.Ok || check.Snapshot is not { CallerElevated: true, WorkspaceBound: true } fresh ||
                    !CanManageDesktop || fresh.ServerProcessId != bound.ServerProcessId || fresh.WorkspaceId != bound.WorkspaceId ||
                    fresh.AuthorizedWorkSid != sid || fresh.Version != BuildInfo.CandidateVersion || fresh.Commit != BuildInfo.CommitSha ||
                    _lastServiceStatus?.AuthorizedWorkSid != sid || !fresh.WfpAudit.HasActivePersistentDualStackBlockForSid(sid))
                    throw new InvalidDataException("工作区或专用账户已变化。请检查工作区后重新确认安装。");
                phase = "Deploy";
                DesktopDiagnostic(phase, 0);
                DesktopSubtitle.Text = "正在安装…";
                LaunchClaudeDesktopBtn.ToolTip = FooterMessage.Text = "Windows 正在部署官网版，完成后 Zone 会自动核对结果。";
                return true;
            }, _monitorLifetime.Token);
            DesktopDiagnostic(result.Stage.ToString(), result.Code);
            FooterMessage.Text = result.Message;
            MessageBox.Show(this, result.Message, "Claude Desktop 安装", MessageBoxButton.OK,
                result.Stage is DesktopProvisioning.Step.Complete or DesktopProvisioning.Step.Restart ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        catch (OperationCanceledException)
        {
            DesktopDiagnostic("Cancelled", 0);
            FooterMessage.Text = "已取消，官网包已保留。";
        }
        catch (Exception error)
        {
            DesktopDiagnostic(phase, error.HResult);
            FooterMessage.Text = error switch
            {
                InvalidDataException e => e.Message,
                FileNotFoundException or DirectoryNotFoundException => "没有找到官网安装包。请先切到专用账户，在 Zone 首页点击 Claude Desktop 下载。",
                _ when phase == "Binding" => "无法复查工作区绑定，请检查主账户的工作区服务。",
                _ when phase == "Deploy" => $"无法读取 Windows 部署结果，请先核对 DISM 日志。（0x{error.HResult:X8}）",
                _ => $"无法读取或验证专用账户的安装包，请等待下载完成。（0x{error.HResult:X8}）"
            };
            MessageBox.Show(this, FooterMessage.Text, "Claude Desktop 安装", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            _installingDesktop = false;
            DisplayDesktop(ClaudeAppsManager.DetectClaudeDesktop());
            UpdateLaunchGateControls();
        }
    }

    private void TrafficExpired(object? sender, EventArgs e) => ClearTraffic();

    private void ClearTraffic()
    {
        _trafficExpiry.Stop();
        _trafficEpoch++;
        AppTrafficTime.Text = "等待复查";
        AppConnection.Text = "等待复查";
        DesktopTraffic.Text = EmbeddedTraffic.Text = CodeTraffic.Text = ServiceTraffic.Text = "—";
    }

    private async Task RefreshTrafficAsync()
    {
        var epoch = _trafficEpoch;
        var route = _lastServiceStatus?.LiveRoute;
        var now = DateTimeOffset.UtcNow;
        var trusted = Bound && !NeedsServiceUpdate && _lastServiceStatus is { } status &&
            status.CapturedUtc <= now && status.CapturedUtc.AddSeconds(12) > now && IsCurrent(route, now, _networkChangedAt) &&
            route!.GatewayProcessId is > 0 && !string.IsNullOrEmpty(route.RunId);
        var pid = trusted ? route!.GatewayProcessId!.Value : 0;
        var port = trusted ? route!.ListenPort!.Value : 0;
        try
        {
            var sample = await Task.Run(() => AppTraffic.Read(pid, port)).WaitAsync(TimeSpan.FromSeconds(3), _monitorLifetime.Token);
            if (_monitorLifetime.IsCancellationRequested || epoch != _trafficEpoch) return;
            if (trusted && !IsCurrent(_lastServiceStatus?.LiveRoute, DateTimeOffset.UtcNow, _networkChangedAt)) { ClearTraffic(); return; }
            AppTrafficTime.Text = $"{now.ToLocalTime():HH:mm:ss} · {(trusted ? "已核对网关" : "网关待核对")}";
            void Show(System.Windows.Controls.TextBlock label, string value) =>
                Status(label, value, value.Contains("非本机") ? "WarnBrush" : "TextPrimaryBrush");
            Show(DesktopTraffic, sample.Desktop);
            Show(EmbeddedTraffic, sample.Embedded);
            Show(CodeTraffic, sample.Code);
            Show(ServiceTraffic, sample.Cowork);
            _trafficExpiry.Stop();
            _trafficExpiry.Start();
            await ObserveSelectedAsync(pid,port,epoch);
        }
        catch (Exception) when (!_monitorLifetime.IsCancellationRequested)
        {
            if (epoch != _trafficEpoch) return;
            ClearTraffic();
            AppTrafficTime.Text = "无法读取，稍后重试";
        }
    }
}
