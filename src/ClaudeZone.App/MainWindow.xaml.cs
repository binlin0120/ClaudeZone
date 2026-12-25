using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Diagnostics;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Media;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.SystemCheck;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.App;

public sealed class EnvDiffRowViewModel
{
    public required string FieldKey { get; init; }
    public required string DisplayName { get; init; }
    public required string ScopeLabel { get; init; }
    public required string CurrentValue { get; init; }
    public required string TargetValue { get; init; }
    public required string EffectLabel { get; init; }
    public bool Selected { get; init; }
    public Visibility ChoiceVisibility => string.Equals(CurrentValue, TargetValue, StringComparison.OrdinalIgnoreCase)
        ? Visibility.Collapsed : Visibility.Visible;
    public required string RiskNotice { get; init; }
}

public partial class MainWindow : Window
{
    private readonly string _appDataDir;
    private readonly EnvironmentBaselineStore _envStore;
    private readonly ProfileAndDiagnosticManager _profileMgr;
    private readonly SavedRouteStore _routeStore;
    private readonly DpapiSecretVault _secretVault;
    private readonly WorkspaceEvidenceStore _evidenceStore = new();
    private readonly DispatcherTimer _evidenceTtlTimer;

    private WindowsEditionReport? _edition;
    private HostNetworkReport? _hostNet;
    private EnvironmentSnapshot? _liveEnv;
    private EnvironmentPreviewPlan? _currentPreviewPlan;
    private readonly Dictionary<string, bool> _envChoices = new(StringComparer.OrdinalIgnoreCase);
    private (string Sid, string Target, WorkspaceMode Mode, bool Admin, bool Restore)? _choiceContext;
    private List<string> _selectedMediaFiles = [];
    private CancellationTokenSource? _mediaCleanCts;
    private WorkspaceMode _selectedMode = WorkspaceMode.DualAccountDeep;

    // Authoritative service state (CZ-25, CZ-26, CZ-27, CZ-42)
    private ServiceStatusSnapshot? _lastServiceStatus;
    private bool _serviceConnected;
    private bool _serviceGatewayRunning;
    private ushort _serviceAuthoritativePort;
    private string? _serviceMeasuredExitIPv4;
    private string? _serviceObservedCountry;
    private string? _serviceBoundWorkSid;
    private string? _serviceRouteId;
    private bool _serviceRouteLeaseActive;
    private string? _activeLoadedSecretId;
    private bool _lastTzCompliant;
    private string _clockIssue = "等待校时";
    private BrowserExitConfirmationEvidence? _browserConfirmation;

    public MainWindow()
    {
        InitializeComponent();

        // Keep the build stamp in the brand tooltip, separate from the window title.
        SidebarVersionText.Text = $"v{BuildInfo.CandidateVersion} ({BuildInfo.CommitSha})";

        _appDataDir = Path.Combine(
            System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData),
            ProductConstants.InternalId);
        _envStore = new EnvironmentBaselineStore(Path.Combine(_appDataDir, "env-baseline.json"));
        _profileMgr = new ProfileAndDiagnosticManager(Path.Combine(_appDataDir, "profiles.json"));
        _routeStore = new SavedRouteStore(Path.Combine(_appDataDir, "routes.json"));
        // CZ-43: Unified DPAPI credential vault matching CLI and ClaudeZone.Service!
        _secretVault = new DpapiSecretVault(ProductConstants.ProtectedSecretsDirectory);

        TemplateCombo.ItemsSource = LocaleTemplateCatalog.All;
        TemplateCombo.SelectedIndex = 0;
        UpdateKeyboardSuggestion();

        FormatMatrixText.Text = "JPEG、PNG、WebP 可直接清理。HEIC 和 TIFF 需尝试另存为 PNG。";

        // CZ-27: Real 5-second TTL expiration redraw timer so expired evidence NEVER stays stale green!
        _evidenceTtlTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _evidenceTtlTimer.Tick += (_, _) => RedrawEvidenceGridFromStore();

        Loaded += async (_, _) =>
        {
            if (_setupLoaded) return;
            RestoreAppearance();
            InitUpdates();
            RestoreSetup();
            if (!Elevated() && !_configureRequested && _selectedMode != WorkspaceMode.SingleAccountSoft)
            {
                using var account = WindowsIdentity.GetCurrent();
                _knownWorkDesktop = account.User is { } user && IsAccountTarget(user.Value);
            }
            await DiscoverWorkAccountAsync();
            if (_monitorLifetime.IsCancellationRequested) return;
            try { RefreshSavedRoutesList(); }
            catch (Exception) { RouteValidationOutput.Text = "保存的线路无法读取。原文件已保留，请检查线路文件。"; }
            TryProfileAction(RefreshSavedProfilesList);
            await RefreshAllReadOnlyAsync();
            if (_monitorLifetime.IsCancellationRequested) return;
            if (!_configureRequested && await ResumeStartupAsync()) return;
            if (_monitorLifetime.IsCancellationRequested) return;
            EnsureSharedLaunchers();
            await VerifyAfterLoginAsync();
            if (_monitorLifetime.IsCancellationRequested) return;
            if (!_configureRequested && Page0.Visibility == Visibility.Visible && Bound && !Elevated() &&
                _serviceObservedCountry != null && _serviceBoundWorkSid == _liveEnv?.AccountSid &&
                _currentPreviewPlan is { IsRestoreToDaily: false, AccountLevelChanges: > 0 } &&
                _envStore.GetPendingTaskForSid(_liveEnv!.AccountSid) == null)
                ShowPage(3);
            StartMonitor();
            _evidenceTtlTimer.Start();
            if (_configureRequested)
            {
                _configureRequested = false;
                Page1.IsEnabled = true;
                if (Page1.Visibility != Visibility.Visible) return;
                if (_resumeHandoff) await ResumeStartupAsync();
                else Deploy_Click(DeployButton, new RoutedEventArgs());
            }
        };
        Closing += (_, e) => { if (_installingDesktop) e.Cancel = true; };
        Closed += (_, _) =>
        {
            CancelPasswordEntry();
            StopMonitor();
            _updateTimer.Stop();
            _evidenceTtlTimer.Stop();
            _mediaCleanCts?.Cancel();
        };
    }

    private void Layout_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        var compact = e.NewSize.Height < 735;
        TopBar.Height = compact ? 54 : 68;
        ContextBar.Height = compact ? 48 : 66;
        FooterBar.Padding = compact ? new Thickness(15, 2, 15, 2) : new Thickness(24, 8, 24, 8);
        SafetyPanel.Padding = compact ? new Thickness(16, 4, 16, 6) : new Thickness(21, 14, 21, 14);
        LauncherPanel.Padding = compact ? new Thickness(14, 6, 14, 6) : new Thickness(20, 15, 20, 15);
        EnvironmentName.FontSize = compact ? 32 : 42;
        HeroActions.Margin = new Thickness(0, compact ? 10 : 24, 0, 0);
        foreach (var icon in new[] { Metric0, Metric1, Metric2, Metric3, Metric4, Metric5, Metric6 })
            icon.Visibility = e.NewSize.Width < 1010 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void Section_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (sender == e.OriginalSource && sender == JumpSection.Tag)
            JumpSection.Visibility = e.ExtentHeight > e.ViewportHeight + 1 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Section_MouseWheel(object sender, System.Windows.Input.MouseWheelEventArgs e)
    {
        if (sender is not ScrollViewer page) return;
        for (var node = e.OriginalSource as DependencyObject; node is System.Windows.Media.Visual && node != page;
             node = System.Windows.Media.VisualTreeHelper.GetParent(node))
        {
            if (node is not ScrollViewer inner) continue;
            if (e.Delta > 0 ? inner.VerticalOffset > 0 : inner.VerticalOffset < inner.ScrollableHeight) return;
            if (e.Delta > 0) page.LineUp(); else page.LineDown();
            e.Handled = true;
            return;
        }
    }

    private void JumpSection_Click(object sender, RoutedEventArgs e)
    {
        if (JumpSection.Tag is not ScrollViewer page) return;
        if (page == Page2) ShowChecks();
        else page.ScrollToBottom();
    }

    private void DiffGrid_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (sender == VerifyGrid)
        {
            if (SummaryColumn != null) SummaryColumn.Width = new DataGridLength(Math.Max(240, e.NewSize.Width - 275));
            return;
        }
        if (RiskColumn is not null && e.WidthChanged)
            RiskColumn.Width = e.NewSize.Width < 950 ? new DataGridLength(260) : new DataGridLength(1, DataGridLengthUnitType.Star);
    }

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || sender is not RadioButton rb || rb.Tag is not string tagStr) return;
        ShowPage(int.Parse(tagStr));
    }

    private int _sectionIndex;
    private static readonly string[] SectionNames = ["工作区", "账户与共享", "网络与验证", "环境切换", "设置"];
    private int NextSection => _sectionIndex == 0 && NavAccounts.Visibility != Visibility.Visible ? 2 : (_sectionIndex + 1) % SectionNames.Length;
    private void UpdateNextSection()
    {
        SectionNext.Content = $"下一步：{SectionNames[NextSection]}  →";
        SectionNext.IsEnabled = !_deploying && _passwordEntry == null;
    }
    private void SectionNext_Click(object sender, RoutedEventArgs e)
    {
        if (_deploying || _passwordEntry != null) return;
        var target = NextSection;
        ShowPage(target);
        if (target == 4) GeneralTab.IsChecked = true;
        ScrollViewer[] pages = [Page0, Page1, Page2, Page3, Page4];
        pages[target].ScrollToTop();
    }

    private void ShowPage(int index)
    {
        if (index != 1) CancelPasswordEntry();
        UIElement[] pages = [Page0, Page1, Page2, Page3, Page4];
        _sectionIndex = index;
        UpdateNextSection();
        string[] targets = ["", "更多设置", "启动前检查", "查看更改", "更多设置"];
        JumpSection.Visibility = index != 0 && ((ScrollViewer)pages[index]).ScrollableHeight > 1 ? Visibility.Visible : Visibility.Collapsed;
        JumpSection.Content = targets[index] + "  ↓";
        JumpSection.Tag = pages[index];
        RadioButton[] navs = [NavHome, NavAccounts, NavNetwork, NavEnv, NavSettings];

        for (var i = 0; i < pages.Length; i++)
            pages[i].Visibility = i == index ? Visibility.Visible : Visibility.Collapsed;

        HeaderPageTitle.Text = SectionNames[index];
        if (navs[index].IsChecked != true) navs[index].IsChecked = true;
    }

    private async Task<bool> QueryServiceStatusAsync(bool monitor = false)
    {
        var sequence = ++_statusSequence;
        var wsId = WorkspaceIdTextBox.Text.Trim();
        ServiceStatusSnapshot? snap = null;
        try
        {
            var result = await PolicyPipeClient.GetStatusAsync(
                workspaceId: string.IsNullOrWhiteSpace(wsId) ? null : wsId,
                timeoutMs: 1500, ct: _monitorLifetime.Token);
            if (result.Ok) snap = result.Snapshot;
        }
        catch (Exception ex) { Debug.WriteLine(ex.GetType().Name); }
        if (_monitorLifetime.IsCancellationRequested || sequence != _statusSequence || wsId != WorkspaceIdTextBox.Text.Trim()) return false;
        ApplySnapshot(snap, monitor);
        return snap != null;
    }

    private void ApplySnapshot(ServiceStatusSnapshot? snap, bool monitor)
    {
        var valid = IsCurrent(snap?.LiveRoute, DateTimeOffset.UtcNow, _networkChangedAt);
        var oldBoundSid = _serviceBoundWorkSid;
        var changed = _lastServiceStatus?.LiveRoute.RunId != snap?.LiveRoute.RunId ||
            _lastServiceStatus?.WorkspaceId != snap?.WorkspaceId || _lastServiceStatus?.SharedFolderPath != snap?.SharedFolderPath ||
            _lastServiceStatus?.ServerProcessId != snap?.ServerProcessId ||
            _lastServiceStatus?.AuthorizedWorkSessionId != snap?.AuthorizedWorkSessionId ||
            _lastServiceStatus?.LiveRoute.GatewayProcessId != snap?.LiveRoute.GatewayProcessId ||
            _lastServiceStatus?.LiveRoute.PhysicalIfIndex != snap?.LiveRoute.PhysicalIfIndex ||
            _serviceBoundWorkSid != snap?.AuthorizedWorkSid || _serviceAuthoritativePort != (snap?.LiveRoute.ListenPort ?? 0) ||
            _serviceConnected != (snap != null) || _serviceGatewayRunning != (snap?.LiveRoute.GatewayRunning ?? false) ||
            _serviceRouteLeaseActive != valid || _serviceRouteId != snap?.LiveRoute.RouteId || _serviceMeasuredExitIPv4 != (valid ? snap?.LiveRoute.MeasuredExitIPv4 : null);
        if (changed || snap == null) ClearTraffic();
        if (changed)
        {
            _desktopTransfer?.Cancel();
            _codeTransfer?.Cancel();
            _clockCheckedAt = default;
            _evidenceStore.Invalidate();
            ResetBrowserCheck();
            RedrawEvidenceGridFromStore();
        }
        if (valid && (_lastServiceStatus?.LiveRoute.RunId != snap?.LiveRoute.RunId || _serviceMeasuredExitIPv4 != snap?.LiveRoute.MeasuredExitIPv4))
        {
            _manualTemplate = false;
            _suggestedCountry = _suggestedZone = null;
        }
        if (snap is not null)
        {
            _lastServiceStatus = snap;
            _serviceConnected = true;
            _serviceGatewayRunning = snap.LiveRoute.GatewayRunning;
            _serviceAuthoritativePort = snap.LiveRoute.ListenPort ?? 0;
            _serviceMeasuredExitIPv4 = valid ? snap.LiveRoute.MeasuredExitIPv4 : null;
            var country = valid ? snap.LiveRoute.ObservedCountry : null;
            if (!changed && !_manualTemplate && _serviceObservedCountry != country) ResetBrowserCheck();
            _serviceObservedCountry = country;
            _serviceBoundWorkSid = snap.AuthorizedWorkSid;
            _serviceRouteId = snap.LiveRoute.RouteId;
            _serviceRouteLeaseActive = valid;
            SyncAccountProxy(snap,valid);

            if (valid && country == null && !_manualTemplate && TemplateCombo.SelectedItem != null)
            {
                _suggestedCountry = _suggestedZone = null;
                OutletCountryBox.Clear();
                OutletCityBox.Clear();
                _matchingTemplate = true;
                try { TemplateCombo.SelectedIndex = -1; }
                finally { _matchingTemplate = false; }
            }
            if (valid) SuggestExitRegion(_serviceObservedCountry, snap.LiveRoute.ObservedTimeZone);
            if (oldBoundSid != _serviceBoundWorkSid && _currentPreviewPlan != null) RebuildEnvironmentPreview(_currentPreviewPlan.IsRestoreToDaily);

            if (_serviceRouteLeaseActive && _serviceAuthoritativePort > 0)
            {
                SidebarServiceStateText.Text = $"已验证 · 出口 {_serviceMeasuredExitIPv4}";
            }
            else if (_serviceGatewayRunning)
            {
                SidebarServiceStateText.Text = "策略服务：已连接 · " + RouteHint(snap.LiveRoute.LastTripReason);
            }
            else
            {
                SidebarServiceStateText.Text = snap.WorkspaceBound
                    ? "工作区已连接，请选择节点。"
                    : "请先连接已有工作区。";
            }
            return;
        }
        _lastServiceStatus = null;
        _serviceConnected = false;
        _serviceGatewayRunning = false;
        _serviceAuthoritativePort = 0;
        _serviceMeasuredExitIPv4 = null;
        _serviceObservedCountry = null;
        _serviceBoundWorkSid = null;
        _serviceRouteId = null;
        _serviceRouteLeaseActive = false;
        SyncAccountProxy(null,false);
        SidebarServiceStateText.Text = "还未连接工作区服务。请先到「账户与共享」完成设置。";
    }

    private TimeZoneComplianceReport UpdateClockCompliance(EnvironmentSnapshot env, RegionEnvironmentTemplate template, WindowsTimeSample sample)
    {
        var result = WindowsEnvironmentInspector.CheckTimeZoneCompliance(
            env.SystemTimeZoneId, template.WindowsTimeZoneId, env.AutoTimeZoneDisabled, env.W32TimeRunning,
            DateTimeOffset.UtcNow, env.ReadErrors?.ContainsKey("DynamicDaylightTimeDisabled") == true ? null : env.DynamicDaylightTimeDisabled,
            template.ObservesDaylightSaving,
            observedClockDriftSeconds: sample.OffsetSeconds);
        var rules = (env.SystemTimeZoneId, env.DynamicDaylightTimeDisabled);
        if (_browserRules != null && _browserRules != rules) ResetBrowserCheck();
        _browserRules = rules;
        _lastTzCompliant = result.IsCompliant;
        _clockIssue = !string.Equals(env.SystemTimeZoneId, template.WindowsTimeZoneId, StringComparison.OrdinalIgnoreCase) ||
            !result.AutoTimeZoneServiceDisabled || !result.DstSettingMatches ? "时区待调整" : "等待校时";
        _clockCheckedAt = DateTimeOffset.UtcNow;
        CardEnvStatus.Text = result.IsCompliant ? "校时正常" : _clockIssue;
        CardEnvStatus.SetResourceReference(TextBlock.ForegroundProperty, result.IsCompliant ? "SuccessBrush" : "WarnBrush");
        CardEnvSub.Text = result.IsCompliant ? $"时区一致，{sample.Detail}" :
            _clockIssue == "等待校时" && sample.OffsetSeconds is null ?
                $"{sample.Detail}。在主账户打开「设置 → 时间和语言 → 日期和时间」，点击「立即同步」。这里会自动复查。" : result.Detail;
        _evidenceStore.TryRecordResult(_evidenceStore.ActiveEpoch, new EvidenceCheckItem("09", "env", "时区与校时",
            result.IsCompliant ? VerificationStatus.Passed : VerificationStatus.Failed, CardEnvSub.Text, "", _clockCheckedAt,
            _clockCheckedAt.AddMinutes(3), "Windows"));
        return result with { Detail = CardEnvSub.Text };
    }

    private async Task RefreshAllReadOnlyAsync()
    {
        try
        {
            var restorePreview = _currentPreviewPlan?.IsRestoreToDaily == true;
            // CZ-21: Always invalidate prior preview plan on refresh!
            InvalidateCurrentEnvPlan();

            _lastTzCompliant = false;
            await QueryServiceStatusAsync();
            var clock = await WindowsTimeSample.ReadAsync();

            using var identity = WindowsIdentity.GetCurrent();
            var isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);

            _edition = WindowsEditionChecker.InspectCurrentHost();
            _hostNet = HostNetworkInspector.InspectCurrentHost();
            _liveEnv = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();

            var chrome = ChromeWorkspaceManager.DetectBrowser(_useEdge);
            var desktop = ClaudeAppsManager.DetectClaudeDesktop();
            DisplayDesktop(desktop);
            var cli = ClaudeAppsManager.DetectClaudeCodeCli();
            DisplayCode(cli);
            var git = ClaudeAppsManager.DetectGit();
            var cowork = CoworkCompatibilityInspector.InspectCurrentHost();
            var exposed = SharedFolderIsolator.ScanExposedPersonalLocations();

            var localWfpAudit = WfpPolicyEngine.InspectClaudeZoneFilters();
            var wfpAudit = (!localWfpAudit.QuerySucceeded && _lastServiceStatus?.WfpAudit.QuerySucceeded == true)
                ? _lastServiceStatus.WfpAudit
                : localWfpAudit;

            HeaderLiveStatus.Text = $"{_edition.ProductName}  ·  {(isAdmin ? "管理员" : "普通权限")}";
            HomeCurrentAccount.Text = System.Environment.UserName;
            Initial.Text = System.Globalization.StringInfo.GetNextTextElement(HomeCurrentAccount.Text).ToUpperInvariant();
            AccountType.Text = isAdmin ? "管理员" : "Windows 账户";
            OsName.Text = _edition.ProductName;
            var last = _envStore.GetLastSuccessfulConfigForSid(_liveEnv.AccountSid);
            EnvironmentName.Text = last == null ? "当前工作区" :
                last.SystemTimeZoneId != _liveEnv.SystemTimeZoneId || last.AccountCultureName != _liveEnv.AccountCultureName ? "环境已变化" :
                last.SnapshotLabel == "Applied:Daily" ? "日常环境" : "专用环境";
            EnvironmentName.ToolTip = "根据当前账户最近一次成功应用记录与时区、区域设置显示";
            EditionAlertBanner.Visibility = _edition.IsSingleLanguageLocked ? Visibility.Visible : Visibility.Collapsed;
            HomeCurrentTz.Text = _liveEnv.SystemTimeZoneId;

            EditionAlertTitle.Text = _edition.IsSingleLanguageLocked
                ? "此 Windows 版本仅支持一种显示语言"
                : $"✅ 系统版本已通过体检：{_edition.ProductName} ({_edition.DisplayVersion} Build {_edition.BuildNumber})";
            EditionAlertDetail.Text = "当前系统不支持切换显示语言。请使用支持多语言的 Windows 版本。";
            EditionAlertBanner.SetResourceReference(Border.BackgroundProperty, _edition.IsSingleLanguageLocked ? "DangerSoftBrush" : "SuccessSoftBrush");
            EditionAlertBanner.SetResourceReference(Border.BorderBrushProperty, _edition.IsSingleLanguageLocked ? "DangerBrush" : "SuccessBrush");
            EditionAlertTitle.SetResourceReference(TextBlock.ForegroundProperty, _edition.IsSingleLanguageLocked ? "DangerBrush" : "SuccessBrush");

            CardAccountSub.Text = $"当前: {identity.Name}；扫描盘/目录 {exposed.Count} 处";

            CardNetworkSub.Text = (!wfpAudit.QuerySucceeded ? "WFP 未能读取 · " : wfpAudit.PersistentFilters > 0 ? "已部署持久保护 · " : "未检测到持久保护 · ") + (_hostNet.RecommendedPhysicalName is not null
                ? $"物理网卡 IfIndex={_hostNet.RecommendedPhysicalIfIndex} | TUN={(_hostNet.HostTunnelDetected ? "有" : "无")}"
                : "未检测到具备默认网关的物理网卡");

            var selectedTpl = TemplateCombo.SelectedItem as RegionEnvironmentTemplate ?? LocaleTemplateCatalog.BuiltInTemplates[0];
            var tzCheck = UpdateClockCompliance(_liveEnv, selectedTpl, clock);

            var readyApps = (chrome.Installed ? 1 : 0) + (desktop.Installed ? 1 : 0) + (cli.Installed ? 1 : 0);
            Status(CardAppStatus, $"已安装 {readyApps} / 3", readyApps == 3 ? "SuccessBrush" : "WarnBrush");
            CardAppSub.Text = $"{BrowserName}:{(chrome.Installed ? "有" : "无")} Desktop:{(desktop.Installed ? desktop.DirectReady ? "官网版" : desktop.StoreOnly ? "商店版" : "待确认" : "未确认")} CLI:{(cli.Installed ? "有" : "无")}";

            UpdateModeDescription();
            ExposedLocationsList.Items.Clear();
            foreach (var ex in exposed)
            {
                var detail = ex.ScanError is not null
                    ? $"读取异常（{ex.ScanError}，不计为安全）"
                    : ex.HasBroadUsersReadAccess ? "检测到普通用户组读取权限" : "未发现通用读取权限，仍需核对个人权限";
                ExposedLocationsList.Items.Add($"[{ex.Kind}] {ex.Path}  |  {detail}");
            }

            HostNetworkSummaryText.Text = _hostNet.CoexistenceSummary;
            AdapterListBox.Items.Clear();
            foreach (var n in _hostNet.PhysicalAdapters)
                AdapterListBox.Items.Add($"[物理网卡] IfIndex={n.IfIndex} | {n.Name} ({n.Description}) | IP={string.Join(",", n.IPv4Addresses)} | GW={string.Join(",", n.GatewayIPv4s)} | DNS={string.Join(",", n.DnsIPv4s)}");
            foreach (var v in _hostNet.VirtualOrTunnelAdapters)
                AdapterListBox.Items.Add($"[虚拟/TUN] IfIndex={v.IfIndex} | {v.Name} ({v.Description}) | IP={string.Join(",", v.IPv4Addresses)}");

            PopulateTenCategoryVerification(identity, _edition, _hostNet, _liveEnv, wfpAudit, tzCheck, cowork);
            RebuildEnvironmentPreview(restoreDaily: restorePreview);

            AppsStatusList.Items.Clear();
            AppsStatusList.Items.Add(ChromeWorkspaceManager.DetectChrome().Installed ? "Google Chrome · 已安装" : "Google Chrome · 未安装");
            AppsStatusList.Items.Add(ChromeWorkspaceManager.DetectBrowser(true).Installed ? "Microsoft Edge · 已安装" : "Microsoft Edge · 未安装");
            AppsStatusList.Items.Add("Claude Desktop · " + DesktopSubtitle.Text);
            AppsStatusList.Items.Add(cli.Installed ? "Claude Code · 已安装" : "Claude Code · 未检测到");
            AppsStatusList.Items.Add(git.Installed ? "Git · 已安装" : "Git · 未检测到");
            var ff = VideoPrivacyCleaner.InspectFfmpegToolchain();
            AppsStatusList.Items.Add(ff.IsLgplCompliantBuild && ff.BothToolsDynamicallyLinked ? "视频清理 · 已就绪" : "视频清理 · 请检查安装文件");
            CoworkBoundaryText.Text = CoworkSummary(cowork);

            ReviewSetup();
            RenderMonitor();
            FooterMessage.Text = "只读体检刷新完成（未修改任何系统设置）。";
        }
        catch (Exception ex)
        {
            HeaderLiveStatus.Text = FooterMessage.Text = $"体检异常：{Redaction.SafeError(ex)}";
        }
    }

    private LaunchReadinessResult EvaluateGate(LaunchPurpose purpose)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        var currentSid = identity.User?.Value ?? "";
        if (purpose == LaunchPurpose.BusinessWork)
        {
            if (NeedsServiceUpdate) return new(false, ["版本不一致"], "请在主账户切换新版服务。");
            if (IsWorkDesktop && (_lastServiceStatus is not { } snapshot || !snapshot.WfpAudit.HasActivePersistentDualStackBlockForSid(currentSid) ||
                !IsCurrent(snapshot.LiveRoute, DateTimeOffset.UtcNow, _networkChangedAt) ||
                snapshot.LiveRoute.MeasuredExitIPv4 != snapshot.LiveRoute.ExpectedExitIPv4 ||
                snapshot.LiveRoute.AgreeingProbeSources < ProductConstants.MinimumAgreeingExitProbes))
                return new(false, ["线路待复查"], "等待网络保护和出口复查通过。");
            try
            {
                var pending = _envStore.GetPendingTaskForSid(currentSid);
                if (pending is { State: PendingSessionTaskState.AwaitingReloginVerification })
                    return new(false, ["需重新登录"], ReloginSteps(System.Environment.UserName));
                if (pending is not null)
                    return new(false, ["账户待办尚未复核"], "登录账户存在未完成的设置任务。");
            }
            catch (Exception)
            {
                return new(false, ["账户状态不可读"], "无法确认账户待办状态。");
            }
            if (IsWorkDesktop && (_currentPreviewPlan is not { IsRestoreToDaily: false, AccountLevelChanges: 0 } ||
                _liveEnv?.AccountSid != currentSid || _clockCheckedAt > DateTimeOffset.UtcNow || _clockCheckedAt.AddMinutes(3) < DateTimeOffset.UtcNow))
                return new(false, ["环境待复核"], "请在环境切换中确认需要的项目，或刷新状态。");
            if (NeedsRegionChoice || (IsWorkDesktop && BrowserNeedsRegion)) return new(false, ["待选择城市"], "请在环境切换中选择出口城市。");
        }
        var isBoundWork = _lastServiceStatus is { AuthorizedWorkSessionId: { } session } status && session == status.CallerSessionId &&
                          !string.IsNullOrWhiteSpace(_serviceBoundWorkSid) &&
                          string.Equals(currentSid, _serviceBoundWorkSid, StringComparison.OrdinalIgnoreCase);

        return LaunchReadinessGate.Evaluate(new LaunchReadinessInput(
            Purpose: purpose,
            Mode: Bound && _selectedMode == WorkspaceMode.SingleAccountSoft ? WorkspaceMode.DualAccountDeep : _selectedMode,
            IsSingleLanguageEdition: _edition?.IsSingleLanguageLocked ?? true,
            ServiceConnected: _serviceConnected,
            GatewayRunning: _serviceGatewayRunning,
            AuthoritativeGatewayPort: _serviceAuthoritativePort,
            MeasuredGatewayExitIPv4: _serviceMeasuredExitIPv4,
            RouteLeaseActive: _serviceRouteLeaseActive,
            TimeZoneCompliant: _lastTzCompliant,
            RunningAsAdministrator: isAdmin,
            RunningAsAuthorizedWorkAccount: isBoundWork,
            WorkingDirectory: SharedDirTextBox.Text.Trim()));
    }

    private bool _connecting, _knownWorkDesktop, _desktopChecked;
    private DateTimeOffset _nextDiscovery;
    private DateTimeOffset _clockCheckedAt;
    private bool IsWorkDesktop => _knownWorkDesktop || Bound && _lastServiceStatus is { CallerElevated: false };

    private void UpdateLaunchGateControls()
    {
        var workDesktop = IsWorkDesktop;
        if (Bound && _lastServiceStatus is { CallerElevated:false }) _knownWorkDesktop = true;
        if (!_desktopChecked && Bound && !NeedsServiceUpdate &&
            _lastServiceStatus is { CallerElevated: false, AuthorizedWorkSid: { } workSid } snapshot &&
            snapshot.AuthorizedWorkSessionId == snapshot.CallerSessionId)
        {
            _desktopChecked = true;
            try { WorkDesktop.RefreshPersonalLauncher(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..")), workSid); }
            catch (Exception ex) { Debug.WriteLine(ex.GetType().Name); }
        }
        NavAccounts.Visibility = NodeManagement.Visibility = CleanupSection.Visibility = workDesktop ? Visibility.Collapsed : Visibility.Visible;
        UpdateNextSection();
        if (workDesktop && Page1.Visibility == Visibility.Visible) ShowPage(0);
        if (workDesktop) RouteValidationOutput.Text = !Bound ? "请回主账户连接已有工作区，再切换回来。这里会自动重试。" :
            NeedsServiceUpdate ? "请回主账户停止线路并切换新版服务。" : !_serviceRouteLeaseActive ? RouteHint(_lastServiceStatus?.LiveRoute.LastTripReason) : "线路已验证，正在持续检查。";
        StopNodeButton.Visibility = _serviceGatewayRunning && !workDesktop ? Visibility.Visible : Visibility.Collapsed;
        EmergencyButton.Visibility = _serviceConnected && !workDesktop ? Visibility.Visible : Visibility.Collapsed;
        ConnectButton.Visibility = workDesktop ? Visibility.Collapsed : Visibility.Visible;
        ConnectButton.Content = !Bound ? "先设置工作区" : NeedsServiceUpdate ? "切换新版服务" : "连接并验证";
        ConnectButton.IsEnabled = !_connecting && (Bound || _selectedMode != WorkspaceMode.SingleAccountSoft);
        var bizGate = EvaluateGate(LaunchPurpose.BusinessWork);

        var browserReady = BrowserReady();
        LaunchChromeBusinessBtn.IsEnabled = bizGate.Allowed && browserReady;
        LaunchChromeBusinessBtn.ToolTip = !bizGate.Allowed ? bizGate.Summary : browserReady ? $"打开专用 {BrowserName}" : BrowserConfirmStatusText.Text;
        LaunchClaudeDesktopBtn.IsEnabled = _installingDesktop || CanManageDesktop || _desktopTransfer != null || (bizGate.Allowed && browserReady && workDesktop && Bound);
        LaunchTerminalBtn.IsEnabled = _codeTransfer != null || (bizGate.Allowed && browserReady);
        LaunchChromeVerifyBtn.IsEnabled = _serviceRouteLeaseActive;
        GateSummary.Text = !workDesktop ? "仅限专用账户" : !_serviceRouteLeaseActive ? "等待线路" :
            bizGate.BlockingReasons.Contains("需重新登录") ? "需重新登录" : NeedsRegionChoice ? "待确认地区" : !_lastTzCompliant ? _clockIssue :
            !bizGate.Allowed ? "待核对设置" : browserReady ? "已就绪" : _browserStatus == VerificationStatus.Failed ? BrowserTileState.Text : "浏览器检查中";
        BrowserSubtitle.Text = workDesktop && _serviceRouteLeaseActive && TemplateCombo.SelectedItem is RegionEnvironmentTemplate chosen
            ? $"专用线路 · {chosen.DisplayLanguageTag}" : "使用专用线路";
        RecordAutomaticChecks(bizGate, browserReady);
        var setup = NeedsSetup && !workDesktop;
        HeroNext.Content = setup ? "设置工作区" : !_serviceRouteLeaseActive ? "选择节点" : "预览专用环境";
        GateNext.Content = setup ? "开始设置  →" : !_serviceRouteLeaseActive ? "配置网络  →" : "查看检查  →";
        LaunchGateStatusText.Text = setup ? "先准备专用账户和共享文件夹。" :
            !_serviceRouteLeaseActive ? "选择节点并验证连接后，才能打开专用应用。" :
            !workDesktop ? "切换到专用账户后，打开 Claude Zone 即可自动检查。" :
            bizGate.Allowed ? browserReady ? "请从这里打开专用浏览器，桌面普通浏览器无法直连。" : "点击查看专用浏览器检查结果。" :
            bizGate.BlockingReasons.Contains("需重新登录") ? "请到「环境切换」查看重新登录步骤。" :
            !_lastTzCompliant ? _clockIssue + "，请查看「网络与验证」。" : "请在环境切换中确认需要的项目。";
        if (workDesktop && (!Bound || !_serviceRouteLeaseActive || NeedsServiceUpdate))
        {
            HeroNext.Content = "切换到主账户";
            GateNext.Content = "切换账户  →";
            LaunchGateStatusText.Text = RouteValidationOutput.Text;
        }
        if (bizGate.BlockingReasons.Contains("需重新登录")) GateNext.Content = "查看步骤  →";
        LaunchGateStatusText.ToolTip = bizGate.Allowed ? LaunchGateStatusText.Text : bizGate.Summary;
        LaunchChromeVerifyBtn.ToolTip = BrowserConfirmStatusText.Text;
    }

    private CoworkCompatibilityReport? _coworkReport;
    private DateTimeOffset _appInspectionAt;
    private bool _inspectingApps;

    private string CoworkSummary(CoworkCompatibilityReport report) => report.DescribeRules(
        _serviceRouteLeaseActive && !NeedsServiceUpdate && _lastServiceStatus is { } s &&
        s.CapturedUtc.AddSeconds(15)>DateTimeOffset.UtcNow ? s.VerifiedCoworkServices : null);

    private async Task RefreshAppsAsync()
    {
        if (_inspectingApps) return;
        _inspectingApps = true;
        try
        {
            var report = await Task.Run(CoworkCompatibilityInspector.InspectCurrentHost);
            if (_monitorLifetime.IsCancellationRequested) return;
            _coworkReport = report;
            _appInspectionAt = DateTimeOffset.UtcNow;
            CoworkBoundaryText.Text = CoworkSummary(report);
            DisplayDesktop(ClaudeAppsManager.DetectClaudeDesktop());
            DisplayCode(ClaudeAppsManager.DetectClaudeCodeCli());
        }
        catch (Exception ex) { _coworkReport = null; Debug.WriteLine(ex.GetType().Name); }
        finally { _inspectingApps = false; }
    }

    private void RecordAutomaticChecks(LaunchReadinessResult gate, bool browserReady)
    {
        var now = DateTimeOffset.UtcNow;
        var epoch = _evidenceStore.ActiveEpoch;
        var folder = _lastServiceStatus?.Evidence.Items.FirstOrDefault(x => x.CheckId == "fs");
        if (Bound && !NeedsServiceUpdate && folder != null && folder.CheckedUtc <= now && folder.ExpiresUtc > now &&
            string.Equals(SharedDirTextBox.Text.Trim(), _lastServiceStatus?.SharedFolderPath, StringComparison.OrdinalIgnoreCase))
            _evidenceStore.TryRecordResult(epoch, folder);
        else
            _evidenceStore.TryRecordResult(epoch, new("02", "fs", "共享与目录权限", VerificationStatus.NotChecked,
                NeedsServiceUpdate ? "请在主账户切换新版服务。" : "连接已部署的共享文件夹后自动检查。", "", now, null, "服务权限检查"));

        if (_lastServiceStatus is { } snapshot && snapshot.CapturedUtc <= now && snapshot.CapturedUtc.AddSeconds(15) > now)
            RecordRouteChecks(snapshot.Edition, snapshot.HostNetwork, snapshot.WfpAudit, snapshot.CapturedUtc);
        var report = _coworkReport;
        CoworkNotice.Visibility = report is { DetectedCoworkServices.Length: > 0 } or { ScanComplete: false }
            ? Visibility.Visible : Visibility.Collapsed;
        CoworkBoundaryText.Text = CoworkNotice.Text = report==null ? "" : CoworkSummary(report);
        var (state, note) = !IsWorkDesktop ? (VerificationStatus.NotChecked, "进入专用账户后自动检查。") :
            report is not { ScanComplete: true } || _appInspectionAt > now || _appInspectionAt.AddMinutes(3) <= now ?
                (VerificationStatus.NotChecked, "尚未读到完整的后台服务状态，将自动复查。") :
            !gate.Allowed ? (VerificationStatus.NotChecked, $"{GateSummary.Text}，完成后自动复查。") :
            !browserReady ? (_browserStatus == VerificationStatus.Failed ? VerificationStatus.Failed : VerificationStatus.Checking, _browserNote) :
            (VerificationStatus.Passed, $"专用 {BrowserName} 启动条件已满足。此项不含 Cowork 后台联网。");
        _evidenceStore.TryRecordResult(epoch, new("10", "app", "专用应用启动", state, note, "", now, now.AddSeconds(15), "应用检查"));
    }

    private void PopulateTenCategoryVerification(
        WindowsIdentity identity,
        WindowsEditionReport edition,
        HostNetworkReport net,
        EnvironmentSnapshot env,
        WfpAuditSnapshot wfp,
        TimeZoneComplianceReport tzCheck,
        CoworkCompatibilityReport cowork)
    {
        var now = DateTimeOffset.UtcNow;
        var activeRoute = _serviceRouteId ?? RouteNameBox.Text.Trim();
        _evidenceStore.SetBinding(new EvidenceBinding(
            identity.User?.Value ?? "",
            Process.GetCurrentProcess().SessionId,
            activeRoute,
            _serviceMeasuredExitIPv4 ?? ExpectedExitBox.Text.Trim(),
            _lastServiceStatus?.LiveRoute.PhysicalIfIndex ?? net.RecommendedPhysicalIfIndex ?? 0,
            BuildInfo.CandidateVersion,
            env.SystemTimeZoneId,
            $"{BuildInfo.CandidateVersion}+{BuildInfo.CommitSha}"));

        RecordRouteChecks(edition, net, wfp, now);
        RecordBrowserState();
        _evidenceStore.TryRecordResult(_evidenceStore.ActiveEpoch, new("09", "env", "时区与校时",
            tzCheck.IsCompliant ? VerificationStatus.Passed : VerificationStatus.Failed,
            tzCheck.Detail, "", _clockCheckedAt, _clockCheckedAt.AddMinutes(3), "Windows"));
        _coworkReport = cowork;
        _appInspectionAt = now;
        RecordAutomaticChecks(EvaluateGate(LaunchPurpose.BusinessWork), BrowserReady());
        RedrawEvidenceGridFromStore();
    }

    private void RecordRouteChecks(WindowsEditionReport edition, HostNetworkReport net, WfpAuditSnapshot wfp, DateTimeOffset now)
    {
        var epoch = _evidenceStore.ActiveEpoch;
        void Put(string cat, string id, string title, VerificationStatus st, string sum, string src) =>
            _evidenceStore.TryRecordResult(epoch, new EvidenceCheckItem(cat, id, title, st, sum, "", now, now.AddSeconds(20), src));

        // CZ-27: ZERO fake greens!
        var acctStatus = edition.IsSingleLanguageLocked
            ? VerificationStatus.Unsupported
            : (_serviceConnected && !string.IsNullOrWhiteSpace(_serviceBoundWorkSid) ? VerificationStatus.Passed : VerificationStatus.NotChecked);
        Put("01", "acct", "账户与系统许可", acctStatus,
            edition.IsSingleLanguageLocked ? edition.AdvisoryMessage : $"{edition.ProductName} 支持双账户；需以已绑定的专用标准账户运行。", "OS+Service");

        VerificationStatus wfpStatus;
        string wfpSummary;
        if (!wfp.QuerySucceeded)
        {
            wfpStatus = VerificationStatus.NotChecked;
            wfpSummary = wfp.QueryError ?? "无权读取 WFP（需管理员权限，不可判为未部署）";
        }
        else if (_serviceBoundWorkSid is { Length: > 0 } sid && wfp.HasActivePersistentDualStackBlockForSid(sid))
        {
            wfpStatus = VerificationStatus.Passed;
            wfpSummary = "专用账户已限制直接联网，请从工作区启动浏览器。";
        }
        else
        {
            wfpStatus = VerificationStatus.Failed;
            wfpSummary = "未确认专用账户的网络保护，请在主账户检查工作区。";
        }
        Put("03", "wfp", "系统网络保护", wfpStatus, wfpSummary, "BFE Readback");

        Put("04", "gw", "专用线路服务",
            _serviceConnected && _serviceGatewayRunning ? VerificationStatus.Passed : VerificationStatus.NotChecked,
            _serviceConnected && _serviceGatewayRunning
                ? "专用线路服务正在运行。"
                : "未连接受管服务或网关未运行。", "Service IPC");

        Put("05", "path", "当前网络",
            net.RecommendedPhysicalIfIndex is null
                ? VerificationStatus.Failed
                : !_serviceRouteLeaseActive ? VerificationStatus.NotChecked :
                _lastServiceStatus?.LiveRoute.PhysicalIfIndex == net.RecommendedPhysicalIfIndex ? VerificationStatus.Passed : VerificationStatus.Failed,
            !_serviceRouteLeaseActive ? "连接后自动核对网卡。" : net.RecommendedPhysicalIfIndex != null && _lastServiceStatus?.LiveRoute.PhysicalIfIndex == net.RecommendedPhysicalIfIndex
                ? "当前网卡与线路一致。" : "当前网卡已变化，请重新连接。", "IPHelper");

        Put("06", "node", "节点连接",
            _serviceRouteLeaseActive ? VerificationStatus.Passed : VerificationStatus.NotChecked,
            _serviceRouteLeaseActive ? $"已连接 {_serviceRouteId}。" : "尚未验证线路。", "Service IPC");

        Put("07", "exit", "出口地址",
            _serviceRouteLeaseActive && !string.IsNullOrWhiteSpace(_serviceMeasuredExitIPv4) ? VerificationStatus.Passed : VerificationStatus.NotChecked,
            !string.IsNullOrWhiteSpace(_serviceMeasuredExitIPv4)
                ? $"多个检测结果一致，出口 IP：{_serviceMeasuredExitIPv4}"
                : "还没有多个来源一致的出口 IP。", "Gateway Probe");
    }

    private void RedrawEvidenceGridFromStore()
    {
        var snap = _evidenceStore.Snapshot(DateTimeOffset.UtcNow);
        VerifyGrid.ItemsSource = snap.Select(x => new
        {
            x.CategoryCode,
            x.Title,
            StatusLabel = FormatStatusBadge(x.Status == VerificationStatus.Passed && x.CategoryCode switch
            {
                "01" => string.IsNullOrEmpty(_serviceBoundWorkSid),
                "04" => !_serviceGatewayRunning,
                "05" or "06" or "07" => !_serviceRouteLeaseActive,
                "08" => !BrowserReady(),
                "10" => !LaunchChromeBusinessBtn.IsEnabled,
                _ => false
            } ? VerificationStatus.PreviouslyPassed : x.Status),
            x.EvidenceSource,
            x.Summary
        }).ToList();
    }

    private static string FormatStatusBadge(VerificationStatus st) => st switch
    {
        VerificationStatus.Passed => "🟢 已通过",
        VerificationStatus.Checking => "🔵 检查中",
        VerificationStatus.PendingConfirmation => "🟡 待确认",
        VerificationStatus.RequiresRelogin => "🟠 需重新登录",
        VerificationStatus.RequiresReboot => "🟠 需重启",
        VerificationStatus.Failed => "🔴 未通过",
        VerificationStatus.NotChecked => "⚪ 本次未检",
        VerificationStatus.PreviouslyPassed => "⚪ 上次通过",
        VerificationStatus.Unsupported => "⚫ 不支持",
        _ => st.ToChineseLabel()
    };

    private void InvalidateCurrentEnvPlan()
    {
        _currentPreviewPlan = null;
        SelectionActions.Visibility = Visibility.Collapsed;
        EnvDiffGrid.ItemsSource = null;
        if (ApplyEnvConfirmedBtn is not null) ApplyEnvConfirmedBtn.IsEnabled = false;
    }

    private void RebuildEnvironmentPreview(bool restoreDaily)
    {
        if (_liveEnv is null)
        {
            InvalidateCurrentEnvPlan();
            return;
        }
        var tpl = TemplateCombo.SelectedItem as RegionEnvironmentTemplate ?? LocaleTemplateCatalog.BuiltInTemplates[0];
        HomeTargetTemplate.Text = NeedsRegionChoice ? "无法自动确定城市，请在上方选择。" :
            $"{(_manualTemplate ? "手动选择" : _suggestedCountry == null ? "预览" : "跟随线路")}  ·  {(_manualTemplate ? null : _suggestedZone) ?? tpl.IanaTimeZoneId}";
        FollowExitButton.Visibility = _manualTemplate ? Visibility.Visible : Visibility.Collapsed;
        ToggleRestoreButton.Content = restoreDaily ? "返回地区预览" : "预览恢复日常环境";

        if (!restoreDaily && NeedsRegionChoice)
        {
            InvalidateCurrentEnvPlan();
            InstallPackButton.Visibility = KeepUsLoginKbdCheck.Visibility = Visibility.Collapsed;
            AccountRegionTitle.Text = "等待确认地区";
            AccountRegionDetail.Text = _suggestedCountry == null ? "暂时没有查到地区，会自动重试。" : $"出口地区：{_suggestedCountry}。";
            PackStateText.Text = "也可以从左侧选择城市。";
            EnvPreviewSummaryText.Text = "确认地区后会显示需要调整的项目。";
            return;
        }
        if (restoreDaily)
        {
            var baseline = _envStore.GetOriginalBaselineForSid(_liveEnv.AccountSid);
            var lastAppliedForSid = _envStore.GetLastSuccessfulConfigForSid(_liveEnv.AccountSid);
            if (baseline is null)
            {
                // CZ-21 / CZ-22: MUST clear stale plan AND disable Apply button when current SID has no frozen baseline!
                InvalidateCurrentEnvPlan();
                InstallPackButton.Visibility = Visibility.Collapsed;
                ToggleRestoreButton.Content = "返回地区预览";
                EnvPreviewSummaryText.Text = "当前账户还没有备份。首次应用新环境时会自动备份。";
                return;
            }
            _currentPreviewPlan = EnvironmentPreviewEngine.BuildRestoreDailyPreview(_liveEnv, baseline, lastAppliedForSid);
        }
        else
        {
            var opts = new EnvironmentApplyOptions(
                IncludeNonUnicodeSystemLocale: false,
                IncludeSystemUiLanguage: false,
                KeepUsKeyboardForLogin: KeepUsLoginKbdCheck.IsChecked == true);
            _currentPreviewPlan = EnvironmentPreviewEngine.BuildApplyTemplatePreview(_liveEnv, tpl, _selectedMode, opts);
        }

        using var actor = WindowsIdentity.GetCurrent();
        bool elevated = new WindowsPrincipal(actor).IsInRole(WindowsBuiltInRole.Administrator);
        var machineChanges = _currentPreviewPlan.MachineLevelChanges;
        var context = (_liveEnv.AccountSid, _currentPreviewPlan.TargetProfileId, _selectedMode, elevated, restoreDaily);
        if (_choiceContext != context)
        {
            _envChoices.Clear();
            _choiceContext = context;
            if (!restoreDaily && IsLoaded)
            {
                try
                {
                    var file = ChoiceFile();
                    if (File.Exists(file) && JsonSerializer.Deserialize<Dictionary<string,bool>>(File.ReadAllText(file)) is { } saved)
                        foreach (var item in _currentPreviewPlan.Items)
                            if (saved.TryGetValue(item.FieldKey, out var value)) _envChoices[item.FieldKey] = value;
                }
                catch (Exception) { EnvActionResultText.Text = "无法读取上次选择，请重新确认。"; }
            }
        }
        // An inferred regional language need not have an installable Windows UI pack.
        // Keep browser/format detection independent from optional display language changes.
        if (!restoreDaily && tpl.SystemRegion && !_envChoices.ContainsKey("AccountDisplayLanguage") &&
            WindowsEnvironmentInspector.HasDisplayLanguage(tpl.WindowsDisplayLanguage) != true)
            _envChoices["AccountDisplayLanguage"] = false;
        _currentPreviewPlan = EnvironmentSteps.ForSession(_currentPreviewPlan, elevated, _envChoices);
        var correctUser = !elevated && IsAccountTarget(_liveEnv.AccountSid);
        var plan = _currentPreviewPlan;
        var display = plan.Items.FirstOrDefault(i => i.FieldKey == "AccountDisplayLanguage");
        var language = display?.TargetValue ?? tpl.WindowsDisplayLanguage;
        var pack = correctUser && display != null && display.CurrentValue.Equals(language, StringComparison.OrdinalIgnoreCase) ? true : WindowsEnvironmentInspector.HasDisplayLanguage(language);
        var blocked = !restoreDaily && NeedsRegionChoice;
        ShowRegionTarget(tpl, elevated, correctUser, language, pack, restoreDaily, blocked);
        var stage = elevated ? (restoreDaily ? "仅恢复整机设置。" : "时区会影响所有账户。语言和地区在专用账户中应用。") :
            !correctUser ? $"请切换到 {WorkUserTextBox.Text.Trim()}，以普通权限打开本程序。" :
            $"只修改 {actor.Name}。" + (machineChanges > 0 ? $"另有 {machineChanges} 项整机设置需管理员处理。" : "");
        EnvPreviewSummaryText.Text = blocked ? "请先确认目标地区。" : !elevated && !correctUser ? stage :
            (restoreDaily ? "恢复日常环境" : "应用所选地区") + $" · {plan.Items.Count(i => i.WillChange)} 项更改。" + stage;
        if (plan.UserDriftConflictCount > 0) EnvPreviewSummaryText.Text += " 后来手动改过的项目默认保留。";
        if (plan.Items.Any(i => i.WillChange && EnvironmentSteps.IsLanguageListField(i.FieldKey)))
            EnvPreviewSummaryText.Text += " 首选语言和输入法联动。";
        if (display is { WillChange: false } && !display.CurrentValue.Equals(language, StringComparison.OrdinalIgnoreCase))
            PackStateText.Text = $"本次保留显示语言 {display.CurrentValue}。";
        var rows = plan.Items.Select(i => new EnvDiffRowViewModel
        {
            FieldKey = i.FieldKey,
            DisplayName = i.DisplayName,
            ScopeLabel = i.Scope == EnvironmentFieldScope.MachineSystem ? "整机系统" : "专用账户",
            CurrentValue = i.CurrentValue,
            TargetValue = i.TargetValue,
            EffectLabel = !i.WillChange && !i.CurrentValue.Equals(i.TargetValue, StringComparison.OrdinalIgnoreCase) ? "保留原值" : i.EffectRequirement switch
            {
                EnvironmentApplyRequirement.Immediate => i.WillChange ? "立即生效" : "已一致",
                EnvironmentApplyRequirement.RequiresRelogin => i.WillChange ? "需重新登录" : "已一致",
                EnvironmentApplyRequirement.RequiresReboot => i.WillChange ? "需重启电脑" : "已一致",
                _ => ""
            },
            Selected = i.WillChange,
            RiskNotice = !i.WillChange && !i.CurrentValue.Equals(i.TargetValue, StringComparison.OrdinalIgnoreCase)
                ? "本次不修改。" : EnvironmentSteps.IsLanguageListField(i.FieldKey) ? "首选语言和输入法一起设置。" : i.RiskNotice
        }).ToList();

        EnvDiffGrid.ItemsSource = blocked || (!elevated && !correctUser) ? null : rows;
        EnvDiffGrid.Visibility = EnvDiffGrid.ItemsSource == null ? Visibility.Collapsed : Visibility.Visible;
        var pending = _envStore.GetPendingTaskForSid(_liveEnv.AccountSid);
        EnvDiffGrid.IsEnabled = pending == null;
        SelectionActions.Visibility = pending == null && EnvDiffGrid.ItemsSource != null && rows.Any(r => r.ChoiceVisibility == Visibility.Visible)
            ? Visibility.Visible : Visibility.Collapsed;
        var awaiting = pending?.State == PendingSessionTaskState.AwaitingReloginVerification;
        PendingActions.Visibility = pending != null && correctUser ? Visibility.Visible : Visibility.Collapsed;
        CancelPendingButton.Visibility = awaiting ? Visibility.Collapsed : Visibility.Visible;
        var changed = pending != null && PendingValuesChanged(pending);
        RetryAccountButton.Content = awaiting ? "复查登录结果" : changed ? "重新检查" : "继续应用";
        ApplyEnvConfirmedBtn.Content = restoreDaily ? "确认恢复" : elevated ? "应用整机设置" : "应用到账户";
        if (pending != null)
            EnvPreviewSummaryText.Text = awaiting ? ReloginSteps(System.Environment.UserName) :
                changed ? "上次设置已有变化，请先重新检查。若仍有不符，取消待办后重新预览。" : "上次设置还没完成，请继续应用或取消。";
        if (plan.RebootRequiredChanges > 0)
            EnvPreviewSummaryText.Text += "\n整机语言曾被其他程序修改，请在 Windows 设置中恢复。";
        ApplyEnvConfirmedBtn.IsEnabled = !blocked && (elevated || correctUser) && pending == null &&
            (display is not { WillChange: true } || pack == true) && plan.RebootRequiredChanges == 0 &&
            (restoreDaily || _edition?.IsSingleLanguageLocked == false) && plan.Items.Any(i => i.WillChange);
    }

    private void UpdateModeDescription()
    {
        ModeSafetyDescription.Text = _selectedMode switch
        {
            WorkspaceMode.DualAccountDeep => "用独立的 Windows 账户工作，单独设置地区和语言，并按账户限制联网。",
            WorkspaceMode.DualAccountStandard => "用独立的 Windows 账户工作，按账户限制联网。",
            _ => "在当前桌面使用。仅对指定应用设置代理，无法隔离整个账户的网络。"
        };
        SidebarModeBadge.Text = _selectedMode switch
        {
            WorkspaceMode.DualAccountDeep => "双账户深度 · 内核强隔离",
            WorkspaceMode.DualAccountStandard => "双账户标准 · 内核强隔离",
            _ => "单账户便捷 · 显式代理软隔离"
        };
    }

    // ==================== General Event Handlers ====================

    private async void RefreshAll_Click(object sender, RoutedEventArgs e)
    {
        await RefreshAllReadOnlyAsync();
        await RefreshMonitorAsync(true);
    }
    private void ToggleTheme_Click(object sender, RoutedEventArgs e) => ChangeTheme(!ThemeManager.IsDark);
    private void SetDayTheme_Click(object sender, RoutedEventArgs e) => ChangeTheme(false);
    private void SetDarkTheme_Click(object sender, RoutedEventArgs e) => ChangeTheme(true);

    private void OpacitySlider_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        Opacity = e.NewValue;
        if (OpacityLabel is not null) OpacityLabel.Text = $"{Math.Round(e.NewValue * 100)}%";
    }

    private void ModeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || ModeCombo.SelectedItem is not ComboBoxItem item) return;
        _selectedMode = Enum.Parse<WorkspaceMode>(item.Tag?.ToString() ?? "DualAccountDeep");
        UpdateModeDescription();
        ReviewSetup();
        RebuildEnvironmentPreview(restoreDaily: false);
        UpdateLaunchGateControls();
    }

    private void UpdateKeyboardSuggestion()
    {
        bool needsFallback = TemplateCombo.SelectedItem is RegionEnvironmentTemplate { IsNonUsPhysicalKeyboard: true };
        KeepUsLoginKbdCheck.IsEnabled = needsFallback;
        KeepUsLoginKbdCheck.IsChecked = needsFallback;
    }

    private bool _manualTemplate, _matchingTemplate, _savedCity;
    private (string Id, bool Disabled)? _browserRules;
    private string? _suggestedCountry, _suggestedZone;
    private void SuggestExitRegion(string? country, string? zone = null, bool ignoreSaved = false)
    {
        if (country is not { Length: 2 } || !country.All(char.IsAsciiLetter) || OutletCountryBox == null) return;
        country = country.ToUpperInvariant();
        if (_suggestedCountry == country && _suggestedZone == zone) return;
        if (_suggestedCountry != country || (_savedCity && zone != null)) _manualTemplate = _savedCity = false;
        _suggestedCountry = country;
        _suggestedZone = zone;
        if (_manualTemplate) return;
        OutletCountryBox.Text = country;
        OutletCityBox.Clear();
        var match = LocaleTemplateCatalog.MatchStrict(zone, country, null);
        if (match.Matched == null && zone == null && !ignoreSaved && RememberedCity(country) is { } saved)
        {
            _manualTemplate = _savedCity = true;
            _matchingTemplate = true;
            try { TemplateCombo.SelectedItem = saved; }
            finally { _matchingTemplate = false; }
            RebuildEnvironmentPreview(false);
            return;
        }
        if (match.Matched == null || match.IsAmbiguousMultiTimezone)
        {
            _matchingTemplate = true;
            try { TemplateCombo.SelectedIndex = -1; }
            finally { _matchingTemplate = false; }
            ResetBrowserCheck();
            RebuildEnvironmentPreview(false);
            EnvActionResultText.Text = match.IsAmbiguousMultiTimezone
                ? "这个地区有多个时区，请选择所在城市。" : "没有对应的地区模板，请手动选择。";
            return;
        }
        _matchingTemplate = true;
        try
        {
            EnvActionResultText.Text = "";
            if (ReferenceEquals(TemplateCombo.SelectedItem, match.Matched)) RebuildEnvironmentPreview(false);
            else TemplateCombo.SelectedItem = match.Matched;
        }
        finally { _matchingTemplate = false; }
    }

    private async void TemplateCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdateKeyboardSuggestion();
        if (!IsLoaded) return;
        if (!_matchingTemplate)
        {
            _manualTemplate = true;
            _savedCity = false;
            EnvActionResultText.Text = "";
            if (TemplateCombo.SelectedItem is RegionEnvironmentTemplate selected)
            {
                OutletCountryBox.Text = selected.CountryCode;
                OutletCityBox.Text = selected.City;
                RememberCity(selected);
            }
        }
        ResetBrowserCheck();
        _lastTzCompliant = false;
        UpdateLaunchGateControls();
        RebuildEnvironmentPreview(restoreDaily: false);
        await RefreshClockForLaunchAsync();
    }

    private async Task RefreshClockForLaunchAsync()
    {
        _lastTzCompliant = false;
        try
        {
            var sample = await WindowsTimeSample.ReadAsync();
            var template = TemplateCombo.SelectedItem as RegionEnvironmentTemplate ?? LocaleTemplateCatalog.BuiltInTemplates[0];
            if (_monitorLifetime.IsCancellationRequested) return;
            _liveEnv = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();
            UpdateClockCompliance(_liveEnv, template, sample);
            if (IsWorkDesktop && !_runningTask) RebuildEnvironmentPreview(_currentPreviewPlan?.IsRestoreToDaily == true);
        }
        catch (Exception)
        {
            CardEnvStatus.Text = "🔴 时钟复查失败";
            CardEnvSub.Text = "请刷新环境体检";
            _evidenceStore.TryRecordResult(_evidenceStore.ActiveEpoch, new EvidenceCheckItem("09", "env", "时区与校时",
                VerificationStatus.NotChecked, "读取失败，稍后自动复查。", "", DateTimeOffset.UtcNow, null, "Windows"));
        }
        UpdateLaunchGateControls();
    }

    private void EnvOption_Changed(object sender, RoutedEventArgs e)
    {
        if (IsLoaded) RebuildEnvironmentPreview(restoreDaily: false);
    }

    private void RouteInput_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        if (sender == FirstHopBox || sender == FinalHopBox) _activeLoadedSecretId = null;
        if (sender == FirstHopBox && !_selectingNode) ResetImportedNodes();
        _evidenceStore.Invalidate();
        ResetBrowserCheck();
        LaunchChromeBusinessBtn.IsEnabled = false;
        RedrawEvidenceGridFromStore();
    }

    private void GoApplyDedicatedPreview_Click(object sender, RoutedEventArgs e) { ShowPage(3); RebuildEnvironmentPreview(restoreDaily: false); }
    private void GoRestoreDailyPreview_Click(object sender, RoutedEventArgs e) { ShowPage(3); RebuildEnvironmentPreview(restoreDaily: true); }
    private void ShowChecks()
    {
        VerificationDetails.IsExpanded = true;
        VerificationDetails.UpdateLayout();
        VerificationDetails.BringIntoView();
    }

    private void JumpToVerify_Click(object sender, RoutedEventArgs e)
    {
        ShowPage(2);
        if (sender == RouteTile) Page2.ScrollToTop();
        else ShowChecks();
    }
    private void SettingsTab_Checked(object sender, RoutedEventArgs e)
    {
        if (ProfilesSettings == null) return;
        GeneralSettings.Visibility = sender == GeneralTab ? Visibility.Visible : Visibility.Collapsed;
        PrivacySettings.Visibility = sender == PrivacyTab ? Visibility.Visible : Visibility.Collapsed;
        ProfilesSettings.Visibility = sender == ProfilesTab ? Visibility.Visible : Visibility.Collapsed;
        Page4.ScrollToTop();
    }

    private void OpenSettings(RadioButton tab)
    {
        ShowPage(4);
        tab.IsChecked = true;
        Page4.ScrollToTop();
    }

    private void JumpToPrivacy_Click(object sender, RoutedEventArgs e) => OpenSettings(PrivacyTab);

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError=true)]
    private static extern bool LockWorkStation();

    private void SwitchWindowsUser_Click(object sender, RoutedEventArgs e)
    {
        var message = IsWorkDesktop ? "锁屏后请选择主账户。当前应用会保持打开。" :
            "锁屏后请选择专用账户。请保持主账户登录，不要注销。";
        if (MessageBox.Show(this, message + "\n不会重启电脑，也不会更改时区。继续吗？", "切换 Windows 用户",
            MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes && !LockWorkStation())
            MessageBox.Show(this,"未能锁屏。请按 Ctrl + Alt + Delete，选择“切换用户”。","切换 Windows 用户");
    }

    // ==================== Page 1: Shared Folder & Setup Handlers (CZ-28) ====================

    private void ValidateSharedPath_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            SharedFolderIsolator.ValidateCandidateSharedFolderPath(SharedDirTextBox.Text.Trim());
            SharedAclAuditNote.Text = "可以使用这个文件夹。";
        }
        catch (Exception ex)
        {
            SharedAclAuditNote.Text = $"🔴 共享路径预检拒绝：{Redaction.SafeError(ex)}";
        }
    }

    private async void AuditSharedAcl_Click(object sender, RoutedEventArgs e) => await RunSharedAclCheckAsync(applyRepair: false);

    private async void RepairSharedAcl_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("即将清除共享目录子项上的冲突显式权限并恢复来自唯一共享目录根的继承权限，确认执行？", "修复共享目录继承权限", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            await RunSharedAclCheckAsync(applyRepair: true);
    }

    private async Task RunSharedAclCheckAsync(bool applyRepair)
    {
        try
        {
            var wsId = WorkspaceIdTextBox.Text.Trim();
            // CZ-07 / CZ-28: Prefer calling Policy Service so root path & SIDs are resolved strictly from server-verified manifest!
            if (_serviceConnected && !string.IsNullOrWhiteSpace(wsId))
            {
                var op = applyRepair ? PolicyOperation.RepairSharedFolderAcl : PolicyOperation.CheckSharedFolderAcl;
                var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(op, WorkspaceId: wsId), timeoutMs: 15000);
                if (resp.Data is { ValueKind: JsonValueKind.Object } data)
                {
                    var res = JsonSerializer.Deserialize<SharedAclAuditResult>(data.GetRawText(), PolicyPipeClient.JsonOpts);
                    if (res is not null)
                    {
                        SharedAclAuditNote.Text =
                            $"{(res.VerifiedAfterRepair ? "✅" : "⚠️")} [服务可信清单审计] 文件 {res.ScannedFiles}、目录 {res.ScannedDirectories}；缺失继承 {res.MissingInheritanceItems.Length}；冲突显式 ACE {res.ConflictingExplicitAceItems.Length}；拦截符号链接 {res.ReparsePointBlockedItems.Length}；越界拦截 {res.BoundaryEscapeBlockedItems.Length}；已修复 {res.RepairedItems}；二次全量复验={(res.VerifiedAfterRepair ? "通过" : "未通过")}。";
                        return;
                    }
                }
                SharedAclAuditNote.Text = $"[服务回执 {resp.Code}] {resp.Message}";
                return;
            }

            var dir = SharedDirTextBox.Text.Trim();
            if (!Directory.Exists(dir))
            {
                SharedAclAuditNote.Text = $"提示：共享目录 '{dir}' 尚未创建。";
                return;
            }
            var mainSid = WindowsIdentity.GetCurrent().User!;
            var workSid = WindowsAccountManager.ResolveLocalUserSid(WorkUserTextBox.Text.Trim());
            var localRes = SharedFolderIsolator.AuditAndRepairSharedFolder(dir, mainSid, workSid, applyRepair);
            SharedAclAuditNote.Text =
                $"{(localRes.VerifiedAfterRepair ? "✅" : "⚠️")} [本地离线审计] 文件 {localRes.ScannedFiles}、目录 {localRes.ScannedDirectories}；缺失继承 {localRes.MissingInheritanceItems.Length}；冲突显式 ACE {localRes.ConflictingExplicitAceItems.Length}；拦截符号链接 {localRes.ReparsePointBlockedItems.Length}；越界拦截 {localRes.BoundaryEscapeBlockedItems.Length}；已修复 {localRes.RepairedItems}；二次全量复验={(localRes.VerifiedAfterRepair ? "通过" : "未通过")}。";
        }
        catch (Exception ex)
        {
            SharedAclAuditNote.Text = $"检查/修复未完成：{Redaction.SafeError(ex)}";
        }
    }

    private void SafeCopyToShared_Click(object sender, RoutedEventArgs e)
    {
        var sharedDir = SharedDirTextBox.Text.Trim();
        if (!Directory.Exists(sharedDir))
        {
            MessageBox.Show($"唯一共享目录尚未创建：{sharedDir}", "安全复制", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var dlg = new OpenFileDialog { Title = "选择要安全复制到唯一共享目录的文件（原文件不动，保留新继承权限）", Multiselect = true };
        if (dlg.ShowDialog() != true) return;

        try
        {
            SharedFolderIsolator.AssertNoReparsePointInPath(sharedDir, sharedDir);
            var copied = 0;
            foreach (var src in dlg.FileNames)
            {
                SharedFolderIsolator.AssertNoReparsePointInPath(src);
                var dst = Path.Combine(sharedDir, Path.GetFileName(src));
                var i = 1;
                while (File.Exists(dst))
                    dst = Path.Combine(sharedDir, $"{Path.GetFileNameWithoutExtension(src)}_{i++}{Path.GetExtension(src)}");
                File.Copy(src, dst, overwrite: false);
                copied++;
            }
            SharedAclAuditNote.Text = $"✅ 已以安全复制方式（避免同盘剪切遗留旧 ACL）投递 {copied} 个文件至 {sharedDir}。";
        }
        catch (Exception ex)
        {
            SharedAclAuditNote.Text = $"安全复制失败：{Redaction.SafeError(ex)}";
        }
    }

    // ==================== Page 2: Network, Multi-Route & Service Control (CZ-26, CZ-27, CZ-29) ====================

    private (int, string, string, string, string, string, string, bool?) RouteInputs() =>
        (_routeRevision, WorkspaceIdTextBox.Text, RouteNameBox.Text, FirstHopBox.Text, FinalHopBox.Text,
            ExpectedExitBox.Text, GatewayPortBox.Text, RouteIsBackupCheck.IsChecked);

    private async Task<string> StoreSecretUnifiedAsync(string secretId, string? firstUser, string? firstPass, string? finalUser, string? finalPass)
    {
        // CZ-43: Always write into the SINGLE unified vault (via Service pipe when connected, else direct ProductConstants.ProtectedSecretsDirectory)!
        if (_serviceConnected)
        {
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                Operation: PolicyOperation.StoreRouteSecret,
                WorkspaceId: WorkspaceIdTextBox.Text.Trim(),
                CredentialSecretId: secretId,
                SecretFirstUsername: firstUser,
                SecretFirstPassword: firstPass,
                SecretFinalUsername: finalUser,
                SecretFinalPassword: finalPass), timeoutMs: 5000, expectedServerPid: _lastServiceStatus?.ServerProcessId);
            if (resp.Ok) return $"服务统一凭据库 ({secretId})";
            throw new InvalidOperationException("服务拒绝写入凭据，操作已停止。");
        }
        var path = _secretVault.StoreRouteSecret(new RouteCredentialSecret(secretId, firstUser, firstPass, finalUser, finalPass, DateTimeOffset.UtcNow));
        return path;
    }

    private static bool HasAuth(ProxyEndpoint? n) => !string.IsNullOrEmpty(n?.Password) || !string.IsNullOrEmpty(n?.Username);

    private async void SaveRoute_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_readingNodes) { RouteValidationOutput.Text = "正在读取节点，请稍候。"; return; }
            if (string.IsNullOrEmpty(FirstHopBox.Text)) { RouteValidationOutput.Text = ImportedNodes.SelectedIndex > 0 ? ExitHint.Text : "请先导入并选择节点。"; return; }
            if (!await EnsureExitAsync()) return;
            var routeId = string.IsNullOrWhiteSpace(RouteNameBox.Text) ? $"route-{DateTime.Now:HHmmss}" : RouteNameBox.Text.Trim();
            if (_displayedRoutes.Any(row => string.Equals(row.RouteId, routeId, StringComparison.OrdinalIgnoreCase)) &&
                MessageBox.Show(this, $"替换已保存的节点「{routeId}」？", "保存节点", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            var h1 = SelectedEndpoint();
            var h2 = SelectedFinal();
            var route = new ChainRoute(routeId, routeId, h1, h2, ExpectedExitBox.Text.Trim());
            route.Validate();

            string? secretId = _activeLoadedSecretId;
            if (HasAuth(h1) || HasAuth(h2))
            {
                var inputs = RouteInputs();
                secretId = route.CredentialKey();
                await StoreSecretUnifiedAsync(secretId, h1.Username, h1.Password, h2?.Username, h2?.Password);
                if (inputs != RouteInputs()) throw new InvalidOperationException("凭据已写入，但输入已变更，本次操作已停止。请重新核对。");
                // Strip plaintext passwords from input boxes immediately after storing in DPAPI vault!
                ResetImportedNodes();
                FirstHopBox.Text = $"{h1.Protocol.ToString().ToLowerInvariant()}://{h1.Host}:{h1.Port}";
                if (h2 is not null) FinalHopBox.Text = $"{h2.Protocol.ToString().ToLowerInvariant()}://{h2.Host}:{h2.Port}";
            }
            RouteNameBox.Text = routeId;
            _activeLoadedSecretId = secretId;

            _routeStore.Save(new SavedRouteRecord(
                RouteId: routeId,
                DisplayName: routeId,
                FirstHopProtocol: h1.Protocol,
                FirstHopHost: h1.Host,
                FirstHopPort: h1.Port,
                FirstHopUsername: null,
                FinalHopProtocol: h2?.Protocol,
                FinalHopHost: h2?.Host,
                FinalHopPort: h2?.Port ?? 0,
                FinalHopUsername: null,
                ExpectedExitIPv4: route.ExpectedExitIPv4,
                ExpectedCountry: _serviceObservedCountry,
                ExpectedCity: OutletCityBox?.Text?.Trim(),
                ExpectedWindowsTimeZone: (TemplateCombo.SelectedItem as RegionEnvironmentTemplate)?.WindowsTimeZoneId,
                IsBackupRoute: RouteIsBackupCheck.IsChecked == true,
                LastLatencyMs: null,
                LastVerifiedUtc: null,
                LastVerifiedExitIPv4: null,
                SecretVaultId: secretId));

            RefreshSavedRoutesList();
            SavedRoutesList.SelectedIndex = _displayedRoutes.FindIndex(r => r.RouteId == routeId);
            RouteValidationOutput.Text = $"已保存「{routeId}」。选中后点击连接并验证。";
        }
        catch (Exception ex)
        {
            RouteValidationOutput.Text = $"保存线路失败：{Redaction.SafeError(ex)}";
        }
    }

    private async void BatchImportRoutes_Click(object sender, RoutedEventArgs e)
    {
        var savedCount = 0;
        try
        {
            var exit = ExpectedExitBox.Text.Trim();
            if (!IsolationPolicy.TryParsePublicIPv4(exit, out _))
            {
                RouteValidationOutput.Text = "请先填写已确认的预期出口 IPv4。批量导入的线路将共用此值，出口不同请分批导入。";
                return;
            }
            var batch = _nodes;
            if (batch.Length == 0 || _links.Count > 0 || UpstreamNodes.SelectedIndex != 0 ||
                MessageBox.Show(this, $"将 {batch.Length} 个节点全部保存为同一出口 {exit}。确认这些节点共用这个出口？", "批量保存", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
            {
                RouteValidationOutput.Text = "未批量保存。";
                return;
            }

            var stamp = Guid.NewGuid().ToString("N")[..12];
            foreach (var endpoint in batch)
            {
                var id = $"import-{stamp}-{savedCount + 1}";
                await _routeStore.ImportAsync(id, endpoint, exit, savedCount > 0,
                    key => StoreSecretUnifiedAsync(key, endpoint.Username, endpoint.Password, null, null));
                savedCount++;
            }
            RouteValidationOutput.Text = $"已保存 {savedCount} 个节点。点击列表即可选择。";
        }
        catch (Exception ex)
        {
            RouteValidationOutput.Text = $"导入中止，已保存 {savedCount} 条。{Redaction.SafeError(ex)}";
        }
        if (savedCount > 0)
        {
            try { RefreshSavedRoutesList(); }
            catch (Exception ex) { RouteValidationOutput.Text += $" 列表刷新失败。{Redaction.SafeError(ex)}"; }
        }
    }

    private List<SavedRouteRecord> _displayedRoutes = [];

    private void RefreshSavedRoutesList()
    {
        _displayedRoutes = _routeStore.LoadAll();
        RemoveNodeButton.Visibility = _displayedRoutes.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        EmptyNodes.Visibility = _displayedRoutes.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        SavedRoutesList.Visibility = _displayedRoutes.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        SavedRoutesList.ItemsSource = _displayedRoutes
            .Select(r => $"{(r.IsBackupRoute ? "备用" : "主用")}  ·  {r.DisplayName}{(r.FinalHopHost != null ? "（两跳）" : "")}  ·  {r.ExpectedExitIPv4}")
            .ToList();
    }

    private void SavedRoutesList_SelectionChanged(object sender, SelectionChangedEventArgs e) => LoadSelectedRoute_Click(sender, e);

    private void LoadSelectedRoute_Click(object sender, RoutedEventArgs e)
    {
        var idx = SavedRoutesList.SelectedIndex;
        if (idx < 0 || idx >= _displayedRoutes.Count) return;
        var r = _displayedRoutes[idx];
        ResetImportedNodes();
        RouteNameBox.Text = r.RouteId;
        FirstHopBox.Text = $"{r.FirstHopProtocol.ToString().ToLowerInvariant()}://{r.FirstHopHost}:{r.FirstHopPort}";
        FinalHopBox.Text = r.FinalHopHost is not null ? $"{r.FinalHopProtocol?.ToString().ToLowerInvariant()}://{r.FinalHopHost}:{r.FinalHopPort}" : "";
        ExpectedExitBox.Text = r.ExpectedExitIPv4;
        RouteIsBackupCheck.IsChecked = r.IsBackupRoute;
        _activeLoadedSecretId = r.SecretVaultId;
        ShowSavedNode();
        RouteValidationOutput.Text = $"已载入「{r.RouteId}」。启动并验证后才会生效。";
    }

    private async void DeleteSelectedRoute_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var idx = SavedRoutesList.SelectedIndex;
            if (idx < 0 || idx >= _displayedRoutes.Count) return;
            var r = _displayedRoutes[idx];
            if (MessageBox.Show($"删除线路「{r.RouteId}」？", "删除线路", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            var records = _routeStore.LoadAll();
            if (!records.Contains(r))
            {
                RefreshSavedRoutesList();
                RouteValidationOutput.Text = "线路列表已更新，请重新选择。";
                return;
            }
            if (!string.IsNullOrWhiteSpace(r.SecretVaultId) &&
                !_profileMgr.LoadProfiles().Any(profile => string.Equals(profile.SecretVaultId, r.SecretVaultId, StringComparison.OrdinalIgnoreCase)) &&
                !records.Any(other => other != r &&
                string.Equals(other.SecretVaultId, r.SecretVaultId, StringComparison.OrdinalIgnoreCase)))
            {
                if (_serviceConnected)
                {
                    var response = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                        PolicyOperation.DeleteRouteSecret, WorkspaceId: WorkspaceIdTextBox.Text.Trim(),
                        CredentialSecretId: r.SecretVaultId), timeoutMs: 3000);
                    if (!response.Ok) throw new IOException("服务未确认凭据删除。");
                }
                else _secretVault.DeleteRouteSecret(r.SecretVaultId);
            }
            if (ReadResume()?.Route.RouteId == r.RouteId) ForgetResume();
            if (!_routeStore.LoadAll().Contains(r) || !_routeStore.Delete(r.RouteId))
                throw new IOException("线路记录已变化，请刷新后核对。");
            if (string.Equals(_activeLoadedSecretId, r.SecretVaultId, StringComparison.OrdinalIgnoreCase))
                _activeLoadedSecretId = null;
            RefreshSavedRoutesList();
            RouteValidationOutput.Text = "已移除选中线路。";
        }
        catch (Exception ex)
        {
            RouteValidationOutput.Text = $"删除未完成，请核对线路与凭据后重试。{Redaction.SafeError(ex)}";
        }
    }

    private async void StartManagedRoute_Click(object sender, RoutedEventArgs e) => await ConnectRouteAsync();
    private async Task ConnectRouteAsync(ResumeChoice? automatic = null)
    {
        var stopRevision = _stopRevision;
        if (!Bound) { ShowPage(1); Page1.ScrollToTop(); ReviewSetup(); return; }
        if (!Elevated()) { RouteValidationOutput.Text = "请先在“账户与共享”中授权连接工作区。"; return; }
        if (_connecting) return;
        _connecting = true;
        ConnectButton.IsEnabled = false;
        try
        {
            if (NeedsServiceUpdate)
            {
                if (await UpdateIdleServiceAsync()) RouteValidationOutput.Text = "已切换新版服务。请选择节点后连接并验证。";
                return;
            }
            if (_readingNodes) { RouteValidationOutput.Text = "正在读取节点，请稍候。"; return; }
            if (string.IsNullOrEmpty(FirstHopBox.Text)) { RouteValidationOutput.Text = ImportedNodes.SelectedIndex > 0 ? ExitHint.Text : "请先导入并选择节点。"; return; }
            if (!await EnsureExitAsync()) return;
            var routeId = string.IsNullOrWhiteSpace(RouteNameBox.Text) ? "primary" : RouteNameBox.Text.Trim();
            var h1 = SelectedEndpoint();
            var h2 = SelectedFinal();
            var route = new ChainRoute(routeId, routeId, h1, h2, ExpectedExitBox.Text.Trim());
            route.Validate();
            if (!ushort.TryParse(GatewayPortBox.Text, out var port) || port < 1024)
                throw new ArgumentException("请在高级设置中输入 1024 至 65535 之间的端口。");

            // CZ-29 / CZ-43: Resolve CredentialSecretId (storing any inline password into unified vault FIRST!)
            var secretId = _activeLoadedSecretId;
            if (HasAuth(h1) || HasAuth(h2))
            {
                var inputs = RouteInputs();
                secretId = route.CredentialKey();
                await StoreSecretUnifiedAsync(secretId, h1.Username, h1.Password, h2?.Username, h2?.Password);
                if (inputs != RouteInputs()) throw new InvalidOperationException("凭据已写入，但输入已变更，本次操作已停止。请重新核对。");
                // Imported addresses are already redacted. Keep the current list available
                // for retry/switching if the connection attempt fails.
                if (_pickedNode == null)
                {
                    FirstHopBox.Text = Address(h1);
                    if (h2 is not null) FinalHopBox.Text = Address(h2);
                    ShowSavedNode();
                }
                _activeLoadedSecretId = secretId;
            }

            if (stopRevision != _stopRevision || !Bound || !IsLoaded || NeedsServiceUpdate) return;
            if (automatic != null && (!UpdateAllowsResume(automatic) || !CanResume(automatic) || routeId != automatic.Route.RouteId ||
                secretId != automatic.Route.SecretVaultId || route.ExpectedExitIPv4 != automatic.Route.ExpectedExitIPv4 ||
                !SameEndpoints(automatic.Route,h1,h2) || port != automatic.Port)) return;
            if (automatic == null) { ForgetResume(); stopRevision = _stopRevision; }
            var workspaceAtStart = CurrentChoice();
            var serverPid = _lastServiceStatus!.ServerProcessId;
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                Operation: PolicyOperation.StartManagedRoute,
                WorkspaceId: WorkspaceIdTextBox.Text.Trim(),
                RouteId: routeId,
                FirstHopUriRedactedOrHost: h1.Host,
                FirstHopProtocol: h1.Protocol.ToString().ToLowerInvariant(),
                FirstHopPort: (ushort)h1.Port,
                FinalHopProtocol: h2?.Protocol.ToString().ToLowerInvariant(),
                FinalHopHost: h2?.Host,
                FinalHopPort: h2 is null ? null : (ushort)h2.Port,
                CredentialSecretId: secretId,
                ExpectedExitIPv4: route.ExpectedExitIPv4,
                GatewayPort: port), timeoutMs: 25000, expectedServerPid: serverPid);

            RouteValidationOutput.Text = resp.Ok ? "已提交连接请求，正在核对实际出口。" : resp.Message;
            await RefreshAllReadOnlyAsync();
            if (resp.Ok && _serviceRouteLeaseActive && _serviceRouteId == routeId && _serviceMeasuredExitIPv4 == route.ExpectedExitIPv4)
            {
                RouteValidationOutput.Text = "线路已连接，出口验证通过。";
                if (stopRevision == _stopRevision && workspaceAtStart == CurrentChoice() && _lastServiceStatus?.ServerProcessId == serverPid)
                    RememberVerified(workspaceAtStart, routeId, h1, h2, secretId, route.ExpectedExitIPv4, port);
                if (automatic == null) BrowserPanel.BringIntoView();
            }
        }
        catch (Exception ex)
        {
            RouteValidationOutput.Text = $"启动受管线路失败（请检查策略服务是否正在运行）：{Redaction.SafeError(ex)}";
        }
        finally { _connecting = false; UpdateLaunchGateControls(); }
    }

    private async void StopManagedRoute_Click(object sender, RoutedEventArgs e)
    {
        ForgetResume();
        try
        {
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                PolicyOperation.StopManagedRoute,
                WorkspaceId: WorkspaceIdTextBox.Text.Trim()), timeoutMs: 8000);
            RouteValidationOutput.Text = $"[{resp.Code}] {resp.Message}";
            await RefreshAllReadOnlyAsync();
        }
        catch (Exception ex)
        {
            RouteValidationOutput.Text = $"停止失败：{Redaction.SafeError(ex)}";
        }
    }

    private async void TripKillSwitch_Click(object sender, RoutedEventArgs e)
    {
        ForgetResume();
        try
        {
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                PolicyOperation.TripKillSwitch,
                WorkspaceId: WorkspaceIdTextBox.Text.Trim(),
                Reason: "ui_manual_killswitch"), timeoutMs: 8000);
            RouteValidationOutput.Text = $"⚡ [{resp.Code}] {resp.Message}";
            await RefreshAllReadOnlyAsync();
        }
        catch (Exception ex)
        {
            RouteValidationOutput.Text = $"熔断指令发送失败：{Redaction.SafeError(ex)}";
        }
    }

    private async void TriggerServiceReverify_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                PolicyOperation.TriggerReverify,
                WorkspaceId: WorkspaceIdTextBox.Text.Trim()), timeoutMs: 15000);
            RouteValidationOutput.Text = $"线路验证：[{resp.Code}] {resp.Message}";
            await RefreshAllReadOnlyAsync();
        }
        catch (Exception ex)
        {
            RouteValidationOutput.Text = $"线路验证失败：{Redaction.SafeError(ex)}";
        }
    }

    // ==================== Page 3: Environment Manual Switch & Baseline Restore (CZ-19..CZ-24) ====================

    private void StrictMatchOutletLocale_Click(object sender, RoutedEventArgs e)
    {
        // CZ-24: Drive MatchStrict strictly from Service-observed country or explicit user country/city input (NEVER hardcoded "US"!)
        var country = !string.IsNullOrWhiteSpace(OutletCountryBox.Text) ? OutletCountryBox.Text.Trim() : _serviceObservedCountry;
        var city = string.IsNullOrWhiteSpace(OutletCityBox.Text) ? null : OutletCityBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(country))
        {
            EnvActionResultText.Text = "ℹ️ 尚未从受管服务探测到出口国家代码；请先启动受管线路复验，或在上方显式填写出口国家代码（及多时区城市）。";
            return;
        }
        var zone = city?.Contains('/') == true ? city : city == null && country == _serviceObservedCountry ? _suggestedZone : null;
        var res = LocaleTemplateCatalog.MatchStrict(zone, country, city);
        if (res.IsAmbiguousMultiTimezone)
        {
            EnvActionResultText.Text = res.Advisory;
        }
        else if (res.Matched is not null)
        {
            _manualTemplate = city != null || !string.Equals(country, _serviceObservedCountry ?? _suggestedCountry, StringComparison.OrdinalIgnoreCase);
            _matchingTemplate = !_manualTemplate;
            try { TemplateCombo.SelectedItem = res.Matched; }
            finally { _matchingTemplate = false; }
            RebuildEnvironmentPreview(false);
            EnvActionResultText.Text = $"已匹配 {res.Matched.DisplayName} · {LanguageName(res.Matched.WindowsDisplayLanguage)}。";
        }
        else
        {
            EnvActionResultText.Text = $"⚠️ {res.Advisory}";
        }
    }

    private void FreezeBaseline_Click(object sender, RoutedEventArgs e)
    {
        if (_liveEnv is null) return;
        var newlyFrozen = _envStore.EnsureFirstBaselineFrozen(_liveEnv);
        EnvActionResultText.Text = newlyFrozen
            ? $"初始设置已备份。时区：{_liveEnv.SystemTimeZoneId}，语言：{_liveEnv.AccountDisplayLanguage}。"
            : "这个账户已有初始备份，已保留原备份。";
    }

    private string ChoiceFile()
    {
        var context = _choiceContext!.Value;
        var key = JsonSerializer.SerializeToUtf8Bytes(new { context.Sid, context.Target, context.Mode, context.Admin });
        return Path.Combine(_appDataDir,"choices",Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(key))+".json");
    }

    private void SaveEnvironmentChoices()
    {
        if (!IsLoaded || _choiceContext is not { Restore:false }) return;
        try { SaveJson(ChoiceFile(),_envChoices); }
        catch (Exception) { EnvActionResultText.Text = "本次选择仅在当前窗口生效，未能保存。"; }
    }

    private void SelectEnvironmentField_Click(object sender, RoutedEventArgs e)
    {
        if (_currentPreviewPlan is not { } plan || sender is not CheckBox { DataContext: EnvDiffRowViewModel row } box) return;
        var selected = box.IsChecked == true;
        foreach (var item in plan.Items.Where(i => i.FieldKey == row.FieldKey ||
            EnvironmentSteps.IsLanguageListField(row.FieldKey) && EnvironmentSteps.IsLanguageListField(i.FieldKey)))
            _envChoices[item.FieldKey] = selected;
        SaveEnvironmentChoices();
        RebuildEnvironmentPreview(plan.IsRestoreToDaily);
        UpdateLaunchGateControls();
        if (EnvDiffGrid.Items.OfType<EnvDiffRowViewModel>().FirstOrDefault(i => i.FieldKey == row.FieldKey) is { } updated)
            EnvDiffGrid.ScrollIntoView(updated);
    }

    private void SelectAllEnvironment_Click(object sender, RoutedEventArgs e)
    {
        if (_currentPreviewPlan is not { } plan) return;
        foreach (var item in plan.Items) _envChoices[item.FieldKey] = sender != ClearSelectionButton;
        SaveEnvironmentChoices();
        RebuildEnvironmentPreview(plan.IsRestoreToDaily);
        UpdateLaunchGateControls();
    }

    private void RestoreBeforeUninstall_Click(object sender, RoutedEventArgs e)
    {
        var restore = UninstallRestoreEnvCheck.IsChecked == true;
        UninstallAction.Content = restore ? "打开恢复预览" : "生成清理命令";
        UninstallRemoveWfpCheck.IsEnabled = UninstallDeleteAccountCheck.IsEnabled = UninstallDeleteFilesCheck.IsEnabled = !restore;
    }

    private void PreviewRestoreDaily_Click(object sender, RoutedEventArgs e) => RebuildEnvironmentPreview(_currentPreviewPlan is { IsRestoreToDaily: false });

    private async void ApplyEnvConfirmed_Click(object sender, RoutedEventArgs e)
    {
        try { await ApplyEnvironmentAsync(); }
        catch (Exception ex)
        {
            InvalidateCurrentEnvPlan();
            EnvActionResultText.Text = $"环境操作未确认完成，请回读现场及账本后再继续。{ex.Message}";
        }
    }

    private bool PendingValuesChanged(PendingSessionTask task) => _liveEnv != null && task.AccountFields.Any(f =>
        !EnvironmentSteps.SameValue(f.FieldKey, EnvironmentPreviewEngine.ExtractSnapshotFieldValue(_liveEnv, f.FieldKey), f.OriginalValue));

    internal static string ReloginSteps(string account) =>
        $"请重新登录 {account}，无需重启电脑。\n① 保存文件，按 Ctrl + Alt + Delete，选择「注销」。\n② 在登录界面选择 {account}，输入密码登录。\n③ 打开 Claude Zone，程序会自动复查。锁屏或切换账户不能代替注销。";

    private async Task VerifyAfterLoginAsync()
    {
        if (Elevated() || _liveEnv == null) return;
        try
        {
            var sid = _liveEnv.AccountSid;
            var task = _envStore.GetPendingTaskForSid(sid);
            using var here = Process.GetCurrentProcess();
            if (task == null || !IsAccountTarget(sid)) return;
            var login = InteractiveLogon.Read((uint)here.SessionId);
            if (login != null && (login.Allows(task, sid, true) || login.AllowsRecheck(task, sid)))
                await RunAccountTaskAsync(false, task.TaskId, true);
            if (_envStore.GetPendingTaskForSid(sid) != null && Page0.Visibility == Visibility.Visible)
                ShowPage(3);
        }
        catch (Exception ex) { EnvActionResultText.Text = "无法自动复查，请稍后重试。" + ex.Message; }
    }

    private async void RunAccountTask_Click(object sender, RoutedEventArgs e) =>
        await RunAccountTaskAsync(sender == CancelPendingButton);

    private async Task RunAccountTaskAsync(bool cancel, string? confirmedId = null, bool verifyOnly = false)
    {
        if (_runningTask) return;
        _runningTask = true;
        try
        {
            using var user = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("请在非提权的目标用户桌面操作。");
            var task = _envStore.GetPendingTaskForSid(user.User!.Value)
                ?? throw new InvalidOperationException("当前账户没有待办。");
            if (confirmedId != null && confirmedId != task.TaskId) throw new InvalidOperationException("待办已更改，请重新预览。");
            if (cancel)
            {
                if (MessageBox.Show("仅取消本人待办，不会还原任何已写入字段。确认前请核对当前环境。", "取消待办",
                    MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
                _envStore.CancelPending(user.User.Value, task.TaskId);
                await RefreshAllReadOnlyAsync();
                EnvActionResultText.Text = "待办已取消，请重新预览。";
                return;
            }
            var verify = task.State == PendingSessionTaskState.AwaitingReloginVerification;
            if (verify && !verifyOnly)
            {
                using var here = Process.GetCurrentProcess();
                if (InteractiveLogon.Read((uint)here.SessionId)?.Allows(task, user.User.Value, true) != true)
                {
                    MessageBox.Show(this, ReloginSteps(System.Environment.UserName), "如何重新登录");
                    return;
                }
            }
            var recheck = !verify && (verifyOnly || PendingValuesChanged(task));
            if (!IsAccountTarget(user.User.Value)) throw new InvalidOperationException("请在绑定的专用账户内操作。");
            string items = string.Join("\n", task.AccountFields.Select(f => $"{f.DisplayName}  {f.OriginalValue} → {f.TargetValue}"));
            if (confirmedId == null && !verify && !recheck && MessageBox.Show($"{user.Name}  {(verify ? "重登回读" : "应用本人设置")}\n{items}",
                "确认本人待办", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
            if (!IsAccountTarget(user.User.Value)) throw new InvalidOperationException("绑定已变化，请重新预览。");
            var exe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "ClaudeZone.SessionHelper.exe"));
            var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8 };
            psi.ArgumentList.Add(verify ? "verify-relogin" : recheck ? "recheck-pending" : "apply-pending");
            psi.ArgumentList.Add("--store");
            psi.ArgumentList.Add(Path.Combine(_appDataDir, "env-baseline.json"));
            psi.ArgumentList.Add("--task-id");
            psi.ArgumentList.Add(task.TaskId);
            if (!verify && !recheck) psi.ArgumentList.Add("--confirm");
            using var proc = Process.Start(psi) ?? throw new InvalidOperationException("无法启动助手。");
            var output = proc.StandardOutput.ReadToEndAsync();
            var errors = proc.StandardError.ReadToEndAsync();
            await proc.WaitForExitAsync();
            var text = await output;
            var problem = await errors;
            await RefreshAllReadOnlyAsync();
            var next = _envStore.GetPendingTaskForSid(user.User.Value);
            EnvActionResultText.Text = proc.ExitCode != 0 ? (recheck ? "上次设置尚未完成，本次只做了检查。" : "账户设置未完成。") + problem :
                next?.State == PendingSessionTaskState.AwaitingReloginVerification ? "设置已保存。请按上方步骤重新登录。" :
                next == null && text.Contains("[完成]") ? "账户设置已生效并通过复查。" : "未确认完成，请核对待办。";
        }
        catch (Exception ex) { EnvActionResultText.Text = ex.Message; }
        finally { _runningTask = false; }
    }
    private bool _runningTask;

    private async Task ApplyEnvironmentAsync()
    {
        if (_currentPreviewPlan is null || _liveEnv is null)
        {
            EnvActionResultText.Text = "⚠️ 当前无有效预览计划，请先生成预览。";
            return;
        }

        // CZ-21: Re-read live environment snapshot RIGHT BEFORE confirm & validate plan freshness/drift!
        var liveNow = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();
        var liveSid = liveNow.AccountSid;
        var (fresh, _) = EnvironmentPreviewEngine.ValidatePlanFreshness(_currentPreviewPlan, liveNow);
        if (!fresh)
        {
            _liveEnv = liveNow;
            RebuildEnvironmentPreview(_currentPreviewPlan.IsRestoreToDaily);
            EnvActionResultText.Text = "已重新读取设置，请核对后再应用。";
            return;
        }

        if (_edition is { IsSingleLanguageLocked: true } && !_currentPreviewPlan.IsRestoreToDaily)
        {
            MessageBox.Show(_edition.AdvisoryMessage, "单语言系统拦截", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // Recheck the restore baseline while keeping the user’s per-field selections.
        if (_currentPreviewPlan.IsRestoreToDaily)
            RebuildEnvironmentPreview(restoreDaily: true);
        if (_currentPreviewPlan is null) return;

        using var actor = WindowsIdentity.GetCurrent();
        bool elevated = new WindowsPrincipal(actor).IsInRole(WindowsBuiltInRole.Administrator);
        if (!elevated && !IsAccountTarget(liveSid))
        {
            EnvActionResultText.Text = "当前用户与账户页指定的专用用户不一致，请在正确用户桌面重新预览。";
            return;
        }
        if (_runningTask || (!_currentPreviewPlan.IsRestoreToDaily && NeedsRegionChoice) || _currentPreviewPlan.RebootRequiredChanges != 0 ||
            _currentPreviewPlan.Items.Any(i => (i.Scope == EnvironmentFieldScope.MachineSystem) != elevated) ||
            !_currentPreviewPlan.Items.Any(i => i.WillChange) || _envStore.GetPendingTaskForSid(liveSid) != null)
        {
            EnvActionResultText.Text = "没有可执行的当前阶段变更，或仍有未完成任务。";
            return;
        }
        var plan = _currentPreviewPlan;
        var language = plan.Items.FirstOrDefault(i => i.FieldKey == "AccountDisplayLanguage" && i.WillChange);
        if (language != null && WindowsEnvironmentInspector.HasDisplayLanguage(language.TargetValue) != true)
        {
            EnvActionResultText.Text = $"请在主账户安装 {language.TargetValue} 语言包后刷新。";
            return;
        }
        var msg = (elevated ? "时区设置影响所有账户，主账户语言保持不变。" : $"只修改 {actor.Name} 的账户设置。") + "\n\n" +
            string.Join("\n", plan.Items.Where(i => i.WillChange).Select(i => $"{i.DisplayName}：{i.CurrentValue} → {i.TargetValue}")) +
            (language != null ? "\n\n更改显示语言后，" + ReloginSteps(System.Environment.UserName) : "") + "\n\n确认应用这些设置？";
        if (MessageBox.Show(msg, "手动确认环境切换", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        liveNow = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();
        if ((!elevated && !IsAccountTarget(liveSid)) || _currentPreviewPlan != plan || !EnvironmentPreviewEngine.ValidatePlanFreshness(plan, liveNow).Item1 ||
            _envStore.GetPendingTaskForSid(liveSid) != null)
        {
            InvalidateCurrentEnvPlan();
            EnvActionResultText.Text = "确认期间环境或待办发生变化，请重新预览。";
            return;
        }
        _envStore.EnsureFirstBaselineFrozen(liveNow);
        var baseline = _envStore.GetOriginalBaselineForSid(liveNow.AccountSid) ?? _envStore.GetMachineOriginalBaseline();
        var originalTzAutoStart = baseline?.TzAutoUpdateOriginalStart ?? 3;
        var originalTzAutoExisted = baseline?.TzAutoUpdateKeyExisted ?? true;

        if (!elevated)
        {
            var fields = plan.Items.Where(i => i.WillChange).Select(item => new EnvironmentFieldRecord(
                item.FieldKey, item.DisplayName, item.Scope, liveSid, item.CurrentValue,
                !string.IsNullOrEmpty(item.CurrentValue), item.TargetValue, null, null,
                FieldExecutionStatus.DeferredToTargetSession, item.IsRequired, false, item.EffectRequirement)).ToArray();
            var taskId = Guid.NewGuid().ToString("N");
            _envStore.EnqueuePendingAccountTask(new PendingSessionTask(taskId, liveSid,
                (uint)Process.GetCurrentProcess().SessionId, DateTimeOffset.UtcNow, plan.TargetProfileId, fields,
                fields.Any(f => EnvironmentSteps.IsLanguageListField(f.FieldKey)) &&
                (plan.IsRestoreToDaily ? baseline!.KeepUsLoginKeyboard : KeepUsLoginKbdCheck.IsChecked == true), false));
            InvalidateCurrentEnvPlan();
            EnvActionResultText.Text = "正在应用并复查账户设置…";
            UpdateLaunchGateControls();
            await RunAccountTaskAsync(false, taskId);
            if (_currentPreviewPlan == null) await RefreshAllReadOnlyAsync();
            return;
        }

        var result = EnvironmentPreviewEngine.ExecuteWithSurgicalRollback(
            _currentPreviewPlan,
            userExplicitlyConfirmed: true,
            writeAndReadback: item =>
            {
                if (item.FieldKey == "SystemTimeZoneId")
                    return WindowsEnvironmentInspector.ApplySystemTimeZone(item.TargetValue);

                if (item.FieldKey == "DynamicDaylightTimeDisabled")
                    return WindowsEnvironmentInspector.ApplyDynamicDaylightTimeDisabled(item.TargetValue == "已关闭");

                if (item.FieldKey == "AutoTimeZoneDisabled")
                {
                    return item.TargetValue == "已关闭"
                        ? WindowsEnvironmentInspector.SetAutoTimeZoneStartType(4)
                        : WindowsEnvironmentInspector.RestoreAutoTimeZoneKey(originalTzAutoStart, originalTzAutoExisted);
                }

                return new FieldWriteOutcome(FieldExecutionStatus.Failed, null, $"字段 '{item.FieldKey}' 需在隔离机通过系统深度工具链写入并重启后回读。");
            },
            readCurrentValue: key => key switch
            {
                "SystemTimeZoneId" => TimeZoneInfo.Local.Id,
                "DynamicDaylightTimeDisabled" => WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly().DynamicDaylightTimeDisabled ? "已关闭" : "已启用",
                "AutoTimeZoneDisabled" => WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly().AutoTimeZoneDisabled ? "已关闭" : "自动",
                _ => ""
            },
            rollbackField: (key, orig) => key switch
            {
                "SystemTimeZoneId" => WindowsEnvironmentInspector.ApplySystemTimeZone(orig).Status == FieldExecutionStatus.AppliedAndVerified,
                "DynamicDaylightTimeDisabled" => WindowsEnvironmentInspector.ApplyDynamicDaylightTimeDisabled(orig == "已关闭").Status == FieldExecutionStatus.AppliedAndVerified,
                "AutoTimeZoneDisabled" => (orig == "已关闭"
                    ? WindowsEnvironmentInspector.SetAutoTimeZoneStartType(4)
                    : WindowsEnvironmentInspector.RestoreAutoTimeZoneKey(originalTzAutoStart, originalTzAutoExisted)).Status == FieldExecutionStatus.AppliedAndVerified,
                _ => false
            },
            persistLedgerBeforeCommit: ledger => _envStore.RecordTransactionLedger(ledger));

        if (result.FullyApplied)
        {
            var afterSnap = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();
            _envStore.RecordSuccessfulApply(_currentPreviewPlan.TargetProfileId, afterSnap, result.AppliedFields);
        }

        EnvActionResultText.Text = "整机阶段（账户需另行登录复核） " + result.Summary + (result.ResidualFailures.Count > 0 ? "\n" + string.Join("\n", result.ResidualFailures) : "");
        await RefreshAllReadOnlyAsync();
    }

    // ==================== Page 0/4: Gated App Launchers (CZ-25, CZ-30) ====================

    private async Task<(bool Allowed, ushort Port, string Message)> AuthorizeLaunchLiveAsync(LaunchPurpose purpose, bool prepareDesktop = false)
    {
        var session = _lastServiceStatus;
        var epoch = _evidenceStore.ActiveEpoch;
        var choice = CurrentChoice();
        var template = TemplateCombo.SelectedItem;
        var edge = _useEdge;
        if (session == null) return (false, 0, "请先连接工作区。");
        if (purpose == LaunchPurpose.BusinessWork) await RefreshClockForLaunchAsync();
        var localGate = EvaluateGate(purpose);
        if (!localGate.Allowed)
            return (false, 0, localGate.Summary);

        // CZ-25: ALWAYS request live server-side launch authorization right before Process.Start!
        var (ok, auth, message) = await PolicyPipeClient.RequestLaunchAuthorizationAsync(
            purposeName: purpose.ToString(),
            modeName: _selectedMode.ToString(),
            workingDirectory: SharedDirTextBox.Text.Trim(),
            timeZoneCompliant: _lastTzCompliant,
            workspaceId: WorkspaceIdTextBox.Text.Trim(),
            timeoutMs: 3000, ct: _monitorLifetime.Token, expectedServerPid: session.ServerProcessId, prepareClaudeDesktop: prepareDesktop);

        if (!ok || auth is null || !auth.Allowed || auth.AuthoritativeGatewayPort == 0)
            return (false, 0, auth?.Summary ?? message);

        if (edge != _useEdge || epoch != _evidenceStore.ActiveEpoch || choice != CurrentChoice() || template != TemplateCombo.SelectedItem ||
            session.ServerProcessId != _lastServiceStatus?.ServerProcessId || auth.Purpose != purpose.ToString() || auth.RunId != session.LiveRoute.RunId ||
            auth.AuthoritativeGatewayPort != _serviceAuthoritativePort || auth.MeasuredExitIPv4 != _serviceMeasuredExitIPv4 ||
            auth.BoundWorkSid != _serviceBoundWorkSid || !(auth.LeaseExpiresUtc > DateTimeOffset.UtcNow) ||
            !IsCurrent(_lastServiceStatus?.LiveRoute, DateTimeOffset.UtcNow, _networkChangedAt) || !EvaluateGate(purpose).Allowed)
            return (false, 0, "线路或工作区已变化，请等待重新检查。");
        return (true, auth.AuthoritativeGatewayPort, auth.Summary);
    }

    private ProcessStartInfo BrowserStart(ushort port, string? url = null)
    {
        var exe = ChromeWorkspaceManager.DetectBrowser(_useEdge).ExecutablePath ?? throw new FileNotFoundException();
        if (TemplateCombo.SelectedItem is not RegionEnvironmentTemplate tpl) throw new InvalidOperationException("请先选择目标地区。");
        return new ProcessStartInfo(exe, ChromeWorkspaceManager.BuildHardenedLaunchArguments(
            Path.Combine(_appDataDir, BrowserName + "Profile", tpl.DisplayLanguageTag), port, tpl.DisplayLanguageTag, url)) { UseShellExecute = false };
    }

    private async void LaunchManagedChrome_Click(object sender, RoutedEventArgs e) =>
        await LaunchAppAsync(BrowserName, port => BrowserStart(port));

    private async void LaunchManagedDesktop_Click(object sender, RoutedEventArgs e)
    {
        if (_installingDesktop) { MessageBox.Show(this, LaunchClaudeDesktopBtn.ToolTip?.ToString() ?? "正在安装…", "Claude Desktop"); return; }
        if (_desktopTransfer != null) { _desktopTransfer.Cancel(); return; }
        if (!IsWorkDesktop) { await ManageDesktopAsync(); return; }
        if (DesktopNeedsLogon() && !DesktopPackage.Inspect().DirectReady)
        {
            MessageBox.Show(this, DesktopLogonHint(), "Claude Desktop");
            return;
        }
        await LaunchAppAsync("Claude Desktop", null);
    }

    private CancellationTokenSource? _codeTransfer;

    private void DisplayCode(AppDetectionResult code)
    {
        if (_codeTransfer == null) CodeSubtitle.Text = code.Installed ? "启动命令行版" : "下载并启动";
    }

    private async void LaunchManagedTerminal_Click(object sender, RoutedEventArgs e)
    {
        if (_codeTransfer != null) { _codeTransfer.Cancel(); return; }
        if (_startingApp) { FooterMessage.Text = "正在启动其他应用，请稍后再点。"; return; }
        var code = ClaudeAppsManager.DetectClaudeCodeCli();
        if (!code.Installed)
        {
            if (MessageBox.Show(this, "此账户尚未检测到独立的 Claude Code。要通过专用线路下载官方命令行版，核对签名后在共享文件夹启动吗？\n\n只保存到当前账户，不需要管理员权限。",
                "下载 Claude Code", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            using var transfer = CancellationTokenSource.CreateLinkedTokenSource(_monitorLifetime.Token);
            _codeTransfer = transfer;
            transfer.CancelAfter(TimeSpan.FromMinutes(30));
            try
            {
                var check = await AuthorizeLaunchLiveAsync(LaunchPurpose.BusinessWork);
                if (!check.Allowed || !BrowserReady()) throw new InvalidDataException(check.Allowed ? "请等待浏览器检查通过。" : check.Message);
                CodeSubtitle.Text = "准备下载 · 点此取消";
                var progress = new Progress<TransferStatus>(p =>
                {
                    if (_codeTransfer != transfer || transfer.IsCancellationRequested) return;
                    CodeSubtitle.Text = p.Checking ? "校验中…" : $"{p.Percent:F0}% · 点此取消";
                    FooterMessage.Text = p.Checking ? "正在核对官网文件和签名…" : p.Summary;
                });
                await CodeInstaller.DownloadAsync(check.Port, progress, transfer.Token);
                transfer.Token.ThrowIfCancellationRequested();
                code = ClaudeAppsManager.DetectClaudeCodeCli();
            }
            catch (OperationCanceledException) { FooterMessage.Text = "已停止下载 Claude Code，可点击重试。"; return; }
            catch (Exception ex)
            {
                if (!_monitorLifetime.IsCancellationRequested) MessageBox.Show(this, ex is InvalidDataException ? ex.Message :
                    $"无法下载或保存 Claude Code，请检查专用线路和磁盘空间。（0x{ex.HResult:X8}）", "Claude Code");
                return;
            }
            finally
            {
                _codeTransfer = null;
                DisplayCode(ClaudeAppsManager.DetectClaudeCodeCli());
            }
        }
        if (_monitorLifetime.IsCancellationRequested) return;
        if (code.ExecutablePath is not { } path) { FooterMessage.Text = "未找到 Claude Code，请重新点击下载。"; return; }
        if (path.Equals(CodeInstaller.LocalPath, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                _startingApp = true;
                FooterMessage.Text = "正在核对 Claude Code 签名…";
                await Task.Run(() => CodeInstaller.Verify(path), _monitorLifetime.Token);
                if (_monitorLifetime.IsCancellationRequested) return;
            }
            catch (Exception)
            {
                if (!_monitorLifetime.IsCancellationRequested) MessageBox.Show(this, "无法确认当前账户的 Claude Code 签名，已停止启动。请检查该文件：" + path, "Claude Code");
                return;
            }
            finally { _startingApp = false; }
        }
        await LaunchAppAsync("Claude Code", port => ClaudeAppsManager.BuildControlledTerminalStartInfo(port, SharedDirTextBox.Text.Trim(), path));
    }

    private bool _startingApp;
    private async Task LaunchAppAsync(string name, Func<ushort, ProcessStartInfo>? build)
    {
        if (_startingApp) { FooterMessage.Text = "正在启动其他应用，请稍后再点。"; return; }
        _startingApp = true;
        var phase = "Authorization";
        try
        {
            var (allowed, port, reason) = await AuthorizeLaunchLiveAsync(LaunchPurpose.BusinessWork);
            if (!allowed) { MessageBox.Show(this, reason, "暂时无法启动"); return; }
            if (!BrowserReady()) { ShowBrowserCheck_Click(this, new RoutedEventArgs()); return; }
            if (build == null)
            {
                if (!IsWorkDesktop || !Bound) return;
                var desktop = ClaudeAppsManager.DetectClaudeDesktop();
                DisplayDesktop(desktop);
                if (desktop.DirectReady)
                {
                    if (DesktopPackage.DirectState().Running)
                    {
                        MessageBox.Show(this, "本账户的 Claude 已在运行。若从开始菜单打开或刚切换过线路，请在系统托盘右键 Claude → 退出，再从 Zone 打开。关闭窗口可能仍会留在后台。", "Claude Desktop");
                        return;
                    }
                    phase = "Proxy";
                    var ready = await AuthorizeLaunchLiveAsync(LaunchPurpose.BusinessWork, prepareDesktop: true);
                    if (!ready.Allowed || ready.Port != port || !BrowserReady())
                        throw new InvalidDataException(ready.Allowed ? "线路已变化，请重新检查。" : ready.Message);
                    phase = "Activating";
                    DesktopDiagnostic(phase, 0, launch: true);
                    DesktopPackage.ActivateDirect(port);
                    phase = "WaitingForWindow";
                    DesktopDiagnostic(phase, 0, launch: true);
                    DesktopSubtitle.Text = "等待窗口…";
                    var visible = await DesktopPackage.WaitForWindowAsync(_monitorLifetime.Token);
                    DisplayDesktop(desktop);
                    var background = !visible && DesktopPackage.DirectState().Running;
                    DesktopDiagnostic(visible ? "Window" : background ? "Background" : "Exited", 0, launch: true);
                    if (!visible)
                    {
                        MessageBox.Show(this, background ? "Claude 已在后台运行，暂未看到窗口。请查看系统托盘。" :
                            "Windows 已接收启动请求，但 Claude 随后退出。请反馈“启动后退出”，无需重新安装。", "Claude Desktop");
                        return;
                    }
                    FooterMessage.Text = "已看到 Claude 窗口。请在「网络与验证」查看实际连接。";
                    ClearTraffic();
                    _ = RefreshMonitorAsync(true);
                    return;
                }
                _ = PrepareDesktopAsync(port);
                return;
            }
            using var process = Process.Start(build(port)) ?? throw new IOException();
            FooterMessage.Text = $"已请求启动 {name}，请在「网络与验证」查看实际连接。";
        }
        catch (Exception ex)
        {
            if (build == null) DesktopDiagnostic(phase, ex.HResult, launch: true);
            if (!_monitorLifetime.IsCancellationRequested) MessageBox.Show(this, ex switch
            {
                InvalidDataException e => e.Message,
                System.Runtime.InteropServices.COMException e => $"Windows 无法打开 Claude。（0x{e.HResult:X8}）",
                DirectoryNotFoundException => "找不到共享文件夹，请检查账户与共享设置。",
                FileNotFoundException => $"未找到可启动的 {name}，请检查安装。",
                _ => $"{name} 启动失败，请检查线路和应用状态后重试。"
            }, "暂时无法启动");
        }
        finally { _startingApp = false; }
    }

    private void OpenSharedFolder_Click(object sender, RoutedEventArgs e)
    {
        var dir = SharedDirTextBox.Text.Trim();
        if (!Directory.Exists(dir))
        {
            MessageBox.Show($"共享目录尚不存在：{dir}", "打开共享文件夹", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        try { Process.Start(new ProcessStartInfo("explorer.exe") { UseShellExecute = true, ArgumentList = { dir } })?.Dispose(); }
        catch (Exception) { MessageBox.Show(this, "共享文件夹无法打开，请检查访问权限。", "共享文件夹"); }
    }

    // ==================== Page 4: Media Privacy Cleaner (CZ-31..CZ-34, CZ-40) ====================

    private void Window_Drop(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop) && e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
        {
            if (!SelectMediaBtn.IsEnabled) return;
            OpenSettings(PrivacyTab);
            ScanMediaFiles(files);
        }
    }

    private void SelectMediaFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择要扫描隐私元数据的图片或视频（支持多选）",
            Multiselect = true,
            Filter = "媒体文件|*.jpg;*.jpeg;*.png;*.webp;*.heic;*.tif;*.tiff;*.mp4;*.mov;*.mkv;*.avi|所有文件|*.*"
        };
        if (dlg.ShowDialog() == true && dlg.FileNames.Length > 0)
            ScanMediaFiles(dlg.FileNames);
    }

    internal static ImageCleanOptions SuggestCleanup(IEnumerable<ImageScanReport> images)
    {
        bool exif = false, orientation = false, xmp = false, iptc = false, comments = false, png = false;
        foreach (var image in images)
        {
            if (!image.IsStructurallyValid || image.UnverifiedAreas is { Length: > 0 })
                return ImageCleanOptions.Default;
            orientation |= image.OrientationValue is >= 2 and <= 8;
            exif |= image.HasOrientationTag;
            foreach (var finding in image.Findings)
            {
                switch (finding.Category)
                {
                    case "XMP" or "WebP XMP": xmp = true; break;
                    case "IPTC": iptc = true; break;
                    case "PNG Metadata": png = true; break;
                    case "Comment":
                        comments = true;
                        exif |= finding.TagOrChunk.StartsWith("EXIF/", StringComparison.OrdinalIgnoreCase);
                        break;
                    default: exif = true; break;
                }
            }
        }
        return new(exif, orientation, xmp, iptc, comments, png);
    }

    private bool _hasImages;
    private void SetMediaBusy(bool busy)
    {
        SelectMediaBtn.IsEnabled = !busy;
        CleanMediaBtn.IsEnabled = !busy && _selectedMediaFiles.Count > 0;
        PictureOptions.IsEnabled = !busy && _hasImages;
        OptDeliverToSharedCheck.IsEnabled = CleanMediaBtn.IsEnabled;
    }

    private async void ScanMediaFiles(string[] paths)
    {
        if (!SelectMediaBtn.IsEnabled) return;
        SetMediaBusy(true);
        OptDeliverToSharedCheck.IsChecked = false;
        _selectedMediaFiles = paths.Where(File.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        MediaSelectedFileText.Text = _selectedMediaFiles.Count == 1 ? Path.GetFileName(_selectedMediaFiles[0]) : $"已选 {_selectedMediaFiles.Count} 个文件";
        MediaFindingsList.Items.Clear();
        MediaCleanOutputText.Text = "正在检查文件…";
        Page4.ScrollToTop();
        var lines = new List<string>();
        var images = new List<ImageScanReport>();
        var checkedFiles = new List<string>();
        _hasImages = false;
        try
        {
            var files = _selectedMediaFiles.ToArray();
            await Task.Run(() =>
            {
                foreach (var file in files)
                {
                    if (_monitorLifetime.IsCancellationRequested) return;
                    var name = Path.GetFileName(file);
                    try
                    {
                        if (Path.GetExtension(file).ToLowerInvariant() is ".mp4" or ".mov" or ".mkv" or ".avi")
                        {
                            var video = VideoPrivacyCleaner.Scan(file);
                            if (video.ProbeSucceeded) checkedFiles.Add(file);
                            lines.Add($"{name} · {(video.ProbeSucceeded ? "视频" : "检测失败")} · {video.Advisory}");
                            foreach (var kv in video.ContainerTags) lines.Add($"  {kv.Key}：{kv.Value}");
                            foreach (var st in video.Streams.Where(s => s.IsPrivateDataTrack || s.IsAttachedPic))
                                lines.Add($"  {(st.IsAttachedPic ? "附加封面" : "私有数据轨")} #{st.Index}：{st.CodecType}/{st.CodecName}");
                            continue;
                        }
                        var image = ImagePrivacyCleaner.Scan(file);
                        if (image.SupportedForLosslessClean && image.IsStructurallyValid)
                        {
                            images.Add(image);
                            checkedFiles.Add(file);
                        }
                        else if (image.Format is "HEIC" or "TIFF" && Path.GetExtension(file).ToLowerInvariant() is ".heic" or ".tif" or ".tiff") checkedFiles.Add(file);
                        lines.Add($"{name} · {image.Format} · 检出 {image.Findings.Length} 项" +
                            (image.IsStructurallyValid && image.SupportedForLosslessClean ? "" : " · " + image.Advisory));
                        if (image.UnverifiedAreas is { Length: > 0 }) lines.Add("  未能确认：" + string.Join("；", image.UnverifiedAreas));
                        foreach (var f in image.Findings) lines.Add($"  {f.Preview}");
                    }
                    catch (Exception ex) { lines.Add($"{name} · 无法检查：{Redaction.SafeError(ex)}"); }
                }
            });
            if (_monitorLifetime.IsCancellationRequested) return;
            _selectedMediaFiles = checkedFiles;
            _hasImages = images.Count > 0;
            var opts = SuggestCleanup(images);
            OptStripExifCheck.IsChecked = opts.StripExifPrivacyTags;
            OptPreserveOrientCheck.IsChecked = opts.PreserveOrientationTag;
            OptStripXmpCheck.IsChecked = opts.StripXmp;
            OptStripIptcCheck.IsChecked = opts.StripIptc;
            OptStripCommentsCheck.IsChecked = opts.StripComments;
            OptStripPngTextCheck.IsChecked = opts.StripPngTextTime;
            foreach (var line in lines) MediaFindingsList.Items.Add(line);
            MediaCleanOutputText.Text = files.Length == 0 ? "请选择文件，暂不支持直接拖入文件夹。" :
                (files.Length == checkedFiles.Count ? "" : $"跳过 {files.Length - checkedFiles.Count} 个无法检查或不支持的文件。") +
                "只清理文件附带的信息。画面、声音和字幕里的隐私需要自行检查。";
        }
        catch (Exception ex) { _selectedMediaFiles.Clear(); MediaCleanOutputText.Text = Redaction.SafeError(ex); }
        finally { SetMediaBusy(false); }
    }

    private async void CleanSelectedMedia_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedMediaFiles.Count == 0)
        {
            MessageBox.Show("请先选择或拖入图片/视频文件。", "隐私清理", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var imgOpts = new ImageCleanOptions(
            StripExifPrivacyTags: OptStripExifCheck.IsChecked == true,
            PreserveOrientationTag: OptPreserveOrientCheck.IsChecked == true,
            StripXmp: OptStripXmpCheck.IsChecked == true,
            StripIptc: OptStripIptcCheck.IsChecked == true,
            StripComments: OptStripCommentsCheck.IsChecked == true,
            StripPngTextTime: OptStripPngTextCheck.IsChecked == true);
        var deliverShared = OptDeliverToSharedCheck.IsChecked == true;
        var sharedDir = SharedDirTextBox.Text.Trim();
        var files = _selectedMediaFiles.ToArray();
        static bool NeedsConversion(string path) => Path.GetExtension(path).ToLowerInvariant() is ".heic" or ".tif" or ".tiff";
        var convert = files.Any(NeedsConversion) && MessageBox.Show(
            "HEIC/TIFF 仅支持单帧另存 PNG，清除全部附加元数据，保留可验证的像素和 ICC。文件可能变大，不支持多页或动态内容。请手动核对显示方向，转换副本不会自动投递。选择否将跳过这类文件。",
            "是否另存为 PNG？", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;

        _mediaCleanCts = CancellationTokenSource.CreateLinkedTokenSource(_monitorLifetime.Token);
        var ct = _mediaCleanCts.Token;

        SetMediaBusy(true);
        CancelMediaBtn.IsEnabled = true;
        MediaCleanOutputText.Text = "正在生成副本并检查清理结果…";

        try
        {
            var results = await Task.Run(() =>
            {
                var lines = new List<string>();
                foreach (var file in files)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var outDir = Path.Combine(Path.GetDirectoryName(file) ?? _appDataDir, "ClaudeZone_PrivacyCleaned");
                        var ext = Path.GetExtension(file).ToLowerInvariant();
                        string? cleanCopy = null;

                        if (ext is ".mp4" or ".mov" or ".mkv" or ".avi")
                        {
                            var rep = VideoPrivacyCleaner.CleanToNewCopy(file, outDir, cancellationToken: ct);
                            lines.Add($"{(rep.Success ? "✅" : "🔴")} {Path.GetFileName(file)}: {rep.Summary}");
                            if (rep.Success) cleanCopy = rep.OutputCopyPath;
                        }
                        else
                        {
                            if (NeedsConversion(file) && !convert) { lines.Add($"已跳过 {Path.GetFileName(file)}"); continue; }
                            var rep = NeedsConversion(file) ? WicEvidence.ExportPng(file, outDir, ct)
                                : ImagePrivacyCleaner.CleanToNewCopy(file, outDir, imgOpts, WicEvidence.Verify, ct);
                            lines.Add($"{(rep.Success ? "✅" : "🔴")} {Path.GetFileName(file)}: {rep.Summary} {(rep.OutputCopyPath is not null ? $"[{rep.OutputCopyPath}]" : "")}");
                            if (rep.Success) cleanCopy = rep.OutputCopyPath;
                        }

                        if (NeedsConversion(file)) continue;
                        if (deliverShared && cleanCopy is not null && !Directory.Exists(sharedDir))
                            lines.Add("   ↪ 未投递：共享目录不可用。已保留本地清理副本。");
                        if (deliverShared && cleanCopy is not null && Directory.Exists(sharedDir))
                        {
                            SharedFolderIsolator.AssertNoReparsePointInPath(sharedDir, sharedDir);
                            var target = Path.Combine(sharedDir, Path.GetFileName(cleanCopy));
                            if (File.Exists(target))
                            {
                                lines.Add($"   ↪ 共享目录已有同名文件，已跳过投递：{target}");
                                continue;
                            }
                            File.Copy(cleanCopy, target, overwrite: false);
                            lines.Add($"   ↪ 已安全投递至共享目录：{target}");
                        }
                    }
                    catch (OperationCanceledException) { throw; }
                    catch (Exception ex)
                    {
                        lines.Add($"{Path.GetFileName(file)} · 未完成：{Redaction.SafeError(ex)}");
                    }
                }
                return lines;
            }, ct);

            MediaCleanOutputText.Text = string.Join("\n", results) + "\n" + ImagePrivacyCleaner.VisualDisclaimer;
        }
        catch (OperationCanceledException)
        {
            MediaCleanOutputText.Text = "⛔ 已取消。原文件已保留。";
        }
        catch (Exception ex)
        {
            MediaCleanOutputText.Text = $"清理失败：{Redaction.SafeError(ex)}";
        }
        finally
        {
            _mediaCleanCts.Dispose();
            _mediaCleanCts = null;
            SetMediaBusy(false);
            CancelMediaBtn.IsEnabled = false;
        }
    }

    private void CancelMediaClean_Click(object sender, RoutedEventArgs e) => _mediaCleanCts?.Cancel();

    // ==================== Settings: Multi-Profile CRUD, Diagnostics & Uninstall (CZ-35) ====================

    private List<SavedWorkspaceProfile> _displayedProfiles = [];

    private void RefreshSavedProfilesList()
    {
        _displayedProfiles = _profileMgr.LoadProfiles().ToList();
        SavedProfilesList.ItemsSource = _displayedProfiles
            .Select(p => $"{p.ProfileId}  ·  {p.DisplayName}  ·  {p.WorkUsername}")
            .ToList();
    }

    private void TryProfileAction(Action action)
    {
        try { action(); }
        catch (Exception ex)
        {
            DiagOutputText.Text = ex is JsonException or InvalidDataException
                ? "档案格式不正确或内容不完整，请检查文件。" : "档案操作未完成，请检查文件位置及读写权限。";
        }
    }

    private void SaveProfile_Click(object sender, RoutedEventArgs e) => TryProfileAction(() =>
    {
        var id = string.IsNullOrWhiteSpace(ProfileNameBox.Text) ? $"profile-{DateTime.Now:yyyyMMddHHmmss}" : ProfileNameBox.Text.Trim();
        var tpl = TemplateCombo.SelectedItem as RegionEnvironmentTemplate ?? LocaleTemplateCatalog.BuiltInTemplates[0];
        var profile = new SavedWorkspaceProfile(
            ProfileId: id,
            DisplayName: $"工作区 · {tpl.City}",
            Mode: _selectedMode,
            TemplateId: tpl.TemplateId,
            WorkUsername: WorkUserTextBox.Text.Trim(),
            SharedFolderPath: SharedDirTextBox.Text.Trim(),
            FirstHopRedacted: Redaction.SanitizeText(FirstHopBox.Text.Trim()),
            FinalHopRedacted: Redaction.SanitizeText(FinalHopBox.Text.Trim()),
            ExpectedExitIPv4: ExpectedExitBox.Text.Trim(),
            SecretVaultId: _activeLoadedSecretId,
            UpdatedUtc: DateTimeOffset.UtcNow);
        _profileMgr.SaveProfile(profile);
        RefreshSavedProfilesList();
        DiagOutputText.Text = $"已保存「{id}」。档案不含明文密码。";
    });

    private void LoadProfile_Click(object sender, RoutedEventArgs e) => TryProfileAction(() =>
    {
        var idx = SavedProfilesList.SelectedIndex;
        var all = _displayedProfiles;
        if (idx < 0 || idx >= all.Count) { DiagOutputText.Text = "请先选择一个档案。"; return; }
        var p = all[idx];
        ProfileNameBox.Text = p.ProfileId;
        WorkUserTextBox.Text = string.IsNullOrWhiteSpace(p.WorkUsername) ? DefaultUser : p.WorkUsername;
        SharedDirTextBox.Text = string.IsNullOrWhiteSpace(p.SharedFolderPath) ? DefaultShared : p.SharedFolderPath;
        ResetImportedNodes();
        FirstHopBox.Text = p.FirstHopRedacted ?? "";
        FinalHopBox.Text = p.FinalHopRedacted ?? "";
        ExpectedExitBox.Text = p.ExpectedExitIPv4 ?? "";
        _activeLoadedSecretId = p.SecretVaultId;
        if (FirstHopBox.Text.Length > 0) ShowSavedNode();
        _selectedMode = p.Mode;
        foreach (ComboBoxItem item in ModeCombo.Items)
        {
            if (string.Equals(item.Tag?.ToString(), p.Mode.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                ModeCombo.SelectedItem = item;
                break;
            }
        }
        var tpl = LocaleTemplateCatalog.FindById(p.TemplateId);
        if (tpl is not null) TemplateCombo.SelectedItem = tpl;
        UpdateModeDescription();
        ReviewSetup();
        RebuildEnvironmentPreview(restoreDaily: false);
        DiagOutputText.Text = $"已载入「{p.ProfileId}」。请核对设置，尚未应用。";
    });

    private void DeleteProfile_Click(object sender, RoutedEventArgs e) => TryProfileAction(() =>
    {
        var idx = SavedProfilesList.SelectedIndex;
        var all = _displayedProfiles;
        if (idx < 0 || idx >= all.Count) { DiagOutputText.Text = "请先选择一个档案。"; return; }
        if (MessageBox.Show($"删除档案「{all[idx].ProfileId}」？", "删除档案", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        _profileMgr.DeleteProfile(all[idx].ProfileId);
        RefreshSavedProfilesList();
        DiagOutputText.Text = $"已删除配置档案 '{all[idx].ProfileId}'。";
    });

    private void ExportProfiles_Click(object sender, RoutedEventArgs e) => TryProfileAction(() =>
    {
        var dlg = new SaveFileDialog { Title = "导出脱敏配置档案备份", FileName = "ClaudeZone-Profiles-Redacted.json", Filter = "JSON|*.json" };
        if (dlg.ShowDialog() != true) return;
        var outPath = _profileMgr.ExportProfilesRedacted(dlg.FileName);
        DiagOutputText.Text = $"✅ 已导出脱敏配置备份：{outPath}";
    });

    private void ImportProfiles_Click(object sender, RoutedEventArgs e) => TryProfileAction(() =>
    {
        var dlg = new OpenFileDialog { Title = "导入配置档案备份", Filter = "JSON|*.json" };
        if (dlg.ShowDialog() != true) return;
        var n = _profileMgr.ImportProfiles(dlg.FileName);
        RefreshSavedProfilesList();
        DiagOutputText.Text = $"✅ 已导入 {n} 个配置档案。";
    });

    private void ExportDiagZip_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog
        {
            Title = "导出 Claude Zone 脱敏诊断包",
            FileName = $"ClaudeZone-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.zip",
            Filter = "ZIP 压缩包|*.zip"
        };
        if (dlg.ShowDialog() != true) return;
        try
        {
            var path = ProfileAndDiagnosticManager.ExportSanitizedDiagnosticZip(
                dlg.FileName,
                rawAuditLogText: $"Exported from {BuildInfo.Banner("Desktop")}\nLastStatus={FooterMessage.Text}",
                profiles: _profileMgr.LoadProfiles(),
                evidenceSnapshot: _evidenceStore.CaptureUnifiedSnapshot(DateTimeOffset.UtcNow));
            DiagOutputText.Text = $"✅ 已导出脱敏诊断包：{path}（已强制剥离凭据、Cookie、Token、SID 与个人路径）。";
        }
        catch (Exception ex)
        {
            DiagOutputText.Text = $"导出失败：{Redaction.SafeError(ex)}";
        }
    }

    private void PreviewUninstall_Click(object sender, RoutedEventArgs e) => PrepareRemoval(false);
    private void ExecuteUninstall_Click(object sender, RoutedEventArgs e) => PrepareRemoval(true);

    private void PrepareRemoval(bool confirm)
    {
        try
        {
            if (UninstallRestoreEnvCheck.IsChecked == true)
            {
                UninstallOutputText.Text = "请先在环境页核对并完成日常环境恢复，再取消此选项生成清理命令。";
                if (confirm)
                {
                    ShowPage(3);
                    RebuildEnvironmentPreview(restoreDaily: true);
                }
                return;
            }
            if (UninstallRemoveWfpCheck.IsChecked != true)
            {
                UninstallOutputText.Text = "保留保护时不生成清理命令。如需删除账户或共享目录，请先核对解除保护选项。";
                return;
            }
            var store = new WorkspaceManifestStore();
            var path = store.GetManifestPath(WorkspaceIdTextBox.Text.Trim());
            var manifest = store.LoadAndVerify(path);
            var deleteUser = UninstallDeleteAccountCheck.IsChecked == true;
            var deleteFiles = UninstallDeleteFilesCheck.IsChecked == true;
            if (deleteFiles && !manifest.SharedFolderCreatedByClaudeZone)
            {
                UninstallOutputText.Text = "清单显示此目录在建区前就已存在，不能删除。请取消删除资料选项。";
                return;
            }
            var preview = $"工作区：{manifest.WorkspaceId}\n账户：{manifest.WorkUsername}（{(deleteUser ? "删除" : "保留并解除保护，恢复普通联网")}）\n" +
                $"共享目录：{manifest.SharedFolderPath}（{(deleteFiles ? "删除目录及内容" : "保留文件")}）\n移除本工作区的规则及隔离权限。此命令不恢复系统环境。";
            UninstallOutputText.Text = preview;
            if (!confirm || MessageBox.Show(preview + "\n\n确认生成命令？执行前 CLI 会再次核对清单。",
                "核对清理范围", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            var cli = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "ClaudeZone.Cli.exe"));
            if (!File.Exists(cli)) throw new FileNotFoundException("未找到同包 CLI。");
            var cmd = $"& '{cli.Replace("'", "''")}' cleanup-all --manifest '{path.Replace("'", "''")}' --account-action {(deleteUser ? "delete" : "unprotect")}" +
                (deleteFiles ? " --delete-shared-dir" : "");
            Clipboard.SetText(cmd);
            UninstallOutputText.Text = $"已复制 PowerShell 命令，尚未执行。请在管理员终端核对后运行：\n{cmd}";
        }
        catch (Exception ex) { UninstallOutputText.Text = $"无法核实清理目标，已停止：{Redaction.SafeError(ex)}"; }
    }
}
