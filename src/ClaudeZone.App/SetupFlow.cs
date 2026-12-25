using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.SystemCheck;
using Microsoft.Win32;

namespace ClaudeZone.App;

public partial class MainWindow
{
    internal const string DefaultWorkspace = "WindowsUser", DefaultUser = "ClaudeUser";
    private static string DefaultShared => Path.Combine(Directory.Exists(@"D:\") ? @"D:\" : Path.GetPathRoot(System.Environment.SystemDirectory)!, "ClaudeZoneShared");
    private sealed record SetupChoice(string Workspace, string User, string Folder, WorkspaceMode Mode);
    private string SetupPath => Path.Combine(_appDataDir, "workspace-choice.json");
    private readonly DispatcherTimer _setupTimer = new() { Interval = TimeSpan.FromMilliseconds(400) };
    private bool _deploying, _setupLoaded, _configureRequested;
    private static bool Elevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
    private bool Bound => _lastServiceStatus is { WorkspaceBound: true } status &&
        string.Equals(status.WorkspaceId, WorkspaceIdTextBox.Text.Trim(), StringComparison.OrdinalIgnoreCase);
    private bool NeedsSetup => !Bound && _selectedMode != WorkspaceMode.SingleAccountSoft;
    private SetupChoice CurrentChoice() => new(WorkspaceIdTextBox.Text.Trim(), WorkUserTextBox.Text.Trim(), SharedDirTextBox.Text.Trim(), _selectedMode);

    private void RestoreSetup()
    {
        WorkspaceIdTextBox.Text = DefaultWorkspace;
        WorkUserTextBox.Text = DefaultUser;
        SharedDirTextBox.Text = DefaultShared;
        try
        {
            if (File.Exists(SetupPath) && JsonSerializer.Deserialize<SetupChoice>(File.ReadAllText(SetupPath)) is { } saved)
            {
                WorkspaceManifestStore.ValidateId(saved.Workspace);
                WindowsAccountManager.ValidateAccountName(saved.User);
                if (Path.IsPathFullyQualified(saved.Folder) && !saved.Folder.StartsWith(@"\\"))
                {
                    WorkspaceIdTextBox.Text = saved.Workspace;
                    WorkUserTextBox.Text = saved.User;
                    SharedDirTextBox.Text = saved.Folder;
                    if (saved.Mode == WorkspaceMode.DualAccountStandard) ModeCombo.SelectedIndex = 1;
                }
            }
        }
        catch (Exception error) { Debug.WriteLine(error.GetType().Name); }
        if (System.Environment.GetCommandLineArgs() is [_, "--configure", var sid, var ws, var user, var folder, var restrictions, var mode, _, _] && IsSetupOwner(sid))
        {
            WorkspaceIdTextBox.Text = ws;
            WorkUserTextBox.Text = user;
            SharedDirTextBox.Text = folder;
            IsolatePathsTextBox.Text = restrictions;
            ModeCombo.SelectedIndex = mode == nameof(WorkspaceMode.DualAccountStandard) ? 1 : 0;
            _resumeHandoff = restrictions == ResumeMarker;
            if (_resumeHandoff) IsolatePathsTextBox.Clear();
            _configureRequested = true;
            Page1.IsEnabled = false;
            ShowPage(1);
        }
        _setupTimer.Tick += (_, _) => { _setupTimer.Stop(); ReviewSetup(); };
        Closed += (_, _) => _setupTimer.Stop();
        Closing += (_, e) =>
        {
            if (_deploying && _passwordEntry == null) e.Cancel = true;
        };
        _setupLoaded = true;
        ReviewSetup();
    }

    private async Task DiscoverWorkAccountAsync()
    {
        // A new Windows profile has no setup file. Only the bound standard user may
        // adopt the running service's workspace and shared folder on first launch.
        if (Elevated() || _configureRequested || _deploying || Bound || _selectedMode == WorkspaceMode.SingleAccountSoft) return;
        var before = CurrentChoice();
        try
        {
            using var user = WindowsIdentity.GetCurrent();
            var response = await PolicyPipeClient.GetStatusAsync(timeoutMs: 1200, ct: _monitorLifetime.Token);
            if (!IsLoaded || before != CurrentChoice() || response.Snapshot is not
                { WorkspaceBound: true, CallerElevated: false, WorkspaceId: { Length: > 0 } id, SharedFolderPath: { Length: > 0 } folder } snap ||
                snap.AuthorizedWorkSid != user.User?.Value || snap.AuthorizedWorkSessionId != snap.CallerSessionId || !Path.IsPathFullyQualified(folder)) return;
            WorkspaceManifestStore.ValidateId(id);
            if (WorkspaceIdTextBox.Text != id) WorkspaceIdTextBox.Text = id;
            WorkUserTextBox.Text = System.Environment.UserName;
            SharedDirTextBox.Text = folder;
            _knownWorkDesktop = true;
            if (!File.Exists(SetupPath) || before != CurrentChoice()) SaveJson(SetupPath, CurrentChoice());
        }
        catch (Exception e) { Debug.WriteLine(e.GetType().Name); }
    }

    private void HomeNext_Click(object sender, RoutedEventArgs e)
    {
        if (_knownWorkDesktop && (!Bound || !_serviceRouteLeaseActive || NeedsServiceUpdate)) { SwitchWindowsUser_Click(sender, e); return; }
        if (NeedsSetup) { ShowPage(1); Page1.ScrollToTop(); ReviewSetup(); }
        else if (!_serviceRouteLeaseActive) { ShowPage(2); Page2.ScrollToTop(); }
        else if (sender == GateNext && !EvaluateGate(ClaudeZone.Core.Apps.LaunchPurpose.BusinessWork).BlockingReasons.Contains("需重新登录")) JumpToVerify_Click(sender, e);
        else GoApplyDedicatedPreview_Click(sender, e);
    }

    private void ChooseShared_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFolderDialog { Title = "选择一个空的共享文件夹" };
        if (picker.ShowDialog(this) == true) SharedDirTextBox.Text = picker.FolderName;
    }

    private void SetupInput_Changed(object sender, TextChangedEventArgs e)
    {
        if (!_setupLoaded || _deploying) return;
        if (sender == WorkUserTextBox && _liveEnv != null) RebuildEnvironmentPreview(_currentPreviewPlan?.IsRestoreToDaily == true);
        if (sender == WorkspaceIdTextBox)
        {
            ++_statusSequence;
            ApplySnapshot(null, false);
            UpdateLaunchGateControls();
        }
        DeployButton.IsEnabled = false;
        SetupStatus.Text = "正在检查设置…";
        SharedAclAuditNote.Text = "";
        _setupTimer.Stop(); _setupTimer.Start();
    }

    internal static string[] ValidateFolders(string shared, string restricted)
    {
        static string Local(string path)
        {
            if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") || path.StartsWith("//") || path.Contains('"'))
                throw new ArgumentException("请选择本机磁盘上的完整路径。");
            var full = Path.GetFullPath(path);
            if (!Directory.Exists(Path.GetPathRoot(full)) || File.Exists(full)) throw new ArgumentException("请选择可用的本地文件夹。");
            return full;
        }
        var folder = Local(shared);
        var blocked = restricted.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(Local).ToArray();
        SharedFolderIsolator.ValidateCandidateSharedFolderPath(folder, blocked);
        foreach (var path in blocked) SharedFolderIsolator.ValidateIsolationTargetPath(path, folder);
        return blocked;
    }

    private enum SetupStep { Blocked, Create, Connect, Network }
    private SetupStep ReviewSetup()
    {
        if (_deploying) return SetupStep.Blocked;
        _setupTimer.Stop();
        var c = CurrentChoice();
        var single = c.Mode == WorkspaceMode.SingleAccountSoft;
        IsolatePathsTextBox.IsReadOnly = single || Bound;
        NameOptions.Visibility = single ? Visibility.Collapsed : Visibility.Visible;
        SharedActions.Visibility = Path.IsPathFullyQualified(c.Folder) && !c.Folder.StartsWith(@"\\") && !c.Folder.StartsWith("//") && Directory.Exists(c.Folder) ? Visibility.Visible : Visibility.Collapsed;
        DeployButton.IsEnabled = true;
        SharedAclAuditNote.Text = "";
        DeployHint.Text = Elevated() ? "下一步，在这里为新账户设置登录密码。" : "Windows 授权后，在这里为新账户设置登录密码。";
        SetupSummary.Text = single ? "使用当前 Windows 账户" : $"专用账户 · {c.User}";
        if (single || Bound)
        {
            DeployButton.Content = "下一步：选择节点";
            SetupStatus.Text = single ? "不创建账户，不修改文件夹权限。" : "工作区服务已连接。";
            DeployHint.Text = single ? "可以先保存节点。连接受管线路需要已部署的工作区。" : "连接节点后，软件将自动检查网络。";
            return SetupStep.Network;
        }
        DeployButton.Content = "开始部署";
        try
        {
            WorkspaceManifestStore.ValidateId(c.Workspace);
            WindowsAccountManager.ValidateAccountName(c.User);
            if (_edition?.IsSingleLanguageLocked == true) throw new InvalidOperationException("当前 Windows 版本不支持创建独立环境。");
            if (c.User.StartsWith("--") || c.Workspace.StartsWith("--")) throw new ArgumentException("名称不能以两个短横线开头。");
            var account = WindowsAccountManager.InspectAccount(c.User);
            if (account.Exists)
            {
                SetupStatus.Text = "发现同名账户。可连接已部署的工作区，或展开下方设置更换名称。";
                DeployHint.Text = "连接时会验证原工作区记录，不接管其他账户。";
                DeployButton.Content = "连接已有工作区";
                return SetupStep.Connect;
            }
            if (File.Exists(new WorkspaceManifestStore().GetManifestPath(c.Workspace)))
                throw new InvalidOperationException("该工作区已有记录，请检查原账户或更换工作区名称。");
            ValidateFolders(c.Folder, IsolatePathsTextBox.Text);
            SetupStatus.Text = "账户名可用，共享文件夹已检查。";
            SharedAclAuditNote.Text = Directory.Exists(c.Folder) ? "文件夹为空，可以使用。" : "部署时会自动创建这个文件夹。";
            return SetupStep.Create;
        }
        catch (Exception error)
        {
            DeployButton.IsEnabled = false;
            SetupStatus.Text = Redaction.SafeError(error);
            DeployHint.Text = "修改后会自动重新检查。";
            return SetupStep.Blocked;
        }
    }

    internal static ProcessStartInfo ElevatedTool(string tool, params string[] args)
    {
        var folder = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
        var info = new ProcessStartInfo(Path.Combine(folder, tool)) { WorkingDirectory = folder, UseShellExecute = true, Verb = "runas" };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        return info;
    }

    private void EnsureSharedLaunchers()
    {
        if (!Elevated() || !Bound || NeedsServiceUpdate) return;
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
        foreach (var location in new[] { Environment.SpecialFolder.CommonDesktopDirectory, Environment.SpecialFolder.CommonPrograms })
        {
            try
            {
                WorkDesktop.WriteLauncher(Environment.GetFolderPath(location), root);
            }
            catch (Exception) { RouteValidationOutput.Text = "公共快捷方式未能更新，请从新版目录打开 Claude Zone。"; }
        }
    }

    private bool NeedsServiceUpdate => Bound && (_lastServiceStatus?.Version != BuildInfo.CandidateVersion || _lastServiceStatus.Commit != BuildInfo.CommitSha);

    private async Task<bool> UpdateIdleServiceAsync()
    {
        if (!NeedsServiceUpdate) return true;
        if (!Elevated() || _lastServiceStatus is not { CallerElevated: true, LiveRoute: { Active: false, GatewayRunning: false } } previous)
            throw new InvalidOperationException("请先停止现有线路，再用主账户授权更新工作区服务。");
        var service = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "ClaudeZone.Service.exe"));
        if (!File.Exists(service)) throw new IOException("未找到本版本的服务程序。");
        if (MessageBox.Show(this, "当前工作区还在使用旧版服务。切换到新版后再验证线路。现在切换吗？账户和共享文件夹会保留。", "更新工作区服务",
            MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return false;
        await QueryServiceStatusAsync();
        if (!Bound || _lastServiceStatus is not { LiveRoute: { Active: false, GatewayRunning: false } } current ||
            current.ServerProcessId != previous.ServerProcessId || current.AuthorizedWorkSid != previous.AuthorizedWorkSid)
            throw new InvalidOperationException("工作区状态已变化，请重新检查。");
        using var old = Process.GetProcessById(current.ServerProcessId);
        var stop = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(PolicyOperation.ShutdownService,
            WorkspaceId: current.WorkspaceId), timeoutMs: 6000, expectedServerPid: current.ServerProcessId);
        if (!stop.Ok) throw new IOException("旧服务尚未退出，请稍后再试。");
        await old.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));
        using var host = Process.Start(new ProcessStartInfo(service)
        {
            WorkingDirectory = Path.GetDirectoryName(service)!, UseShellExecute = false, CreateNoWindow = true,
            ArgumentList = { "--auto-work-session", "--workspace-id", current.WorkspaceId! }
        }) ?? throw new IOException("工作区服务未启动。");
        for (int i = 0; i < 10 && IsLoaded && !host.HasExited; i++)
        {
            await Task.Delay(350);
            await QueryServiceStatusAsync();
            if (Bound && !NeedsServiceUpdate && _lastServiceStatus?.AuthorizedWorkSid == current.AuthorizedWorkSid && _lastServiceStatus?.ServerProcessId == host.Id) { EnsureSharedLaunchers(); return true; }
        }
        throw new IOException("新版服务未连接，请在“账户与共享”重新连接已有工作区。");
    }

    private async void Deploy_Click(object sender, RoutedEventArgs e) => await DeployAsync(false);
    private async Task DeployAsync(bool resume)
    {
        if (_deploying) return;
        var step = ReviewSetup();
        if (step == SetupStep.Blocked || (resume && step == SetupStep.Create)) return;
        if (step == SetupStep.Network && !resume) { ShowPage(2); Page2.ScrollToTop(); return; }
        var c = CurrentChoice();
        var created = false;
        string? result = null;
        try
        {
            if (!Elevated())
            {
                using var caller = WindowsIdentity.GetCurrent();
                using var transfer = new SetupHandoff();
                var launch = ElevatedTool("ClaudeZone.Cli.exe", "desktop-configure", caller.User!.Value,
                    c.Workspace, c.User, c.Folder, resume ? ResumeMarker : IsolatePathsTextBox.Text.Trim(), c.Mode.ToString(), transfer.Id.ToString("N"), Placement());
                launch.WindowStyle = ProcessWindowStyle.Hidden;
                _deploying = true; Page1.IsEnabled = false;
                SetupStatus.Text = "正在请求 Windows 授权…";
                using var manager = Process.Start(launch) ?? throw new IOException("无法请求 Windows 授权。");
                SetupStatus.Text = "正在准备工作区…";
                if (!await transfer.TransferAsync(manager.WaitForExitAsync(), Hide, () => { Show(); Activate(); }, TimeSpan.FromSeconds(30)))
                    throw new InvalidOperationException(manager.HasExited && manager.ExitCode == 8 ? "请使用当前 Windows 账户授权。" : "未能进入部署，请检查程序目录后重试。");
                _deploying = false;
                Close();
                return;
            }
            var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
            var service = new ProcessStartInfo(Path.Combine(root, "ClaudeZone.Service.exe"))
            {
                WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = true,
                ArgumentList = { "--auto-work-session", "--workspace-id", c.Workspace }
            };
            if (!File.Exists(service.FileName)) throw new FileNotFoundException("请从完整安装目录打开软件，缺少工作区服务。");
            if (!resume && step == SetupStep.Connect && MessageBox.Show(this, $"连接已有工作区 {c.Workspace}，并启动工作区服务？", "连接工作区",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            if (step == SetupStep.Create)
            {
                var paths = ValidateFolders(c.Folder, IsolatePathsTextBox.Text);
                using var identity = WindowsIdentity.GetCurrent();
                var request = new WorkspaceProvisionRequest(c.Workspace, identity.Name,
                    identity.User?.Value ?? throw new InvalidOperationException("无法确认当前登录账户。"), c.User, c.Folder, paths, DesktopLauncherRoot: root);
                var restrictions = paths.Length == 0 ? "" : "\n禁止新账户访问：" + string.Join("、", paths);
                _deploying = true;
                var password = await RequestPasswordAsync($"新建 Windows 标准账户：{c.User}\n共享文件夹：{c.Folder}{restrictions}\n\n将设置文件夹和网络权限。新桌面保留 Claude Zone、此电脑和回收站，隐藏公共快捷方式。");
                if (password == null) { result = "已取消，未创建账户。"; return; }
                try
                {
                    if (!IsLoaded || CurrentChoice() != c || !IsSetupOwner(request.MainSid)) return;
                    Page1.IsEnabled = false;
                    SetupStatus.Text = "正在创建账户并设置文件夹权限，请稍候…";
                    await Task.Run(() =>
                    {
                        if (WindowsEditionChecker.InspectCurrentHost().IsSingleLanguageLocked)
                            throw new InvalidOperationException("当前 Windows 版本不支持创建独立环境。");
                        WorkspaceLifecycleOrchestrator.ProvisionTransactional(request, password, new WorkspaceManifestStore());
                    });
                    created = true;
                }
                finally { Array.Clear(password); }
                if (!IsLoaded || CurrentChoice() != c) return;
            }
            var manifest = new WorkspaceManifestStore().TryLoadByWorkspaceId(c.Workspace);
            using var owner = WindowsIdentity.GetCurrent();
            if (manifest is not { LifecycleState: WorkspaceLifecycleState.Active, AccountCreatedByClaudeZone: true } ||
                manifest.MainSid != owner.User?.Value || !string.Equals(c.User, manifest.WorkUsername, StringComparison.OrdinalIgnoreCase) ||
                manifest.WorkSid != WindowsAccountManager.InspectAccount(c.User).Sid)
                throw new InvalidOperationException("工作区与账户不匹配，请在自定义名称中核对原设置。");
            _deploying = true; Page1.IsEnabled = false;
            SetupStatus.Text = "正在连接工作区服务…";
            if (!Bound)
            {
                using var host = Process.Start(service) ?? throw new IOException("服务未启动。");
                for (int i = 0; i < 12 && !Bound && IsLoaded; ++i)
                {
                    await Task.Delay(350);
                    await QueryServiceStatusAsync();
                    if (host.HasExited) break;
                }
            }
            if (!Bound || _lastServiceStatus?.AuthorizedWorkSid != manifest.WorkSid) throw new InvalidOperationException("服务未连接。请确认工作区名称和原部署记录一致。");
            EnsureSharedLaunchers();
            if (_lastServiceStatus?.SharedFolderPath is { Length: > 0 } path) SharedDirTextBox.Text = path;
            Directory.CreateDirectory(_appDataDir);
            File.WriteAllText(SetupPath, JsonSerializer.Serialize(CurrentChoice()));
            await RefreshAllReadOnlyAsync();
            if (!resume && Bound && IsLoaded) { ShowPage(2); Page2.ScrollToTop(); }
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { result = "已取消 Windows 授权。"; }
        catch (Exception ex) { result = Redaction.SafeError(ex); }
        finally
        {
            _deploying = false; Page1.IsEnabled = true; UpdateNextSection();
            if (IsLoaded) ReviewSetup();
            if (result != null) SetupStatus.Text = (created ? "账户已创建。" : "") + result;
        }
    }
}
