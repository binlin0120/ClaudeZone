using System.Diagnostics;
using System.Net;
using System.Security.Principal;
using System.Text.Json;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.SystemCheck;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Core.Ipc;

public interface IGatewayProcessSession : IDisposable
{
    int ProcessId { get; }
    bool HasExited { get; }
    event EventHandler? Exited;
    Task WaitForStartupAsync(CancellationToken ct);
    Task WriteLineAsync(string line, CancellationToken ct);
    Task<string?> ReadLineAsync(int timeoutMs, CancellationToken ct);
    void KillImmediate();
}

public interface IGatewayLauncher
{
    IGatewayProcessSession Launch(string gatewayExePath);
}

public interface IWfpDynamicController : IDisposable
{
    bool HasActiveDynamicSession { get; }
    int BeginConfinementSession(SecurityIdentifier workSid, ushort gatewayLoopbackPort, string gatewayExePath, string[] bootstrapDnsIPv4s);
    int AuthorizePinnedFirstHops(string gatewayExePath, string[] approvedFirstHopIPv4s, ushort approvedFirstHopPort);
    ulong GrantWorkAccountBusinessAccess(SecurityIdentifier workSid, ushort[]? extraAllowedCallbackPorts = null);
    void RevokeDynamicGrants();
    WfpAuditSnapshot InspectWfpReadOnly();
}

public sealed class RealWfpDynamicController : IWfpDynamicController
{
    private readonly WfpPolicyEngine _engine = new();
    internal WfpPolicyEngine Filters => _engine;
    public bool HasActiveDynamicSession => _engine.HasActiveDynamicSession;
    public int BeginConfinementSession(SecurityIdentifier workSid, ushort gatewayLoopbackPort, string gatewayExePath, string[] bootstrapDnsIPv4s) =>
        _engine.BeginConfinementSession(workSid, gatewayLoopbackPort, gatewayExePath, bootstrapDnsIPv4s);
    public int AuthorizePinnedFirstHops(string gatewayExePath, string[] approvedFirstHopIPv4s, ushort approvedFirstHopPort) =>
        _engine.AuthorizePinnedFirstHops(gatewayExePath, approvedFirstHopIPv4s, approvedFirstHopPort);
    public ulong GrantWorkAccountBusinessAccess(SecurityIdentifier workSid, ushort[]? extraAllowedCallbackPorts = null) =>
        _engine.GrantWorkAccountBusinessAccess(workSid, extraAllowedCallbackPorts);
    public void RevokeDynamicGrants() => _engine.RevokeDynamicGrants();
    public WfpAuditSnapshot InspectWfpReadOnly() => WfpPolicyEngine.InspectClaudeZoneFilters();
    public void Dispose() => _engine.Dispose();
}

public sealed class GatewayStartupException(string message) : InvalidOperationException(message);

public sealed class RealRestrictedGatewaySession : IGatewayProcessSession
{
    private readonly RestrictedProcessHandle _handle;
    private readonly Timer _exitPollTimer;
    private int _exitedSignaled;

    public RealRestrictedGatewaySession(RestrictedProcessHandle handle)
    {
        _handle = handle;
        // Poll every 250ms to emit Exited event immediately on unexpected gateway crash (CZ-12)!
        _exitPollTimer = new Timer(_ =>
        {
            if (_handle.HasExited && Interlocked.Exchange(ref _exitedSignaled, 1) == 0)
            {
                try { Exited?.Invoke(this, EventArgs.Empty); } catch { }
            }
        }, null, 250, 250);
    }

    internal Microsoft.Win32.SafeHandles.SafeProcessHandle ProcessHandle => _handle.ProcessHandle;
    public int ProcessId => _handle.ProcessId;
    public bool HasExited => _handle.HasExited;
    public event EventHandler? Exited;

    public async Task WaitForStartupAsync(CancellationToken ct)
    {
        // Anonymous pipes use synchronous handles. Bound the wait independently of ReadLineAsync;
        // the caller terminates the owned process on timeout to release any outstanding pipe read.
        string? banner;
        try
        {
            banner = await _handle.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5), ct);
        }
        catch (TimeoutException) { throw new GatewayStartupException("网络组件启动超时，请重试。"); }
        catch (IOException) { banner = null; }
        if (banner == null)
        {
            var code = _handle.ExitCodeAfterWait(150);
            throw new GatewayStartupException(code is uint status
                ? $"网络组件启动失败（0x{status:X8}），请检查是否使用了完整的新版程序。"
                : "网络组件启动中断，请重试。");
        }
        if (banner != $"CZ/1 {BuildInfo.CandidateVersion} {BuildInfo.CommitSha}")
            throw new GatewayStartupException("网络组件版本不一致，请使用同一套新版程序。");
    }

    public async Task WriteLineAsync(string line, CancellationToken ct)
    {
        await _handle.StandardInput.WriteLineAsync(line.AsMemory(), ct);
        await _handle.StandardInput.FlushAsync(ct);
    }

    public async Task<string?> ReadLineAsync(int timeoutMs, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        return await _handle.StandardOutput.ReadLineAsync(cts.Token).AsTask().WaitAsync(cts.Token);
    }

    public void KillImmediate() => _handle.KillImmediate();

    public void Dispose()
    {
        _exitPollTimer.Dispose();
        _handle.Dispose();
    }
}

public sealed class RealRestrictedGatewayLauncher : IGatewayLauncher
{
    public IGatewayProcessSession Launch(string gatewayExePath) => Start(gatewayExePath, "--stdio-ready");
    public static RealRestrictedGatewaySession LaunchMeasurement(string gatewayExePath) =>
        Start(gatewayExePath, "--stdio-ready --measure-exit");

    private static RealRestrictedGatewaySession Start(string path, string args)
    {
        try { return new RealRestrictedGatewaySession(LowPrivilegeProcessLauncher.StartWithRestrictedToken(path, args)); }
        catch (FileNotFoundException) { throw new GatewayStartupException("缺少网络组件，请重新安装完整版本。"); }
        catch (System.ComponentModel.Win32Exception e)
        { throw new GatewayStartupException($"网络组件启动失败（Windows {e.NativeErrorCode}），请检查程序是否完整。"); }
    }
}

/// <summary>
/// Single-owner managed route &amp; evidence orchestrator shared by ClaudeZone.Service AND integration tests
/// (CZ-04, CZ-10, CZ-12, CZ-13, CZ-14, CZ-25, CZ-27, CZ-42, CZ-43).
/// Key R3 invariants:
/// - EmergencyTripAndRevokeAsync NEVER queues behind slow probes or _startLock! Cancels in-flight probe CTS immediately
///   and runs WFP revoke + Gateway trip/kill in parallel, measuring total time from request entry!
/// - Unexpected gateway exit, probe timeout, lease expiry, or physical NIC/gateway change IMMEDIATELY triggers full revocation!
/// - Verifies gateway ready banner (runId + version), records ACTUAL probe observedExitIPv4 &amp; per-source evidence!
/// </summary>
public sealed class ManagedRouteOrchestrator : IDisposable
{
    private static readonly JsonSerializerOptions JsonOpts = PolicyPipeClient.JsonOpts;

    private readonly string _gatewayExePath;
    private readonly DpapiSecretVault _vault;
    private readonly IWfpDynamicController _wfp;
    private readonly IGatewayLauncher _launcher;
    private readonly Func<HostNetworkReport> _inspectHostNet;
    private readonly Func<WindowsEditionReport> _inspectEdition;
    private readonly bool _enforceGatewayVersionMatch;

    private readonly SemaphoreSlim _startStopGate = new(1, 1);
    private readonly object _stateLock = new();
    private readonly WorkspaceEvidenceStore _evidenceStore = new();

    private IGatewayProcessSession? _gatewaySession;
    private CancellationTokenSource? _activeRouteCts;
    private string? _fingerprint;
    private string? _routeId;
    private string? _activeWorkSid;
    private string? _desktopProxySid;
    private string? _runId;
    private Task<ReverifyResultSnapshot>? _reverify;
    private ushort? _activePort;
    private uint? _boundPhysicalIfIndex;
    private string? _boundNicFingerprint;
    private string? _expectedExit;
    private string? _measuredExit;
    private sealed record RegionSample(string RunId, string Exit, string Code, DateTimeOffset At, string? Zone, DateTimeOffset ZoneAt);
    private RegionSample? _region;

    // Called under _stateLock only after multi-source exit validation. An IP-only
    // renewal cannot extend the original region sample or carry it across routes.
    private void UpdateRegion(ParsedProbeReply probe, DateTimeOffset now)
    {
        var codes = probe.Sources.Where(s => s.Ok).Select(s => s.ObservedCountry).Append(probe.ObservedCountry).Append(probe.RegionCode)
            .Where(c => !string.IsNullOrWhiteSpace(c)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var prior = _leaseExpiresUtc > now && _region is { } sample && sample.RunId == _runId &&
            sample.Exit == probe.ObservedExitIPv4 && sample.At <= now && now < sample.At.AddMinutes(5) ? sample : null;
        if (codes.Length == 0) { _region = prior; return; }
        if (codes is not [{ Length: 2 } code] || !code.All(char.IsAsciiLetter) || _runId == null || probe.ObservedExitIPv4 == null)
        {
            _region = null;
            return;
        }
        if (prior?.Code != code.ToUpperInvariant() || prior.ZoneAt > now || prior.ZoneAt.AddMinutes(5) <= now) prior = null;
        _region = new(_runId, probe.ObservedExitIPv4, code.ToUpperInvariant(), now,
            probe.Zone ?? prior?.Zone, probe.Zone != null ? now : prior?.ZoneAt ?? default);
    }
    private int _agreeingSources;
    private ProbeSourceSnapshot[] _probeSources = [];
    private DateTimeOffset? _verifiedAtUtc;
    private DateTimeOffset? _leaseExpiresUtc;
    private string? _lastTripReason;
    private sealed record Recovery(WorkspaceManifest Manifest, PolicyPipeRequest Request, string Nic, long Generation);
    private readonly Func<WorkspaceManifest?>? _reloadManifest;
    private readonly TimeSpan _recoveryDelay;
    private Recovery? _verifiedRoute;
    private readonly string _ruleDirectory;
    private bool _restoringRules;
    private AppRule[] _skippedRules = [];
    private int _watchdogIntervalMs = 12_000;

    public ManagedRouteOrchestrator(
        string gatewayExePath,
        DpapiSecretVault vault,
        IWfpDynamicController? wfp = null,
        IGatewayLauncher? launcher = null,
        Func<HostNetworkReport>? inspectHostNet = null,
        Func<WindowsEditionReport>? inspectEdition = null,
        bool enforceGatewayVersionMatch = true,
        int watchdogIntervalMs = 12_000, Func<WorkspaceManifest?>? reloadManifest = null,
        TimeSpan? recoveryDelay = null, string? ruleDirectory = null)
    {
        _ruleDirectory = ruleDirectory ?? ProductConstants.ProtectedProgramDataRoot;
        _reloadManifest = reloadManifest;
        _recoveryDelay = recoveryDelay ?? TimeSpan.FromSeconds(10);
        _gatewayExePath = Path.GetFullPath(gatewayExePath);
        _vault = vault;
        _wfp = wfp ?? new RealWfpDynamicController();
        _launcher = launcher ?? new RealRestrictedGatewayLauncher();
        _inspectHostNet = inspectHostNet ?? HostNetworkInspector.InspectCurrentHost;
        _inspectEdition = inspectEdition ?? WindowsEditionChecker.InspectCurrentHost;
        _enforceGatewayVersionMatch = enforceGatewayVersionMatch;
        _watchdogIntervalMs = Math.Max(200, watchdogIntervalMs);
    }

    public LiveRouteSnapshot GetLiveState(DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            var gwAlive = _gatewaySession is { HasExited: false };
            var wfpActive = _wfp.HasActiveDynamicSession;
            var leaseValid = gwAlive && wfpActive && _measuredExit is not null &&
                             _leaseExpiresUtc is { } exp && now < exp;
            var region = leaseValid && _region is { } sample && sample.RunId == _runId && sample.Exit == _measuredExit &&
                sample.At <= now && now < sample.At.AddMinutes(5) ? sample : null;
            return new LiveRouteSnapshot(
                Active: leaseValid,
                GatewayRunning: gwAlive || _pendingExit != null,
                IsLeaseCurrentlyValid: leaseValid,
                RouteId: _routeId,
                ListenPort: _activePort,
                PhysicalIfIndex: _boundPhysicalIfIndex,
                MeasuredExitIPv4: leaseValid ? _measuredExit : null,
                ExpectedExitIPv4: _expectedExit,
                ObservedCountry: region?.Code,
                ObservedTimeZone: region != null && region.ZoneAt <= now && now < region.ZoneAt.AddMinutes(5) ? region.Zone : null,
                AgreeingProbeSources: leaseValid ? _agreeingSources : 0,
                RequiredProbeSources: ProductConstants.MinimumAgreeingExitProbes,
                ProbeSources: _probeSources,
                VerifiedAtUtc: _verifiedAtUtc,
                LeaseExpiresUtc: _leaseExpiresUtc,
                LastTripReason: _lastTripReason, RunId: _runId,
                GatewayProcessId: leaseValid ? _gatewaySession!.ProcessId : null);
        }
    }

    // Keep scans off the status pipe and never expose individual private paths to the desktop.
    private readonly object _auditLock = new();
    private Task<EvidenceCheckItem>? _folderAudit;
    private string? _auditKey;

    private EvidenceCheckItem FolderStatus(WorkspaceManifest? manifest, DateTimeOffset now)
    {
        EvidenceCheckItem Item(VerificationStatus state, string summary, DateTimeOffset at) =>
            new("02", "fs", "共享与目录权限", state, summary, "", at, at.AddMinutes(2), "服务权限检查");
        if (manifest == null || manifest.LifecycleState != WorkspaceLifecycleState.Active)
            return Item(VerificationStatus.NotChecked, "请先连接已部署的工作区。", now);
        var key = manifest.IntegrityHmacSha256;
        lock (_auditLock)
        {
            if (_folderAudit is { IsCompletedSuccessfully: true } done && _auditKey == key &&
                done.Result.CheckedUtc <= now && done.Result.ExpiresUtc > now) return done.Result;
            if (_folderAudit is not { IsCompleted: false })
            {
                _auditKey = key;
                _folderAudit = Task.Run(() =>
                {
                    try
                    {
                        var work = new SecurityIdentifier(manifest.WorkSid);
                        var audit = SharedFolderIsolator.AuditAndRepairSharedFolder(manifest.SharedFolderPath,
                            new SecurityIdentifier(manifest.MainSid), work, applyRepair: false);
                        var restricted = manifest.AclJournal.Where(e => e.Kind == "WorkSidDeny").ToArray();
                        if (!audit.VerifiedAfterRepair || restricted.Any(e => !e.Committed || e.Restored || e.AppliedWorkSid != manifest.WorkSid ||
                            !SharedFolderIsolator.VerifyRestrictedDirectory(e.Path, work)))
                            return Item(VerificationStatus.Failed, "目录权限已变化。请在主账户打开「账户与共享」检查权限。", DateTimeOffset.UtcNow);
                        return Item(VerificationStatus.Passed, restricted.Length == 0 ? "共享文件夹权限正常。未设置额外限制目录。" :
                            $"共享文件夹和 {restricted.Length} 个限制目录的权限正常。", DateTimeOffset.UtcNow);
                    }
                    catch (Exception ex)
                    {
                        Debug.WriteLine(ex.GetType().Name);
                        return Item(VerificationStatus.Failed, "无法完整读取目录权限。请检查文件夹是否存在，稍后自动重试。", DateTimeOffset.UtcNow);
                    }
                });
            }
            return Item(VerificationStatus.Checking, "正在核对共享文件和受限目录的权限…", now);
        }
    }

    public ServiceStatusSnapshot BuildStatusSnapshot(
        PipeCallerIdentity caller,
        WorkspaceManifest? manifest,
        uint? authorizedWorkSessionId,
        DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.UtcNow;
        var edition = _inspectEdition();
        var hostNet = _inspectHostNet();
        var wfpAudit = _wfp.InspectWfpReadOnly();
        var live = GetLiveState(now);

        var epoch = _evidenceStore.SetBinding(new EvidenceBinding(
            WorkAccountSid: manifest?.WorkSid ?? "",
            WindowsSessionId: (int)(authorizedWorkSessionId ?? caller.SessionId),
            RouteId: live.RouteId ?? "none",
            ExpectedExitIPv4: live.ExpectedExitIPv4 ?? "",
            PhysicalNicIfIndex: live.PhysicalIfIndex ?? hostNet.RecommendedPhysicalIfIndex ?? 0,
            PolicyVersion: BuildInfo.CandidateVersion,
            EnvironmentVersion: TimeZoneInfo.Local.Id,
            AppVersion: $"{BuildInfo.CandidateVersion}+{BuildInfo.CommitSha}"));

        void Put(string cat, string id, string title, VerificationStatus st, string sum, DateTimeOffset? exp, string src) =>
            _evidenceStore.TryRecordResult(epoch, new EvidenceCheckItem(cat, id, title, st, sum, "", now, exp, src));

        Put("01", "acct", "账户与系统许可",
            edition.IsSingleLanguageLocked ? VerificationStatus.Unsupported : (manifest is not null ? VerificationStatus.Passed : VerificationStatus.PendingConfirmation),
            edition.IsSingleLanguageLocked ? edition.AdvisoryMessage : (manifest is not null ? $"已绑定受管工作区 {manifest.WorkspaceId}" : "未绑定受管工作区清单"),
            now.AddMinutes(5), "Service+Manifest");

        _evidenceStore.TryRecordResult(epoch, FolderStatus(manifest, now));

        var wfpStatus = !wfpAudit.QuerySucceeded
            ? VerificationStatus.NotChecked
            : (manifest is not null && wfpAudit.HasActivePersistentDualStackBlockForSid(manifest.WorkSid)
                ? VerificationStatus.Passed
                : VerificationStatus.Failed);
        Put("03", "wfp", "WFP 内核持久与动态保护", wfpStatus,
            !wfpAudit.QuerySucceeded
                ? (wfpAudit.QueryError ?? "无权读取 WFP")
                : $"Provider={wfpAudit.ProviderPresent}, SubLayer={wfpAudit.SubLayerPresent}, 持久={wfpAudit.PersistentFilters}, 动态={wfpAudit.DynamicFilters}, 禁用={wfpAudit.DisabledFilters}",
            now.AddMinutes(1), "BFE Semantic Readback");

        Put("04", "gw", "独立低权限网关",
            live.GatewayRunning && live.ListenPort is > 0 ? VerificationStatus.Passed : VerificationStatus.NotChecked,
            live.GatewayRunning ? $"受限令牌网关监听 127.0.0.1:{live.ListenPort}" : $"网关未运行（{(live.LastTripReason ?? "待机")}）",
            live.LeaseExpiresUtc, "Service+Gateway");

        Put("05", "path", "物理网卡与 VPN 共存",
            hostNet.RecommendedPhysicalIfIndex is null
                ? VerificationStatus.Failed
                : (live.Active && live.PhysicalIfIndex == hostNet.RecommendedPhysicalIfIndex ? VerificationStatus.Passed : VerificationStatus.PendingConfirmation),
            hostNet.CoexistenceSummary, now.AddMinutes(1), "IPHelper");

        Put("06", "node", "节点与固定首跳",
            live.Active ? VerificationStatus.Passed : VerificationStatus.NotChecked,
            live.Active ? $"活动线路 {live.RouteId} 已固定首跳并运行" : "当前无活动线路",
            live.LeaseExpiresUtc, "Service+Gateway");

        Put("07", "exit", "多源独立出口核验",
            live.IsLeaseCurrentlyValid && !string.IsNullOrWhiteSpace(live.MeasuredExitIPv4) ? VerificationStatus.Passed : VerificationStatus.NotChecked,
            live.IsLeaseCurrentlyValid
                ? $"实测出口 {live.MeasuredExitIPv4}（{live.AgreeingProbeSources}/{live.RequiredProbeSources} 独立源一致，地区={live.ObservedCountry ?? "未提供"}）"
                : "尚无有效租期内的实测出口",
            live.LeaseExpiresUtc, "Gateway >=2 Probe");

        Put("08", "dns", "浏览器自动检查", VerificationStatus.NotChecked,
            "请在专用账户中查看浏览器自动检查结果。", live.LeaseExpiresUtc, "Browser");

        Put("09", "env", "系统时区与时间合规", VerificationStatus.NotChecked,
            "需实测 UTC 偏差、自动时区开关、夏令时与 W32Time", now.AddMinutes(1), "Environment");

        Put("10", "app", "应用启动条件", VerificationStatus.NotChecked,
            "请在专用账户查看应用和后台服务检查结果。", live.LeaseExpiresUtc, "Service Gate");

        return new ServiceStatusSnapshot(
            Product: ProductConstants.ProductDisplayName,
            Version: BuildInfo.CandidateVersion,
            Commit: BuildInfo.CommitSha,
            ServerProcessId: System.Environment.ProcessId,
            CallerElevated: caller.IsElevatedAdmin,
            CallerSessionId: caller.SessionId,
            WorkspaceBound: manifest is not null,
            WorkspaceId: manifest?.WorkspaceId,
            AuthorizedWorkSid: manifest?.WorkSid,
            AuthorizedWorkSessionId: authorizedWorkSessionId,
            SharedFolderPath: manifest?.SharedFolderPath,
            WfpAudit: wfpAudit,
            LiveRoute: live,
            Evidence: _evidenceStore.CaptureUnifiedSnapshot(now),
            Edition: edition,
            HostNetwork: hostNet,
            SkippedApplicationRules: live.Active && caller.IsElevatedAdmin ? _skippedRules : [],
            CapturedUtc: now, ApplicationRules: live.Active && _wfp is RealWfpDynamicController controller ? controller.Filters.Rules : [],
            VerifiedCoworkServices: live.IsLeaseCurrentlyValid && manifest!=null && _wfp is RealWfpDynamicController && live.ListenPort is ushort port
                ? WfpPolicyEngine.VerifiedCoworkCount(wfpAudit,manifest.WorkSid,port) : null);
    }

    public PolicyPipeResponse SetApplicationRule(PipeCallerIdentity caller, WorkspaceManifest? manifest, PolicyPipeRequest request)
    {
        if (!caller.IsElevatedAdmin || manifest == null || request.WorkspaceId != manifest.WorkspaceId ||
            request.ApplicationRule is not { } rule || !Enum.IsDefined(rule.Mode) || string.IsNullOrWhiteSpace(request.ExpectedRun))
            return new(false, "DENIED", "请在主账户确认工作区和应用。");
        try
        {
            if (!request.RememberRule) return new(false,"UPDATE","请使用新版界面确认保存规则。");
            if (rule.Mode != AppMode.Zone && !WfpPolicyEngine.LocalImage(rule.Image)) return new(false,"EXE","请选择本地 EXE 文件。");
            if (rule.Mode.AllowsDirect() && !AppImageLease.Candidate(rule.Image,rule.Mode))
                return new(false,"PROXY_ONLY","该程序不允许直连。Claude、专用浏览器及其他未核准程序必须通过 Zone 联网。");
            using var prepared = new PreparedRule(rule);
            lock (_stateLock)
            {
                if (_restoringRules || _wfp is not RealWfpDynamicController engine || _activeWorkSid != manifest.WorkSid || _runId != request.ExpectedRun ||
                    !GetLiveState().Active || _leaseExpiresUtc <= DateTimeOffset.UtcNow.AddSeconds(2) ||
                    !_wfp.InspectWfpReadOnly().HasActivePersistentDualStackBlockForSid(manifest.WorkSid))
                    return new(false,"STALE","线路或账户已变化，请等验证通过后重试。");
                var saved = new SavedAppRules(_ruleDirectory,manifest);
                var applied = false;
                try
                {
                    saved.Change(prepared.Entry, () =>
                    {
                        engine.Filters.SetRule(manifest.WorkSid,prepared);
                        applied = true;
                    });
                }
                catch (Exception) when (applied)
                {
                    engine.RevokeDynamicGrants();
                    return new(false,"SAVE_FAILED","保存失败，已撤销放行。重连后请核对原规则。");
                }
                _skippedRules = _skippedRules.Where(x=>!x.Image.Equals(rule.Image,StringComparison.OrdinalIgnoreCase)).ToArray();
                return new(true,"OK",rule.Mode == AppMode.Zone ? "已删除保存的规则。请重新打开应用。" : "已保存，重连时自动复核。请完全退出该应用后重新打开。");
            }
        }
        catch (InvalidDataException) { return new(false,"UNTRUSTED","未能验证应用签名或商店注册，已保留原规则。"); }
        catch (IOException) { return new(false,"BUSY","应用正在更新或文件被占用，请稍后重试。"); }
        catch (Exception) { return new(false,"RULE_FAILED","规则未通过核验，请刷新线路状态并检查原规则。"); }
    }

    /// <summary>
    /// Authoritative server-side pre-launch gate (CZ-25): evaluated live on every app launch request!
    /// </summary>
    public LaunchAuthorizationSnapshot EvaluateLaunchAuthorization(
        PipeCallerIdentity caller,
        WorkspaceManifest? manifest,
        PolicyPipeRequest req)
    {
        var live = GetLiveState();
        var edition = _inspectEdition();
        var purpose = Enum.TryParse<LaunchPurpose>(req.LaunchPurposeName, true, out var p) && Enum.IsDefined(p) ? p : LaunchPurpose.BusinessWork;
        // A bound work account always requires the dual-account gate, regardless of the client selection.
        var mode = manifest is not null || !Enum.TryParse<WorkspaceMode>(req.ModeName, true, out var m) || !Enum.IsDefined(m)
            ? WorkspaceMode.DualAccountDeep : m;
        var isBoundWork = manifest is not null && string.Equals(caller.UserSid, manifest.WorkSid, StringComparison.OrdinalIgnoreCase);

        var res = LaunchReadinessGate.Evaluate(new LaunchReadinessInput(
            Purpose: purpose,
            Mode: mode,
            IsSingleLanguageEdition: edition.IsSingleLanguageLocked,
            ServiceConnected: true,
            GatewayRunning: live.GatewayRunning,
            AuthoritativeGatewayPort: live.ListenPort ?? 0,
            MeasuredGatewayExitIPv4: live.MeasuredExitIPv4,
            RouteLeaseActive: live.IsLeaseCurrentlyValid,
            TimeZoneCompliant: req.TimeZoneCompliant ?? false,
            RunningAsAdministrator: caller.IsElevatedAdmin,
            RunningAsAuthorizedWorkAccount: isBoundWork,
            WorkingDirectory: req.WorkingDirectory));

        if (res.Allowed && req.PrepareClaudeDesktop)
        {
            lock (_stateLock)
            {
                // Never take a target SID, registry path, or proxy endpoint from the client.
                if (req.LaunchPurposeName != nameof(LaunchPurpose.BusinessWork) || !isBoundWork || caller.IsElevatedAdmin ||
                    req.WorkspaceId != manifest!.WorkspaceId || _closing ||
                    _activeWorkSid != caller.UserSid || _runId == null || _runId != live.RunId ||
                    _activePort is not > 0 || _activePort != live.ListenPort || !GetLiveState().IsLeaseCurrentlyValid)
                    res = new(false, ["工作区已变化"], "请等专用账户和线路重新验证后再试。");
                else if (!DesktopProxy.Apply(_activeWorkSid, _activePort.Value))
                    res = new(false, ["代理配置冲突"], "无法为专用账户设置 Claude 代理，请检查是否已有管理员策略。");
                else _desktopProxySid = _activeWorkSid;
            }
        }
        return new LaunchAuthorizationSnapshot(
            Allowed: res.Allowed,
            Purpose: purpose.ToString(),
            AuthoritativeGatewayPort: res.Allowed ? (live.ListenPort ?? 0) : (ushort)0,
            BoundWorkSid: manifest?.WorkSid,
            MeasuredExitIPv4: live.MeasuredExitIPv4,
            LeaseExpiresUtc: live.LeaseExpiresUtc,
            BlockingReasons: res.BlockingReasons,
            Summary: res.Summary, RunId: live.RunId);
    }

    public async Task<PolicyPipeResponse> StartRouteStrictOrderAsync(
        WorkspaceManifest manifest,
        PolicyPipeRequest req,
        CancellationToken ct)
    {
        var generation = Interlocked.Increment(ref _stopGeneration);
        return await StartCoreAsync(manifest, req, ct, generation, null);
    }

    private async Task<PolicyPipeResponse> StartCoreAsync(WorkspaceManifest manifest, PolicyPipeRequest req,
        CancellationToken ct, long generation, Recovery? retry)
    {
        await _startStopGate.WaitAsync(ct);
        try
        {
            lock (_stateLock)
                if (_closing || generation != Interlocked.Read(ref _stopGeneration) ||
                    (retry != null && (_gatewaySession != null || _pendingExit != null || _lastTripReason is not ("retry_single_probe" or "retry_no_probe"))))
                    return new(false, "SUPERSEDED", "线路操作已取消。");
            if (!(await RevokeForAsync("restart_route", null)).Complete)
                return new PolicyPipeResponse(false, "REVOKE_INCOMPLETE", "上次线路尚未确认退出，已停止启动。");

            if (manifest.LifecycleState != WorkspaceLifecycleState.Active || manifest.WfpRemoved ||
                !_wfp.InspectWfpReadOnly().HasActivePersistentDualStackBlockForSid(manifest.WorkSid))
                return new PolicyPipeResponse(false, "PROTECTION_UNCONFIRMED", "工作区状态或持久双栈阻断规则未通过复核，未启动网关。");

            if (string.IsNullOrWhiteSpace(req.FirstHopUriRedactedOrHost) ||
                string.IsNullOrWhiteSpace(req.FirstHopProtocol) ||
                req.FirstHopPort is null or 0 ||
                string.IsNullOrWhiteSpace(req.ExpectedExitIPv4))
            {
                return new PolicyPipeResponse(false, "INVALID_ROUTE_SPEC", "缺少第一跳地址、协议、端口或预期固定出口 IPv4。");
            }

            if (!IsolationPolicy.TryParsePublicIPv4(req.ExpectedExitIPv4, out _))
                return new PolicyPipeResponse(false, "INVALID_EXIT_IP", "预期固定出口必须为公网 IPv4。");

            using var restore = new RuleRestore();
            if (_wfp is RealWfpDynamicController)
            {
                try { restore.Prepare(new SavedAppRules(_ruleDirectory,manifest).Read(),ct); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                { return new(false,"RULE_LOAD_FAILED","无法核对已保存的应用规则，未放行。请在原主账户打开，或联系开发者。"); }
            }
            var hostNet = _inspectHostNet();
            var targetIfIndex = req.PhysicalIfIndex ?? hostNet.RecommendedPhysicalIfIndex ?? 0;
            var nic = hostNet.PhysicalAdapters.FirstOrDefault(a => a.IfIndex == targetIfIndex && a.GatewayIPv4s.Length > 0);
            if (nic is null || targetIfIndex == 0)
                return new PolicyPipeResponse(false, "NO_VALID_PHYSICAL_NIC", "安全拦截（CZ-13）：未匹配到带有默认网关的活跃物理 IPv4 网卡。");

            if (retry != null && (BuildNicFingerprint(nic) != retry.Nic || !SameBinding(retry)))
                return new(false, "BINDING_CHANGED", "网络或工作区已变化，请重新连接。");
            var bootstrapDns = nic.DnsIPv4s
                .Where(ip => IPAddress.TryParse(ip, out var a) && !IsolationPolicy.IsFakeIpRange(a))
                .ToArray();
            if (bootstrapDns.Length == 0) bootstrapDns = ["223.5.5.5", "1.1.1.1"];

            RouteCredentialSecret? creds = null;
            if (!string.IsNullOrWhiteSpace(req.CredentialSecretId))
            {
                creds = _vault.LoadRouteSecret(req.CredentialSecretId);
                if (creds is null)
                    return new PolicyPipeResponse(false, "SECRET_NOT_FOUND", $"安全拦截（CZ-43）：统一受保护凭据库中找不到凭据 ID '{req.CredentialSecretId}'。");
            }

            if (req.GatewayPort is <= 1023)
                return new PolicyPipeResponse(false, "INVALID_PORT", "本地端口应为 1024 至 65535。");
            var listenPort = req.GatewayPort ?? ProductConstants.DefaultGatewayPort;
            var workSid = new SecurityIdentifier(manifest.WorkSid);
            CancellationTokenSource routeCts;
            IGatewayProcessSession gw;
            var runId = Guid.NewGuid().ToString("N");

            // Serialize only native setup and publication, never the asynchronous probe.
            lock (_stateLock)
            {
                if (_closing || generation != Interlocked.Read(ref _stopGeneration)) throw new OperationCanceledException();
                _wfp.BeginConfinementSession(workSid, listenPort, _gatewayExePath, bootstrapDns);
                gw = _launcher.Launch(_gatewayExePath);
                routeCts = new CancellationTokenSource();
                gw.Exited += (_, _) => _ = RevokeForAsync("gateway_exited_unexpectedly", gw);
                _gatewaySession = gw;
                _runId = runId;
                _activeWorkSid = manifest.WorkSid;
                _activeRouteCts = routeCts;
                _routeId = string.IsNullOrWhiteSpace(req.RouteId) ? manifest.WorkspaceId : req.RouteId;
                _expectedExit = req.ExpectedExitIPv4.Trim();
                _boundPhysicalIfIndex = nic.IfIndex;
                _boundNicFingerprint = BuildNicFingerprint(nic);
            }

            var policyObj = new
            {
                runId,
                listenPort = (int)listenPort,
                physicalIfIndex = nic.IfIndex,
                bootstrapDnsServers = bootstrapDns,
                firstHop = new
                {
                    protocol = req.FirstHopProtocol.ToLowerInvariant(),
                    host = req.FirstHopUriRedactedOrHost,
                    port = req.FirstHopPort.Value,
                    username = creds?.FirstHopUsername ?? "",
                    password = creds?.FirstHopPassword ?? ""
                },
                finalHop = string.IsNullOrWhiteSpace(req.FinalHopHost) ? null : new
                {
                    protocol = (req.FinalHopProtocol ?? "socks5").ToLowerInvariant(),
                    host = req.FinalHopHost,
                    port = req.FinalHopPort ?? (ushort)1080,
                    username = creds?.FinalHopUsername ?? "",
                    password = creds?.FinalHopPassword ?? ""
                },
                expectedExitIPv4 = req.ExpectedExitIPv4.Trim(),
                minAgreeingProbes = ProductConstants.MinimumAgreeingExitProbes
            };

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, routeCts.Token);
            await gw.WaitForStartupAsync(linked.Token);
            await gw.WriteLineAsync(JsonSerializer.Serialize(policyObj, JsonOpts), linked.Token);
            var readyLine = await gw.ReadLineAsync(6000, linked.Token);
            if (string.IsNullOrWhiteSpace(readyLine))
                throw new InvalidOperationException("受限低权限网关启动无响应。");

            using var readyDoc = JsonDocument.Parse(readyLine);
            var root = readyDoc.RootElement;
            if (!root.TryGetProperty("ready", out var rdy) || !rdy.GetBoolean())
                throw new InvalidOperationException("网关未进入就绪态。");

            // CZ-10: Verify ready runId and version match!
            var replyRunId = root.TryGetProperty("runId", out var ridEl) ? ridEl.GetString() : null;
            if (!string.Equals(replyRunId, runId, StringComparison.Ordinal))
                throw new InvalidOperationException($"安全拦截（CZ-10）：网关就绪响应 runId 不匹配（期望={runId}，实际={replyRunId}）。");

            if (_enforceGatewayVersionMatch)
            {
                var replyVer = root.TryGetProperty("version", out var vEl) ? vEl.GetString() : null;
                if (!string.Equals(replyVer, BuildInfo.CandidateVersion, StringComparison.Ordinal))
                    throw new InvalidOperationException($"安全拦截（CZ-10）：网关版本不匹配（期望={BuildInfo.CandidateVersion}，实际={replyVer}）。");
            }

            var actualPort = (ushort)root.GetProperty("listenPort").GetInt32();
            var fp = root.GetProperty("fingerprint").GetString() ?? throw new InvalidOperationException("网关缺少 fingerprint。");
            lock (_stateLock)
            {
                if (!ReferenceEquals(_gatewaySession, gw) || actualPort != listenPort) throw new InvalidOperationException("网关实例或端口不符。");
                _activePort = actualPort;
                _fingerprint = fp;
            }

            // CZ-04 Stage 2: Resolve & pin FirstHop IPv4s in BOTH Gateway AND WFP before probing!
            using var resReply = await SendGatewayCmdAsync(gw, fp, "resolve-first-hop", null, 8000, linked.Token);
            if (!resReply.RootElement.GetProperty("ok").GetBoolean())
            {
                await EmergencyTripAndRevokeAsync("first_hop_resolve_failed");
                return new PolicyPipeResponse(false, "FIRST_HOP_RESOLVE_FAILED", "物理网卡引导解析第一跳失败或命中 Fake-IP，已终止。");
            }
            var pinnedIps = resReply.RootElement.GetProperty("firstHopIPv4s").EnumerateArray()
                .Select(e => e.GetString() ?? "").Where(s => s.Length > 0).ToArray();

            lock (_stateLock)
            {
                if (!ReferenceEquals(_gatewaySession, gw)) throw new OperationCanceledException();
                _wfp.AuthorizePinnedFirstHops(_gatewayExePath, pinnedIps, req.FirstHopPort.Value);
            }

            // Run strict >=2 independent-origin HTTPS probe over pinned first hop
            using var probeReply = await SendGatewayCmdAsync(gw, fp, "probe", null, 14000, linked.Token);
            var parsedProbe = ParseProbeReply(probeReply.RootElement, req.ExpectedExitIPv4.Trim());
            if (!parsedProbe.Ok || string.IsNullOrWhiteSpace(parsedProbe.ObservedExitIPv4))
            {
                await EmergencyTripAndRevokeAsync("initial_" + parsedProbe.Code);
                return new PolicyPipeResponse(false, parsedProbe.Code, $"严格多源出口探针未通过（{parsedProbe.Code}），未开放专用账户放行。", probeReply.RootElement.Clone());
            }

            // Restore blocks before the first business grant, even for an already running app.
            if (_wfp is RealWfpDynamicController real)
            {
                foreach (var block in restore.Ready.Where(x=>x.Entry.Rule.Mode == AppMode.Block))
                {
                    lock (_stateLock)
                    {
                        if (!ReferenceEquals(_gatewaySession,gw) || gw.HasExited || generation != Interlocked.Read(ref _stopGeneration))
                            throw new OperationCanceledException();
                        real.Filters.SetRule(manifest.WorkSid,block);
                    }
                }
            }
            var issued = DateTimeOffset.UtcNow;
            // Issue lease and verify renewal succeeded
            using var renewReply = await SendGatewayCmdAsync(gw, fp, "renew", new { seconds = ProductConstants.DefaultLeaseSeconds }, 4000, linked.Token);
            if (!renewReply.RootElement.GetProperty("ok").GetBoolean())
            {
                await EmergencyTripAndRevokeAsync("initial_lease_renew_failed");
                return new PolicyPipeResponse(false, "RENEW_FAILED", "网关租约签发失败，已撤销动态会话。");
            }

            // Verify the bound workspace before installing any direct grants.
            if (_wfp is RealWfpDynamicController && _reloadManifest != null &&
                _reloadManifest()?.IntegrityHmacSha256 != manifest.IntegrityHmacSha256)
                throw new InvalidOperationException("工作区记录已变化，请重新连接。");
            if (retry != null && (!SameBinding(retry) || !_inspectHostNet().PhysicalAdapters.Any(a => BuildNicFingerprint(a) == retry.Nic)))
                throw new InvalidOperationException("复查期间网络或工作区已变化。");
            var now = DateTimeOffset.UtcNow;
            lock (_stateLock)
            {
                if (!ReferenceEquals(_gatewaySession, gw) || gw.HasExited || generation != Interlocked.Read(ref _stopGeneration))
                    throw new OperationCanceledException();
                if (!_wfp.InspectWfpReadOnly().HasActivePersistentDualStackBlockForSid(manifest.WorkSid))
                    throw new InvalidOperationException("持久保护已变化。");
                _wfp.GrantWorkAccountBusinessAccess(workSid);
                _restoringRules = true;
                _skippedRules = restore.Skipped.ToArray();
                // CZ-14: Record ACTUAL observed exit IP & per-source evidence from probe (NEVER copy expectedExit!)
                _measuredExit = parsedProbe.ObservedExitIPv4;
                UpdateRegion(parsedProbe, now);
                _agreeingSources = parsedProbe.AgreeingSources;
                _probeSources = parsedProbe.Sources;
                _verifiedAtUtc = now;
                _leaseExpiresUtc = issued.AddSeconds(ProductConstants.DefaultLeaseSeconds);
                _lastTripReason = null;
                _verifiedRoute = _reloadManifest == null ? null : new Recovery(manifest,
                    new PolicyPipeRequest(PolicyOperation.StartManagedRoute, manifest.WorkspaceId, req.RouteId,
                        req.FirstHopUriRedactedOrHost, req.FirstHopProtocol, req.FirstHopPort, req.FinalHopProtocol,
                        req.FinalHopHost, req.FinalHopPort, req.CredentialSecretId, req.ExpectedExitIPv4, listenPort, nic.IfIndex),
                    BuildNicFingerprint(nic), generation);
            }

            StartWatchdogLoop(routeCts, gw);
            if (_wfp is RealWfpDynamicController controller)
            {
                foreach (var direct in restore.Ready.Where(x=>x.Entry.Rule.Mode.AllowsDirect()))
                {
                    lock (_stateLock)
                    {
                        if (!ReferenceEquals(_gatewaySession,gw) || generation != Interlocked.Read(ref _stopGeneration) ||
                            !GetLiveState().Active || _leaseExpiresUtc <= DateTimeOffset.UtcNow.AddSeconds(2) ||
                            !_wfp.InspectWfpReadOnly().HasActivePersistentDualStackBlockForSid(manifest.WorkSid))
                            throw new OperationCanceledException();
                        controller.Filters.SetRule(manifest.WorkSid,direct);
                    }
                }
            }
            lock (_stateLock)
            {
                if (!ReferenceEquals(_gatewaySession,gw) || !GetLiveState().Active) throw new OperationCanceledException();
                _restoringRules = false;
            }
            var data = JsonSerializer.SerializeToElement(GetLiveState(), JsonOpts);
            return new PolicyPipeResponse(true, "OK", $"受管线路已按三阶段严格顺序上线（{parsedProbe.AgreeingSources} 个独立 HTTPS 源实测出口 {parsedProbe.ObservedExitIPv4}）。", data);
        }
        catch (Exception ex)
        {
            await EmergencyTripAndRevokeAsync("start_exception");
            if (ex is GatewayStartupException)
                return new PolicyPipeResponse(false, "GATEWAY_START_FAILED", ex.Message);
            return new PolicyPipeResponse(false, "START_FAILED", Redaction.SafeError(ex));
        }
        finally
        {
            _startStopGate.Release();
        }
    }

    /// <summary>
    /// Live re-verification (CZ-12, CZ-13):
    /// Does NOT block EmergencyTripAndRevokeAsync! On ANY gateway crash, timeout, NIC change, or probe failure,
    /// IMMEDIATELY calls EmergencyTripAndRevokeAsync so no stale WFP dynamic session can survive!
    /// </summary>
    public Task<ReverifyResultSnapshot> RunLiveReverifyAsync(CancellationToken ct)
    {
        // The control pipe has one reader. Concurrent manual and watchdog checks share
        // a probe, but an emergency stop never waits for that probe or its continuation.
        lock (_stateLock)
        {
            if (ct.IsCancellationRequested) return Task.FromCanceled<ReverifyResultSnapshot>(ct);
            if (_gatewaySession == null || _verifiedAtUtc == null || _activeRouteCts == null)
                return Task.FromResult(new ReverifyResultSnapshot(false, "NO_ACTIVE_ROUTE", "线路尚未完成连接。", GetLiveState()));
            if (_reverify is not { IsCompleted: false })
            {
                var token = _activeRouteCts.Token;
                var current = _gatewaySession;
                _reverify = Task.Run(() => ReverifyCoreAsync(current, token));
            }
            return _reverify.WaitAsync(ct);
        }
    }

    private async Task<ReverifyResultSnapshot> ReverifyCoreAsync(IGatewayProcessSession current, CancellationToken ct)
    {
        IGatewayProcessSession? gw;
        string? fp;
        CancellationToken routeToken;
        uint? boundIf;
        string? boundNicFp, boundSid, expected;

        lock (_stateLock)
        {
            if (!ReferenceEquals(current, _gatewaySession))
                return new(false, "ROUTE_CHANGED", "线路已切换。", GetLiveState());
            ct.ThrowIfCancellationRequested();
            gw = _gatewaySession;
            fp = _fingerprint;
            routeToken = _activeRouteCts?.Token ?? CancellationToken.None;
            boundIf = _boundPhysicalIfIndex;
            boundNicFp = _boundNicFingerprint;
            boundSid = _activeWorkSid;
            expected = _expectedExit;
        }

        // CZ-12: If gateway already died while WFP dynamic session is still open -> IMMEDIATELY revoke!
        if (gw is null || gw.HasExited || fp is null)
        {
            if (gw != null && _wfp.HasActiveDynamicSession)
                await RevokeForAsync("gateway_exited_detected_on_reverify", gw);
            return new ReverifyResultSnapshot(false, "NO_ACTIVE_ROUTE", "网关未运行或已异常退出（已确保撤权）。", GetLiveState());
        }

        if (!_wfp.HasActiveDynamicSession)
        {
            await RevokeForAsync("wfp_session_missing_on_reverify", gw);
            return new ReverifyResultSnapshot(false, "WFP_SESSION_MISSING", "WFP 动态会话缺失，已确保双侧撤权。", GetLiveState());
        }

        // CZ-13: Detect physical NIC / gateway / DNS route generation change -> pause & revoke!
        var hostNet = _inspectHostNet();
        var currentNic = hostNet.PhysicalAdapters.FirstOrDefault(a => a.IfIndex == boundIf && a.GatewayIPv4s.Length > 0);
        if (currentNic is null || !string.Equals(BuildNicFingerprint(currentNic), boundNicFp, StringComparison.Ordinal))
        {
            await RevokeForAsync("host_network_or_route_changed", gw);
            return new ReverifyResultSnapshot(false, "NETWORK_CHANGED", "检测到宿主物理网卡或路由变更，已立即暂停并双侧撤权，须重新校验线路。", GetLiveState());
        }

        try
        {
            var audit = _wfp.InspectWfpReadOnly();
            if (boundSid == null || !audit.HasActivePersistentDualStackBlockForSid(boundSid) ||
                (_wfp is RealWfpDynamicController && WfpPolicyEngine.VerifiedCoworkCount(audit,boundSid,GetLiveState().ListenPort ?? 0,true)==null))
            {
                await RevokeForAsync("persistent_block_missing",gw);
                return new ReverifyResultSnapshot(false,"PROTECTION_UNCONFIRMED","持久保护未通过复核，已请求停止。",GetLiveState());
            }
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, routeToken);
            using var probeReply = await SendGatewayCmdAsync(gw, fp, "probe", null, 12000, linked.Token);
            var parsed = ParseProbeReply(probeReply.RootElement, expected);
            if (!parsed.Ok || string.IsNullOrWhiteSpace(parsed.ObservedExitIPv4))
            {
                Recovery? retry;
                lock (_stateLock) retry = ReferenceEquals(_gatewaySession, gw) ? _verifiedRoute : null;
                var reason = "reverify_" + parsed.Code;
                var cancelled = ct.IsCancellationRequested; // Revocation itself cancels the watchdog token.
                var revoked = await RevokeForAsync(reason, gw);
                var single = parsed.Code == "SINGLE_PROBE_REJECTED" &&
                    parsed.ObservedExitIPv4 == expected && parsed.AgreeingSources == 1 &&
                    parsed.Sources.Any(s => s.Ok) && parsed.Sources.Where(s => s.Ok).All(s => s.ObservedIp == expected && !string.IsNullOrWhiteSpace(s.Origin));
                // A complete set of failed probes can reflect a transient outage. Never reuse the old lease.
                var none = parsed.Code == "INSUFFICIENT_PROBE_CONSENSUS" && parsed.AgreeingSources == 0 &&
                    string.IsNullOrEmpty(parsed.ObservedExitIPv4) && parsed.Sources.Length >= ProductConstants.MinimumAgreeingExitProbes &&
                    parsed.Sources.All(s => !s.Ok && string.IsNullOrEmpty(s.ObservedIp) && !string.IsNullOrWhiteSpace(s.Origin) && !string.IsNullOrWhiteSpace(s.Error));
                if (revoked.Complete && retry != null && (single || none) && !cancelled)
                {
                    lock (_stateLock)
                        if (!_closing && retry.Generation == Interlocked.Read(ref _stopGeneration) && _lastTripReason == reason && _gatewaySession == null)
                        {
                            _lastTripReason = single ? "retry_single_probe" : "retry_no_probe";
                            _ = RetryOnceAsync(retry);
                        }
                }
                return new ReverifyResultSnapshot(false, parsed.Code, $"实时复验未通过（{parsed.Code}），已双侧撤权。", GetLiveState());
            }

            using var renewReply = await SendGatewayCmdAsync(gw, fp, "renew", new { seconds = ProductConstants.DefaultLeaseSeconds }, 4000, linked.Token);
            if (!renewReply.RootElement.GetProperty("ok").GetBoolean())
            {
                await RevokeForAsync("reverify_renew_failed", gw);
                return new ReverifyResultSnapshot(false, "RENEW_FAILED", "复验续租失败，已双侧撤权。", GetLiveState());
            }

            var now = DateTimeOffset.UtcNow;
            lock (_stateLock)
            {
                // Only update if this gateway is STILL the active session (not superseded by a concurrent emergency trip!)
                if (!ReferenceEquals(_gatewaySession, gw))
                    return new ReverifyResultSnapshot(false, "TRIPPED_DURING_REVERIFY", "复验期间已触发紧急撤权，丢弃过时续租结果。", GetLiveState());

                _measuredExit = parsed.ObservedExitIPv4;
                UpdateRegion(parsed, now);
                _agreeingSources = parsed.AgreeingSources;
                _probeSources = parsed.Sources;
                _verifiedAtUtc = now;
                _leaseExpiresUtc = now.AddSeconds(ProductConstants.DefaultLeaseSeconds);
            }
            return new ReverifyResultSnapshot(true, "OK", $"实时多源复验通过（{parsed.AgreeingSources} 个独立源实测出口 {parsed.ObservedExitIPv4}）。", GetLiveState());
        }
        catch (OperationCanceledException)
        {
            await RevokeForAsync("reverify_timeout_or_cancelled", gw);
            return new ReverifyResultSnapshot(false, "REVERIFY_TIMEOUT", "实时复验超时或被中止，已立即双侧撤权。", GetLiveState());
        }
        catch (Exception ex)
        {
            await RevokeForAsync("reverify_exception", gw);
            return new ReverifyResultSnapshot(false, "REVERIFY_ERROR", $"实时复验异常（已双侧撤权）：{Redaction.SafeError(ex)}", GetLiveState());
        }
    }

    /// <summary>
    /// CZ-12 LOCK-FREE EMERGENCY KILL-SWITCH:
    /// NEVER waits on _startStopGate or any slow in-flight probe!
    /// Measures total elapsed ms from the VERY FIRST instruction (includes zero queue time!).
    /// </summary>
    public async Task<long> EmergencyTripAndRevokeAsync(string reason) =>
        (await RevokeCheckedAsync(reason)).ElapsedMs;

    private readonly SemaphoreSlim _revokeGate = new(1, 1);
    private bool SameBinding(Recovery retry) => _reloadManifest?.Invoke() is { } current &&
        current.LifecycleState == WorkspaceLifecycleState.Active && !current.WfpRemoved &&
        current.WorkspaceId == retry.Manifest.WorkspaceId && current.MainSid == retry.Manifest.MainSid &&
        current.WorkSid == retry.Manifest.WorkSid && !string.IsNullOrWhiteSpace(current.IntegrityHmacSha256) &&
        current.IntegrityHmacSha256 == retry.Manifest.IntegrityHmacSha256;

    // Only one fresh start per lost consensus. A failed initial probe never schedules a retry.
    private async Task RetryOnceAsync(Recovery retry)
    {
        try
        {
            await Task.Delay(_recoveryDelay).ConfigureAwait(false);
            if (retry.Generation != Interlocked.Read(ref _stopGeneration)) return;
            var result = await StartCoreAsync(retry.Manifest, retry.Request, CancellationToken.None, retry.Generation, retry);
            if (result.Ok) return;
        }
        catch (Exception) { /* Keep access revoked if the binding cannot be confirmed. */ }
        lock (_stateLock)
            if (retry.Generation == Interlocked.Read(ref _stopGeneration) && _gatewaySession == null &&
                _lastTripReason is "retry_single_probe" or "retry_no_probe" or "restart_route") _lastTripReason = "retry_failed";
    }

    private IGatewayProcessSession? _pendingExit;
    private long _stopGeneration;
    private bool _closing;
    public async Task<bool> PrepareShutdownAsync()
    {
        lock (_stateLock) _closing = true;
        return (await RevokeCheckedAsync("shutdown")).Complete;
    }
    public Task<(long ElapsedMs, bool Complete)> RevokeCheckedAsync(string reason)
    {
        Interlocked.Increment(ref _stopGeneration);
        return RevokeForAsync(reason, null);
    }

    private async Task<(long ElapsedMs, bool Complete)> RevokeForAsync(string reason, IGatewayProcessSession? expected)
    {
        await _revokeGate.WaitAsync().ConfigureAwait(false);
        try
        {
            lock (_stateLock)
                if (expected != null && !ReferenceEquals(_gatewaySession, expected)) return (0, true);
            return await RevokeCoreAsync(reason).ConfigureAwait(false);
        }
        finally { _revokeGate.Release(); }
    }

    private async Task<(long ElapsedMs, bool Complete)> RevokeCoreAsync(string reason)
    {
        var sw = Stopwatch.StartNew();

        IGatewayProcessSession? gw;
        string? fp;
        CancellationTokenSource? routeCts;
        string? desktopSid;

        lock (_stateLock)
        {
            gw = _gatewaySession ?? _pendingExit;
            fp = _fingerprint;
            routeCts = _activeRouteCts;

            _gatewaySession = null;
            _verifiedRoute = null;
            _runId = null;
            _restoringRules = false;
            _skippedRules = [];
            _reverify = null;
            desktopSid = _desktopProxySid;
            _desktopProxySid = null;
            _activeWorkSid = null;
            _probeSources = [];
            _fingerprint = null;
            _activeRouteCts = null;
            _activePort = null;
            _measuredExit = null;
            _region = null;
            _verifiedAtUtc = null;
            _leaseExpiresUtc = null;
            _agreeingSources = 0;
            _lastTripReason = reason;
        }

        // Immediately cancel any slow in-flight probe or watchdog loop!
        try { routeCts?.Cancel(); } catch { }
        try { routeCts?.Dispose(); } catch { }

        // Execute WFP dynamic revoke AND Gateway trip+kill independently in parallel!
        var wfpTask = Task.Run(() => { try { _wfp.RevokeDynamicGrants(); } catch { } });
        var gwTask = Task.Run(async () =>
        {
            if (gw is null) return;
            try
            {
                if (!gw.HasExited && fp is not null)
                {
                    using var tCts = new CancellationTokenSource(250);
                    await gw.WriteLineAsync(JsonSerializer.Serialize(new { operation = "trip", fingerprint = fp, reason }, JsonOpts), tCts.Token);
                    _ = await gw.ReadLineAsync(250, tCts.Token);
                }
            }
            catch { }
            finally
            {
                try { gw.KillImmediate(); } catch { }
                // Keep the handle until exit has actually been observed.
            }
        });

        await Task.WhenAll(wfpTask, gwTask);
        if (desktopSid != null) DesktopProxy.Release(desktopSid);

        // CZ-12: Mandatory post-revocation verification (retry WFP revoke once if still active and record residual!)
        if (_wfp.HasActiveDynamicSession)
        {
            try { _wfp.RevokeDynamicGrants(); } catch { }
        }
        var wfpStillActive = _wfp.HasActiveDynamicSession;
        bool gwStillAlive;
        try { gwStillAlive = gw is { HasExited: false }; }
        catch { gwStillAlive = true; }
        lock (_stateLock) _pendingExit = gwStillAlive ? gw : null;
        if (!gwStillAlive) { try { gw?.Dispose(); } catch { } }
        if (wfpStillActive || gwStillAlive)
        {
            lock (_stateLock)
            {
                _lastTripReason = $"{reason}|revoke_residual(wfpActive={wfpStillActive},gwAlive={gwStillAlive})";
            }
        }

        sw.Stop();
        return (sw.ElapsedMilliseconds, !wfpStillActive && !gwStillAlive);
    }

    private void StartWatchdogLoop(CancellationTokenSource routeCts, IGatewayProcessSession gw)
    {
        var token = routeCts.Token;
        // Direct exceptions are outside the gateway's own TTL. Expire the WFP session independently of a slow probe.
        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                TimeSpan remaining;
                lock (_stateLock)
                {
                    if (!ReferenceEquals(gw,_gatewaySession) || !_leaseExpiresUtc.HasValue) return;
                    remaining = _leaseExpiresUtc.Value - DateTimeOffset.UtcNow;
                }
                if (remaining <= TimeSpan.Zero) { await RevokeForAsync("lease_expired",gw); return; }
                await Task.Delay(remaining > TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : remaining,token);
            }
        },token);
        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(_watchdogIntervalMs, token);
                    var res = await RunLiveReverifyAsync(token);
                    if (!res.Ok)
                    {
                        await RevokeForAsync("watchdog_reverify_failed:" + res.Code, gw);
                        break;
                    }
                }
                catch (OperationCanceledException)
                {
                    // If token was cancelled externally without trip, ensure revocation; if already revoked, idempotent!
                    if (_wfp.HasActiveDynamicSession)
                        await RevokeForAsync("watchdog_cancelled", gw);
                    break;
                }
                catch
                {
                    await RevokeForAsync("watchdog_exception", gw);
                    break;
                }
            }
        });
    }

    private static async Task<JsonDocument> SendGatewayCmdAsync(
        IGatewayProcessSession gw,
        string fp,
        string op,
        object? extra,
        int timeoutMs,
        CancellationToken ct)
    {
        if (gw.HasExited)
            throw new InvalidOperationException("网关进程已退出。");

        var dict = new Dictionary<string, object?> { ["operation"] = op, ["fingerprint"] = fp };
        if (extra is not null)
        {
            foreach (var p in extra.GetType().GetProperties())
                dict[char.ToLowerInvariant(p.Name[0]) + p.Name[1..]] = p.GetValue(extra);
        }

        await gw.WriteLineAsync(JsonSerializer.Serialize(dict, JsonOpts), ct);
        var line = await gw.ReadLineAsync(timeoutMs, ct);
        if (string.IsNullOrWhiteSpace(line))
            throw new TimeoutException($"网关操作 '{op}' 超时无响应（{timeoutMs}ms）。");
        return JsonDocument.Parse(line);
    }

    private sealed record ParsedProbeReply(bool Ok, string Code, string? ObservedExitIPv4, string? ObservedCountry, int AgreeingSources, ProbeSourceSnapshot[] Sources, string? RegionCode = null, string? Zone = null);

    private static ParsedProbeReply ParseProbeReply(JsonElement root, string? expected)
    {
        var ok = root.TryGetProperty("ok", out var okEl) && okEl.GetBoolean();
        var code = root.TryGetProperty("code", out var cEl) ? cEl.GetString() ?? "PROBE_FAILED" : "PROBE_FAILED";
        string? observedIp = null;
        string? observedCountry = null;
        var agreeing = 0;
        var sources = new List<ProbeSourceSnapshot>();

        if (root.TryGetProperty("probe", out var probeEl) && probeEl.ValueKind == JsonValueKind.Object)
        {
            if (probeEl.TryGetProperty("agreeingSources", out var agEl)) agreeing = agEl.GetInt32();
            if (probeEl.TryGetProperty("observedExitIPv4", out var oipEl)) observedIp = oipEl.GetString();
            if (probeEl.TryGetProperty("observedCountry", out var ocEl)) observedCountry = ocEl.GetString();

            if (probeEl.TryGetProperty("sources", out var srcArr) && srcArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var s in srcArr.EnumerateArray())
                {
                    var sOk = s.TryGetProperty("ok", out var sok) && sok.GetBoolean();
                    var sIp = s.TryGetProperty("observedIp", out var sip) ? sip.GetString() : null;
                    var sCountry = s.TryGetProperty("observedCountry", out var sc) ? sc.GetString() : null;
                    var sUrl = s.TryGetProperty("url", out var su) ? su.GetString() ?? "" : "";
                    var sOrigin = s.TryGetProperty("origin", out var so) ? so.GetString() ?? "" : "";
                    var sErr = s.TryGetProperty("error", out var se) ? se.GetString() : null;
                    int? elapsed = sOk && s.TryGetProperty("elapsedMs", out var ms) && ms.ValueKind == JsonValueKind.Number && ms.TryGetInt32(out var n) && n > 0 ? n : null;
                    sources.Add(new ProbeSourceSnapshot(sUrl, sOrigin, sOk, sIp, sCountry, sErr, elapsed));

                    if (string.IsNullOrWhiteSpace(observedIp) && sOk && !string.IsNullOrWhiteSpace(sIp))
                        observedIp = sIp;
                    if (string.IsNullOrWhiteSpace(observedCountry) && sOk && !string.IsNullOrWhiteSpace(sCountry))
                        observedCountry = sCountry;
                }
            }
        }

        if (ok)
        {
            var successes = sources.Where(s => s.Ok).ToArray();
            var origins = successes.Select(s => s.Origin).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (observedIp != expected || !IsolationPolicy.TryParsePublicIPv4(observedIp, out _) ||
                origins < ProductConstants.MinimumAgreeingExitProbes || agreeing != origins ||
                successes.Any(s => s.ObservedIp != observedIp || string.IsNullOrWhiteSpace(s.Origin)))
                return new(false, "PROBE_EVIDENCE_MISMATCH", null, null, 0, [.. sources]);
        }
        string? country = null, zone = null;
        if (ok && probeEl.TryGetProperty("region", out var geo) && geo.ValueKind == JsonValueKind.Object &&
            geo.TryGetProperty("ip", out var ip) && ip.GetString() == observedIp &&
            geo.TryGetProperty("country", out var cc) && cc.GetString() is { Length: 2 } validCode && validCode.All(char.IsAsciiLetter) &&
            geo.TryGetProperty("zone", out var tz) && tz.GetString() is { Length: > 2 and <= 70 } validZone &&
            validZone.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '+'))
        {
            country = validCode;
            zone = validZone;
        }
        return new ParsedProbeReply(ok, code, observedIp, observedCountry, agreeing, [.. sources], country, zone);
    }

    private static string BuildNicFingerprint(AdapterSnapshot nic) =>
        $"{nic.IfIndex}|{string.Join(",", nic.IPv4Addresses)}|{string.Join(",", nic.GatewayIPv4s)}|{string.Join(",", nic.DnsIPv4s)}";

    public void Dispose()
    {
        _ = EmergencyTripAndRevokeAsync("dispose").GetAwaiter().GetResult();
        _wfp.Dispose();
        _startStopGate.Dispose();
    }
}
