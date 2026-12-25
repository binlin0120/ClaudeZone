using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.SystemCheck;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Core.Ipc;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum PolicyOperation
{
    // Read-only / Standard-account permitted operations (strictly bound to server's verified manifest & session!)
    GetStatus,
    TriggerReverify,
    CheckSharedFolderAcl,
    RequestLaunchAuthorization,

    // Zero-side-effect RBAC self-test probe (CZ-08: NEVER modifies WFP even if called as admin!)
    ProbeAdminRbac,

    // Strictly Admin-Elevated ONLY operations (Standard account ALWAYS DENIED!)
    InstallPersistentWfp,
    StoreRouteSecret,
    DeleteRouteSecret,
    StartManagedRoute,
    StopManagedRoute,
    TripKillSwitch,
    RepairSharedFolderAcl,
    CleanupWorkspace,
    ShutdownService,
    SetApplicationRule
}

public sealed record PolicyPipeRequest(
    PolicyOperation Operation,
    string? WorkspaceId = null,
    string? RouteId = null,
    string? FirstHopUriRedactedOrHost = null,
    string? FirstHopProtocol = null,
    ushort? FirstHopPort = null,
    string? FinalHopProtocol = null,
    string? FinalHopHost = null,
    ushort? FinalHopPort = null,
    string? CredentialSecretId = null,
    string? ExpectedExitIPv4 = null,
    ushort? GatewayPort = null,
    uint? PhysicalIfIndex = null,
    string? Reason = null,
    // Managed credential vault payload (sent ONLY over ACL-restricted local pipe, NEVER logged or passed via CLI args! — CZ-43)
    string? SecretFirstUsername = null,
    string? SecretFirstPassword = null,
    string? SecretFinalUsername = null,
    string? SecretFinalPassword = null,
    // Launch readiness query payload (CZ-25)
    string? LaunchPurposeName = null,
    string? WorkingDirectory = null,
    string? ModeName = null,
    bool? TimeZoneCompliant = null,
    bool PrepareClaudeDesktop = false,
    AppRule? ApplicationRule = null, string? ExpectedRun = null, bool RememberRule = false);

public sealed record PolicyPipeResponse(
    bool Ok,
    string Code,
    string Message,
    JsonElement? Data = null);

public sealed record PipeServerAuthContext(
    string? AuthorizedWorkSid,
    uint? AuthorizedWorkSessionId,
    string? AuthorizedWorkspaceId,
    bool RequireSessionBindingForStandard = true);

// ==================== Shared Strongly-Typed IPC DTOs (CZ-14, CZ-25, CZ-27, CZ-42) ====================

public sealed record ProbeSourceSnapshot(
    string Url,
    string Origin,
    bool Ok,
    string? ObservedIp,
    string? ObservedCountry,
    string? Error,
    int? ElapsedMs = null);

public sealed record LiveRouteSnapshot(
    bool Active,
    bool GatewayRunning,
    bool IsLeaseCurrentlyValid,
    string? RouteId,
    ushort? ListenPort,
    uint? PhysicalIfIndex,
    string? MeasuredExitIPv4,
    string? ExpectedExitIPv4,
    string? ObservedCountry,
    int AgreeingProbeSources,
    int RequiredProbeSources,
    ProbeSourceSnapshot[] ProbeSources,
    DateTimeOffset? VerifiedAtUtc,
    DateTimeOffset? LeaseExpiresUtc,
    string? LastTripReason,
    string? RunId = null,
    int? GatewayProcessId = null,
    string? ObservedTimeZone = null);

public sealed record ServiceStatusSnapshot(
    string Product,
    string Version,
    string Commit,
    int ServerProcessId,
    bool CallerElevated,
    uint CallerSessionId,
    bool WorkspaceBound,
    string? WorkspaceId,
    string? AuthorizedWorkSid,
    uint? AuthorizedWorkSessionId,
    string? SharedFolderPath,
    WfpAuditSnapshot WfpAudit,
    LiveRouteSnapshot LiveRoute,
    UnifiedEvidenceSnapshot Evidence,
    WindowsEditionReport Edition,
    HostNetworkReport HostNetwork,
    DateTimeOffset CapturedUtc, AppRule[]? ApplicationRules = null, int? VerifiedCoworkServices = null, AppRule[]? SkippedApplicationRules = null);

public sealed record LaunchAuthorizationSnapshot(
    bool Allowed,
    string Purpose,
    ushort AuthoritativeGatewayPort,
    string? BoundWorkSid,
    string? MeasuredExitIPv4,
    DateTimeOffset? LeaseExpiresUtc,
    string[] BlockingReasons,
    string Summary,
    string? RunId = null);

public sealed record ReverifyResultSnapshot(
    bool Ok,
    string Code,
    string Message,
    LiveRouteSnapshot Snapshot);

/// <summary>
/// Hardened RBAC policy gate (CZ-07, CZ-08, CZ-16):
/// - Admin operations require true elevated BuiltinAdministrators token;
/// - Standard user operations require matching AuthorizedWorkSid (default-DENY if unbound!),
///   matching AuthorizedWorkspaceId when specified in request, AND matching AuthorizedWorkSessionId when required;
/// - ProbeAdminRbac tests admin enforcement with ZERO side effects!
/// </summary>
public static class PolicyRbacAuthorizer
{
    // Explicitly enabled by desktop setup. Resolve per request: a disconnected or replaced
    // Windows logon cannot inherit a previous interactive grant.
    public static PipeServerAuthContext BindActiveDesktop(PipeServerAuthContext context, PipeCallerIdentity caller,
        Func<uint, ClaudeZone.Core.Environment.InteractiveLogon?> read)
    {
        if (context.AuthorizedWorkSessionId != null || caller.IsElevatedAdmin || caller.SessionId == 0 ||
            string.IsNullOrWhiteSpace(context.AuthorizedWorkspaceId) || string.IsNullOrWhiteSpace(context.AuthorizedWorkSid) ||
            !string.Equals(context.AuthorizedWorkSid, caller.UserSid, StringComparison.OrdinalIgnoreCase)) return context;
        var active = read(caller.SessionId);
        return active is { LogonFileTime: > 0 } && active.SessionId == caller.SessionId &&
            string.Equals(active.Sid, caller.UserSid, StringComparison.OrdinalIgnoreCase)
            ? context with { AuthorizedWorkSessionId = active.SessionId } : context;
    }

    public static Task<(PolicyPipeResponse Response, bool Shutdown)> DispatchAsync(
        PipeCallerIdentity caller, PolicyPipeRequest request, PipeServerAuthContext context,
        Func<PolicyPipeRequest, Task<(PolicyPipeResponse Response, bool Shutdown)>> handle)
    {
        var (allowed, code, reason) = Authorize(caller, request, context);
        if (!allowed || request.Operation == PolicyOperation.ProbeAdminRbac)
            return Task.FromResult((new PolicyPipeResponse(allowed, code, reason), false));
        return handle(request);
    }

    private static readonly HashSet<PolicyOperation> StandardAllowedOperations =
    [
        PolicyOperation.GetStatus,
        PolicyOperation.TriggerReverify,
        PolicyOperation.CheckSharedFolderAcl,
        PolicyOperation.RequestLaunchAuthorization
    ];

    public static (bool Allowed, string Code, string Reason) Authorize(
        PipeCallerIdentity caller,
        PolicyOperation operation,
        PipeServerAuthContext context) =>
        Authorize(caller, new PolicyPipeRequest(operation), context);

    public static (bool Allowed, string Code, string Reason) Authorize(
        PipeCallerIdentity caller,
        PolicyPipeRequest request,
        PipeServerAuthContext context)
    {
        // An explicit target is a precondition, independent of caller privileges.
        // Omission means the current service (including emergency trip); blank is never omission.
        if (request.WorkspaceId is { } target && caller.IsElevatedAdmin)
        {
            if (string.IsNullOrWhiteSpace(target) || string.IsNullOrWhiteSpace(context.AuthorizedWorkspaceId) ||
                !string.Equals(target, context.AuthorizedWorkspaceId, StringComparison.OrdinalIgnoreCase))
                return (false, "RBAC_DENIED_WORKSPACE_MISMATCH", "请求目标与服务绑定的工作区不一致，未执行操作。");
        }
        if (caller.IsElevatedAdmin)
        {
            if (request.Operation == PolicyOperation.ProbeAdminRbac)
                return (true, "ADMIN_DRYRUN_WOULD_ALLOW", "RBAC 预检（零副作用）：当前为管理员提权会话，未改动任何规则。");
            return (true, "OK", "管理员提权会话已通过鉴权。");
        }

        if (!StandardAllowedOperations.Contains(request.Operation))
        {
            return (
                false,
                "RBAC_DENIED_ADMIN_REQUIRED",
                $"权限拒绝：操作 '{request.Operation}' 仅允许管理员提权会话执行，标准账户无权修改 WFP 规则、线路、凭据或系统设置。");
        }

        if (string.IsNullOrWhiteSpace(context.AuthorizedWorkSid) || string.IsNullOrWhiteSpace(context.AuthorizedWorkspaceId))
        {
            return (
                false,
                "RBAC_DENIED_UNBOUND_SERVICE",
                "权限拒绝：策略服务尚未绑定受管工作区与 SID，默认拒绝非管理员请求。");
        }

        if (!string.Equals(caller.UserSid, context.AuthorizedWorkSid, StringComparison.OrdinalIgnoreCase))
        {
            return (
                false,
                "RBAC_DENIED_UNKNOWN_SID",
                "权限拒绝：当前非管理员调用方不属于已授权专用工作账户。");
        }

        if (request.WorkspaceId is not null &&
            !string.Equals(request.WorkspaceId, context.AuthorizedWorkspaceId, StringComparison.OrdinalIgnoreCase))
        {
            return (
                false,
                "RBAC_DENIED_WORKSPACE_MISMATCH",
                $"权限拒绝：请求工作区（{request.WorkspaceId}）与服务当前绑定工作区（{context.AuthorizedWorkspaceId}）不匹配。");
        }

        if (context.AuthorizedWorkSessionId is { } expectedSession)
        {
            if (caller.SessionId != expectedSession)
            {
                return (
                    false,
                    "RBAC_DENIED_SESSION_MISMATCH",
                    $"权限拒绝：调用方会话（Session={caller.SessionId}）与已授权专用会话（Session={expectedSession}）不匹配。");
            }
        }
        else if (context.RequireSessionBindingForStandard && request.Operation != PolicyOperation.GetStatus)
        {
            return (
                false,
                "RBAC_DENIED_SESSION_UNBOUND",
                "权限拒绝：服务尚未绑定目标工作账户登录会话 ID，拒绝非只读标准用户操作。");
        }

        return (true, "OK", "标准账户受限只读/核验操作已放行。");
    }
}

/// <summary>
/// Shared strongly-typed client for CLI &amp; WPF App to communicate exclusively with single-owner ClaudeZone.Service (CZ-10, CZ-16, CZ-42).
/// </summary>
public static class PolicyPipeClient
{
    public static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafeHandle pipe, out uint serverProcessId);

    public static async Task<PolicyPipeResponse> SendAsync(
        PolicyPipeRequest request,
        string? pipeName = null,
        int timeoutMs = 5000,
        CancellationToken ct = default, int? expectedServerPid = null)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);

        // Request data access explicitly. Generic write also requests the server-only
        // FILE_CREATE_PIPE_INSTANCE bit on Windows named pipes.
        await using var client = new NamedPipeClientStream(".", pipeName ?? ProductConstants.PipeName,
            PipeAccessRights.ReadWrite, PipeOptions.Asynchronous,
            System.Security.Principal.TokenImpersonationLevel.Identification,
            HandleInheritability.None);
        await client.ConnectAsync(timeoutMs, cts.Token);

        // CZ-16: Verify we connected to a real local pipe server process (read server PID from kernel handle)
        uint kernelServerPid = 0;
        if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out kernelServerPid) || kernelServerPid == 0)
            return new PolicyPipeResponse(false, "SERVER_IDENTITY_UNVERIFIED", "无法通过内核句柄核验命名管道服务端进程身份。");

        if (expectedServerPid.HasValue && expectedServerPid.Value != kernelServerPid)
            return new PolicyPipeResponse(false, "SERVER_CHANGED", "策略服务已更换，拒绝发送。");
        var line = JsonSerializer.Serialize(request, JsonOpts) + "\n";
        var bytes = Encoding.UTF8.GetBytes(line);
        await client.WriteAsync(bytes, cts.Token);
        await client.FlushAsync(cts.Token);

        using var reader = new StreamReader(client, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        var replyLine = await reader.ReadLineAsync(cts.Token);
        if (string.IsNullOrWhiteSpace(replyLine))
            return new PolicyPipeResponse(false, "EMPTY_RESPONSE", "策略服务未返回响应。");

        var resp = JsonSerializer.Deserialize<PolicyPipeResponse>(replyLine, JsonOpts)
            ?? new PolicyPipeResponse(false, "INVALID_RESPONSE", "策略服务返回格式无效。");

        // Cross-check reported ServerProcessId when present in GetStatus payload
        if (resp.Ok && resp.Data is { ValueKind: JsonValueKind.Object } obj &&
            obj.TryGetProperty("serverProcessId", out var spidEl) && spidEl.TryGetInt32(out var reportedPid) &&
            reportedPid > 0 && (uint)reportedPid != kernelServerPid)
        {
            return new PolicyPipeResponse(false, "SERVER_IDENTITY_MISMATCH",
                $"安全拦截（CZ-16）：管道内核服务端 PID（{kernelServerPid}）与响应声明 PID（{reportedPid}）不一致！");
        }

        return resp;
    }

    public static async Task<(bool Ok, ServiceStatusSnapshot? Snapshot, string Message)> GetStatusAsync(
        string? pipeName = null,
        string? workspaceId = null,
        int timeoutMs = 2000,
        CancellationToken ct = default)
    {
        var resp = await SendAsync(new PolicyPipeRequest(PolicyOperation.GetStatus, WorkspaceId: workspaceId), pipeName, timeoutMs, ct);
        if (!resp.Ok || resp.Data is null)
            return (false, null, resp.Message);
        var snap = resp.Data.Value.Deserialize<ServiceStatusSnapshot>(JsonOpts);
        return snap is not null
            ? (true, snap, resp.Message)
            : (false, null, "无法反序列化 ServiceStatusSnapshot。");
    }

    public static async Task<(bool Ok, LaunchAuthorizationSnapshot? Auth, string Message)> RequestLaunchAuthorizationAsync(
        string purposeName,
        string modeName,
        string? workingDirectory,
        bool timeZoneCompliant,
        string? workspaceId = null,
        string? pipeName = null,
        int timeoutMs = 3000,
        CancellationToken ct = default, int? expectedServerPid = null, bool prepareClaudeDesktop = false)
    {
        var resp = await SendAsync(new PolicyPipeRequest(
            Operation: PolicyOperation.RequestLaunchAuthorization,
            WorkspaceId: workspaceId,
            LaunchPurposeName: purposeName,
            ModeName: modeName,
            WorkingDirectory: workingDirectory,
            TimeZoneCompliant: timeZoneCompliant, PrepareClaudeDesktop: prepareClaudeDesktop), pipeName, timeoutMs, ct, expectedServerPid);
        if (resp.Data is not null)
        {
            var auth = resp.Data.Value.Deserialize<LaunchAuthorizationSnapshot>(JsonOpts);
            if (auth is not null)
                return (resp.Ok && auth.Allowed, auth, auth.Summary);
        }
        return (false, null, resp.Message);
    }
}
