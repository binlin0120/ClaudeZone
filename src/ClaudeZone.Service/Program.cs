using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Service;

public sealed record ServiceLaunchOptions(
    string PipeName,
    string? WorkspaceId,
    string? ManifestPath,
    string? ManifestDir,
    uint? AuthorizedSessionId,
    string? GatewayExePath,
    string? VaultDir, bool AutoWorkSession);

/// <summary>
/// Single-Owner Policy Service (R3: CZ-04, CZ-07, CZ-08, CZ-10, CZ-12, CZ-16, CZ-25, CZ-38, CZ-42, CZ-43):
/// - Sole owner of WFP Dynamic sessions AND the restricted low-privilege Go Gateway process;
/// - Uses ManagedRouteOrchestrator with lock-free emergency kill-switch, gateway crash listener, and NIC change revoke;
/// - Uses unified ProductConstants.ProtectedSecretsDirectory DPAPI vault (CZ-43);
/// - Returns strongly-typed ServiceStatusSnapshot &amp; LaunchAuthorizationSnapshot contracts (CZ-25, CZ-42);
/// - Parses --workspace-id / --manifest / --pipe / --work-session / --gateway-exe / --vault-dir AND strictly rejects unknown args (CZ-38)!
/// </summary>
internal static class Program
{
    private const int MaxRequestBytes = 65536;
    private const int RequestIoTimeoutMs = 5000;

    private static readonly JsonSerializerOptions JsonOpts = PolicyPipeClient.JsonOpts;

    public static bool TryParseArgs(string[] args, out ServiceLaunchOptions? options, out string? error, out bool showHelp)
    {
        options = null;
        error = null;
        showHelp = false;

        var pipeName = ProductConstants.PipeName;
        string? workspaceId = null;
        string? manifestDir = null;
        string? manifestPath = null;
        uint? authorizedSessionId = null;
        var autoWorkSession = false;
        string? gatewayExePath = null;
        string? vaultDir = null;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg is "--help" or "-h" or "--version")
            {
                showHelp = true;
                return true;
            }
            if (arg == "--pipe")
            {
                if (i + 1 >= args.Length) { error = "参数 --pipe 缺少值。"; return false; }
                pipeName = args[++i];
            }
            else if (arg == "--workspace-id")
            {
                if (i + 1 >= args.Length) { error = "参数 --workspace-id 缺少值。"; return false; }
                workspaceId = args[++i];
            }
            else if (arg == "--manifest-dir")
            {
                if (i + 1 >= args.Length) { error = "参数 --manifest-dir 缺少值。"; return false; }
                manifestDir = args[++i];
            }
            else if (arg == "--manifest")
            {
                if (i + 1 >= args.Length) { error = "参数 --manifest 缺少值。"; return false; }
                manifestPath = args[++i];
            }
            else if (arg == "--auto-work-session") autoWorkSession = true;
            else if (arg == "--work-session")
            {
                if (i + 1 >= args.Length || !uint.TryParse(args[++i], out var sid))
                {
                    error = "参数 --work-session 需要无符号整数 SessionId。";
                    return false;
                }
                authorizedSessionId = sid;
            }
            else if (arg == "--gateway-exe")
            {
                if (i + 1 >= args.Length) { error = "参数 --gateway-exe 缺少值。"; return false; }
                gatewayExePath = args[++i];
            }
            else if (arg == "--vault-dir")
            {
                if (i + 1 >= args.Length) { error = "参数 --vault-dir 缺少值。"; return false; }
                vaultDir = args[++i];
            }
            else
            {
                error = $"未知参数：{arg}。请运行 --help 查看支持的参数列表。";
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(workspaceId) && !string.IsNullOrWhiteSpace(manifestPath))
        {
            error = "--workspace-id 与 --manifest 不能同时指定，请二选一。";
            return false;
        }

        if (autoWorkSession && (authorizedSessionId != null || string.IsNullOrWhiteSpace(workspaceId)))
        {
            error = "自动识别专用账户会话需要指定工作区，且不能同时指定固定会话。";
            return false;
        }
        options = new ServiceLaunchOptions(pipeName, workspaceId, manifestPath, manifestDir, authorizedSessionId, gatewayExePath, vaultDir, autoWorkSession);
        return true;
    }

    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (!TryParseArgs(args, out var opts, out var parseErr, out var showHelp))
        {
            Console.Error.WriteLine($"[参数错误] {parseErr}");
            PrintUsage();
            return 2;
        }

        if (showHelp || opts is null)
        {
            PrintUsage();
            return 0;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        var manifestStore = new WorkspaceManifestStore(
            opts.ManifestDir ?? (opts.ManifestPath is not null ? Path.GetDirectoryName(opts.ManifestPath) : null));
        WorkspaceManifest? activeManifest = null;

        try
        {
            if (!string.IsNullOrWhiteSpace(opts.ManifestPath))
            {
                activeManifest = manifestStore.LoadAndVerify(opts.ManifestPath);
            }
            else if (!string.IsNullOrWhiteSpace(opts.WorkspaceId))
            {
                activeManifest = manifestStore.TryLoadByWorkspaceId(opts.WorkspaceId);
                if (activeManifest is null)
                {
                    Console.Error.WriteLine($"[启动拦截] 未在清单目录 '{manifestStore.ManifestDirectory}' 中找到工作区 '{opts.WorkspaceId}' 的可信签名清单。");
                    return 3;
                }
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[清单验签失败] {Redaction.SafeError(ex)}");
            return 3;
        }

        var resolvedGatewayExe = opts.GatewayExePath ?? Path.Combine(AppContext.BaseDirectory, "ClaudeZone.Gateway.exe");
        // CZ-43: Single unified DPAPI credential vault across CLI, Service, and WPF!
        var vaultDir = string.IsNullOrWhiteSpace(opts.VaultDir) ? ProductConstants.ProtectedSecretsDirectory : opts.VaultDir;
        var vault = new DpapiSecretVault(vaultDir);

        using var orchestrator = new ManagedRouteOrchestrator(resolvedGatewayExe, vault,
            ruleDirectory: manifestStore.ManifestDirectory,
            reloadManifest: () => !string.IsNullOrWhiteSpace(opts.ManifestPath)
                ? manifestStore.LoadAndVerify(opts.ManifestPath)
                : activeManifest == null ? null : manifestStore.TryLoadByWorkspaceId(activeManifest.WorkspaceId));

        Console.WriteLine($"[{DateTimeOffset.Now:HH:mm:ss}] {BuildInfo.Banner("Policy Service")} 已启动。");
        Console.WriteLine($"[{DateTimeOffset.Now:HH:mm:ss}] 命名管道: \\\\.\\pipe\\{opts.PipeName}（Token SID + SessionId + WorkspaceId + Elevation RBAC，单请求上限 64KB/5s）");
        Console.WriteLine($"[{DateTimeOffset.Now:HH:mm:ss}] 统一凭据库: {vault.VaultDirectory}");
        if (activeManifest is not null)
            Console.WriteLine($"[{DateTimeOffset.Now:HH:mm:ss}] 已绑定可信工作区清单: {activeManifest.WorkspaceId} (WorkSID={activeManifest.WorkSid}, State={activeManifest.LifecycleState})");
        else
            Console.WriteLine($"[{DateTimeOffset.Now:HH:mm:ss}] 未绑定工作区清单：非管理员标准请求将默认全部拒绝（CZ-16）。");

        try
        {
            await RunConcurrentPipeServerAsync(opts.PipeName, activeManifest, opts.AuthorizedSessionId, opts.AutoWorkSession, vault, orchestrator, cts.Token);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"[管道监听失败] {ex.GetType().Name} (0x{ex.HResult:X8})。已停止接收连接，请核对服务运行身份与管道访问权限。");
            return 4;
        }
        finally
        {
            await orchestrator.EmergencyTripAndRevokeAsync("service_shutdown");
            Console.WriteLine($"[{DateTimeOffset.Now:HH:mm:ss}] 策略服务已停止，已执行动态授权与网关清理流程。");
        }
        return 0;
    }

    private static void PrintUsage()
    {
        Console.WriteLine(BuildInfo.Banner("Policy Service"));
        Console.WriteLine($"用法: ClaudeZone.Service.exe [--pipe {ProductConstants.PipeName}] [--workspace-id <工作区ID> | --manifest <可信清单路径>] [--manifest-dir <目录>] [--work-session <SessionId> | --auto-work-session] [--gateway-exe <网关路径>] [--vault-dir <凭据库目录>]");
    }

    private static async Task RunConcurrentPipeServerAsync(
        string pipeName,
        WorkspaceManifest? manifest,
        uint? authorizedWorkSessionId, bool autoWorkSession,
        DpapiSecretVault vault,
        ManagedRouteOrchestrator orchestrator,
        CancellationToken ct)
    {
        SecurityIdentifier? workSidObj = manifest is not null ? new SecurityIdentifier(manifest.WorkSid) : null;
        var pipeSecurity = PipeSecurityHelper.CreateRestrictedPipeSecurity(workSidObj);
        var authCtx = new PipeServerAuthContext(manifest?.WorkSid, authorizedWorkSessionId, manifest?.WorkspaceId);

        while (!ct.IsCancellationRequested)
        {
            var server = PipeSecurityHelper.CreatePolicyListener(pipeName, pipeSecurity);

            try
            {
                await server.WaitForConnectionAsync(ct);
            }
            catch
            {
                await server.DisposeAsync();
                throw;
            }

            // Handle each client concurrently with strict per-request timeout & byte cap (CZ-16)
            // Always enter the delegate to dispose an accepted connection during cancellation.
            _ = Task.Run(async () =>
            {
                await using var conn = server;
                using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                reqCts.CancelAfter(RequestIoTimeoutMs);

                PolicyPipeResponse response;
                var shutdownRequested = false;

                try
                {
                    var caller = PipeSecurityHelper.InspectClientIdentity(conn);
                    var line = await ReadBoundedLineAsync(conn, MaxRequestBytes, reqCts.Token);

                    if (string.IsNullOrWhiteSpace(line))
                    {
                        response = new PolicyPipeResponse(false, "INVALID_REQUEST", "请求为空或超限。");
                    }
                    else
                    {
                        var req = JsonSerializer.Deserialize<PolicyPipeRequest>(line, JsonOpts);
                        if (req is null)
                        {
                            response = new PolicyPipeResponse(false, "INVALID_JSON", "无法解析请求 JSON。");
                        }
                        else
                        {
                            // CZ-16: Check SID + SessionId + WorkspaceId + Elevation RBAC!
                            var binding = autoWorkSession
                                ? PolicyRbacAuthorizer.BindActiveDesktop(authCtx, caller, ClaudeZone.Core.Environment.InteractiveLogon.Read)
                                : authCtx;
                            (response, shutdownRequested) = await PolicyRbacAuthorizer.DispatchAsync(caller, req, binding,
                                accepted => HandleAuthorizedRequestAsync(accepted, caller, manifest, binding.AuthorizedWorkSessionId, vault, orchestrator, ct));
                            if (!response.Ok)
                                Console.WriteLine($"[DENY] PID={caller.ProcessId} Session={caller.SessionId} Op={req.Operation} Code={response.Code}");
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    response = new PolicyPipeResponse(false, "REQUEST_TIMEOUT", "单请求超时已被服务端断开。");
                }
                catch (Exception ex)
                {
                    response = new PolicyPipeResponse(false, "SERVICE_ERROR", Redaction.SafeError(ex));
                }

                try
                {
                    using var writeCts = new CancellationTokenSource(RequestIoTimeoutMs);
                    var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(response, JsonOpts) + "\n");
                    await conn.WriteAsync(bytes, writeCts.Token);
                    await conn.FlushAsync(writeCts.Token);
                }
                catch { }

                if (shutdownRequested)
                {
                    System.Environment.Exit(0);
                }
            }, CancellationToken.None);
        }
    }

    private static async Task<string?> ReadBoundedLineAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var buf = new byte[1];
        using var ms = new MemoryStream();
        while (ms.Length < maxBytes)
        {
            var n = await stream.ReadAsync(buf.AsMemory(0, 1), ct);
            if (n == 0) break;
            if (buf[0] == (byte)'\n') break;
            ms.WriteByte(buf[0]);
        }
        return ms.Length == 0 ? null : Encoding.UTF8.GetString(ms.ToArray()).TrimEnd('\r');
    }

    private static async Task<(PolicyPipeResponse Response, bool Shutdown)> HandleAuthorizedRequestAsync(
        PolicyPipeRequest req,
        PipeCallerIdentity caller,
        WorkspaceManifest? manifest,
        uint? authorizedWorkSessionId,
        DpapiSecretVault vault,
        ManagedRouteOrchestrator orchestrator,
        CancellationToken ct)
    {
        switch (req.Operation)
        {
            case PolicyOperation.SetApplicationRule:
                return (orchestrator.SetApplicationRule(caller,manifest,req),false);
            case PolicyOperation.GetStatus:
                {
                    // CZ-42: Strongly-typed ServiceStatusSnapshot shared between Service, CLI, and WPF!
                    var snapshot = orchestrator.BuildStatusSnapshot(caller, manifest, authorizedWorkSessionId);
                    var payload = JsonSerializer.SerializeToElement(snapshot, JsonOpts);
                    return (new PolicyPipeResponse(true, "OK", "状态读取成功。", payload), false);
                }

            case PolicyOperation.RequestLaunchAuthorization:
                {
                    // CZ-25: Live authoritative server-side launch authorization gate!
                    var auth = orchestrator.EvaluateLaunchAuthorization(caller, manifest, req);
                    var payload = JsonSerializer.SerializeToElement(auth, JsonOpts);
                    return (new PolicyPipeResponse(auth.Allowed, auth.Allowed ? "LAUNCH_ALLOWED" : "LAUNCH_DENIED", auth.Summary, payload), false);
                }

            case PolicyOperation.TriggerReverify:
                {
                    var probeResult = await orchestrator.RunLiveReverifyAsync(ct);
                    var payload = JsonSerializer.SerializeToElement(probeResult, JsonOpts);
                    return (new PolicyPipeResponse(probeResult.Ok, probeResult.Code, probeResult.Message, payload), false);
                }

            case PolicyOperation.CheckSharedFolderAcl:
            case PolicyOperation.RepairSharedFolderAcl:
                {
                    // CZ-07: NEVER read path or SIDs from client request! Strictly resolve from verified server manifest!
                    if (manifest is null)
                        return (new PolicyPipeResponse(false, "NO_VERIFIED_MANIFEST", "服务端未绑定可信工作区清单，拒绝执行目录审计或修复。"), false);

                    var applyRepair = req.Operation == PolicyOperation.RepairSharedFolderAcl;
                    var audit = SharedFolderIsolator.AuditAndRepairSharedFolder(
                        manifest.SharedFolderPath,
                        new SecurityIdentifier(manifest.MainSid),
                        new SecurityIdentifier(manifest.WorkSid),
                        applyRepair);

                    var payload = JsonSerializer.SerializeToElement(audit, JsonOpts);
                    return (new PolicyPipeResponse(audit.VerifiedAfterRepair, audit.VerifiedAfterRepair ? "OK" : "ACL_DRIFT_FOUND",
                        applyRepair ? "共享目录 ACL 修复并二次全量复核完成。" : "共享目录句柄核验审计完成。", payload), false);
                }

            case PolicyOperation.StoreRouteSecret:
                {
                    // CZ-43: Admin stores route credential directly into unified service DPAPI vault!
                    if (string.IsNullOrWhiteSpace(req.CredentialSecretId))
                        return (new PolicyPipeResponse(false, "INVALID_SECRET_REQUEST", "写入凭据必须提供 credentialSecretId。"), false);
                    var savedPath = vault.StoreRouteSecret(new RouteCredentialSecret(
                        SecretId: req.CredentialSecretId,
                        FirstHopUsername: req.SecretFirstUsername,
                        FirstHopPassword: req.SecretFirstPassword,
                        FinalHopUsername: req.SecretFinalUsername,
                        FinalHopPassword: req.SecretFinalPassword,
                        UpdatedUtc: DateTimeOffset.UtcNow));
                    var data = JsonSerializer.SerializeToElement(new { secretId = req.CredentialSecretId, vaultDirectory = vault.VaultDirectory, saved = !string.IsNullOrEmpty(savedPath) }, JsonOpts);
                    return (new PolicyPipeResponse(true, "OK", $"凭据 '{req.CredentialSecretId}' 已写入统一 DPAPI 保护库。", data), false);
                }

            case PolicyOperation.DeleteRouteSecret:
                {
                    if (string.IsNullOrWhiteSpace(req.CredentialSecretId))
                        return (new PolicyPipeResponse(false, "INVALID_SECRET_REQUEST", "删除凭据必须提供 credentialSecretId。"), false);
                    var deleted = vault.DeleteRouteSecret(req.CredentialSecretId);
                    var data = JsonSerializer.SerializeToElement(new { secretId = req.CredentialSecretId, deleted }, JsonOpts);
                    return (new PolicyPipeResponse(true, "OK", deleted ? $"凭据 '{req.CredentialSecretId}' 已从统一 DPAPI 保护库移除。" : $"凭据 '{req.CredentialSecretId}' 不存在。", data), false);
                }

            case PolicyOperation.InstallPersistentWfp:
                {
                    if (manifest is null)
                        return (new PolicyPipeResponse(false, "NO_VERIFIED_MANIFEST", "必须先加载可信工作区清单。"), false);
                    var (v4, v6) = WfpPolicyEngine.InstallPersistentWorkAccountBlock(new SecurityIdentifier(manifest.WorkSid));
                    var data = JsonSerializer.SerializeToElement(new { ipv4FilterId = v4, ipv6FilterId = v6 }, JsonOpts);
                    return (new PolicyPipeResponse(true, "OK", "已按目标 SID 写入持久 WFP 阻断规则（不覆盖其他 SID）。", data), false);
                }

            case PolicyOperation.StartManagedRoute:
                {
                    if (manifest is null)
                        return (new PolicyPipeResponse(false, "NO_VERIFIED_MANIFEST", "必须先加载可信工作区清单才允许启动受管线路。"), false);
                    var res = await orchestrator.StartRouteStrictOrderAsync(manifest, req, ct);
                    return (res, false);
                }

            case PolicyOperation.TripKillSwitch:
            case PolicyOperation.StopManagedRoute:
                {
                    // CZ-12: Lock-free emergency revocation — NEVER blocks behind slow probes!
                    var (tripMs, complete) = await orchestrator.RevokeCheckedAsync(req.Reason ?? req.Operation.ToString());
                    var data = JsonSerializer.SerializeToElement(new { elapsedMs = tripMs }, JsonOpts);
                    if (!complete) return (new PolicyPipeResponse(false, "REVOKE_INCOMPLETE", "动态会话或网关仍有残留，停止未确认，请核对后再启动。", data), false);
                    return (new PolicyPipeResponse(true, "OK", $"已完成双侧独立撤权（WFP 动态撤销 + 网关熔断关闭，耗时 {tripMs} ms）。", data), false);
                }

            case PolicyOperation.ShutdownService:
                if (!await orchestrator.PrepareShutdownAsync())
                    return (new PolicyPipeResponse(false, "REVOKE_INCOMPLETE", "未确认完全撤权，保留服务供重试。"), false);
                return (new PolicyPipeResponse(true, "OK", "动态会话和网关已关闭，策略服务正在退出。"), true);

            default:
                return (new PolicyPipeResponse(false, "UNSUPPORTED_OPERATION", "不支持的操作。"), false);
        }
    }
}
