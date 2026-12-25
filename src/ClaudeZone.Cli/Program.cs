using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ClaudeZone.Core;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.SystemCheck;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Cli;

internal static class Program
{
    private static readonly JsonSerializerOptions PrettyJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private static readonly Dictionary<string, HashSet<string>> AllowedOptionsByCommand = new(StringComparer.OrdinalIgnoreCase)
    {
        ["manifest-check"] = new(["workspace-id", "manifest-dir"], StringComparer.OrdinalIgnoreCase),
        ["inspect"] = new(["json"], StringComparer.OrdinalIgnoreCase),
        ["store-route-secret"] = new(["secret-id", "first-user", "final-user", "vault-dir", "via-service", "pipe"], StringComparer.OrdinalIgnoreCase),
        ["provision-test-account"] = new(["workspace-id", "initiator-sid", "user", "shared-dir", "isolate-paths", "manifest-dir"], StringComparer.OrdinalIgnoreCase),
        ["start-gateway-session"] = new(["workspace-id", "first-hop", "final-hop", "exit-ip", "secret-id", "port", "if-index", "pipe"], StringComparer.OrdinalIgnoreCase),
        ["stop-gateway-session"] = new(["workspace-id", "pipe"], StringComparer.OrdinalIgnoreCase),
        ["trip-kill-switch"] = new(["workspace-id", "reason", "pipe"], StringComparer.OrdinalIgnoreCase),
        ["service-status"] = new(["workspace-id", "pipe"], StringComparer.OrdinalIgnoreCase),
        ["verify-work-isolation"] = new(["shared-dir", "expected-work-sid", "manifest", "manifest-dir", "main-dir", "denied-path", "gateway-port", "control-endpoint", "test-pipe", "workspace-id", "pipe"], StringComparer.OrdinalIgnoreCase),
        ["verify-main-isolation"] = new(["shared-dir", "gateway-port", "control-endpoint", "offline-lifecycle-only"], StringComparer.OrdinalIgnoreCase),
        ["audit-shared-acl"] = new(["workspace-id", "pipe", "shared-dir", "work-user", "repair"], StringComparer.OrdinalIgnoreCase),
        ["recover"] = new(["workspace-id", "confirm-trip"], StringComparer.OrdinalIgnoreCase),
        ["cleanup-all"] = new(["manifest", "workspace-id", "manifest-dir", "account-action", "delete-account", "unprotect-account", "delete-shared-dir", "purge-all-wfp", "confirm-destructive", "pipe"], StringComparer.OrdinalIgnoreCase)
    };

    private static readonly HashSet<string> BooleanFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "json", "via-service", "test-pipe", "repair", "delete-account", "unprotect-account", "delete-shared-dir", "purge-all-wfp", "offline-lifecycle-only"
    };

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WaitNamedPipeW(string lpNamedPipeName, uint nTimeOut);

    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length == 0 || args[0] is "--help" or "-h" or "help")
        {
            PrintUsage();
            return 0;
        }
        if (args[0] is "--version" or "-v" or "version")
        {
            Console.WriteLine(BuildInfo.Banner("CLI"));
            return 0;
        }

        if (args is ["desktop-configure", var sid, var workspace, var user, var folder, var restrictions, var mode, var ticket, var bounds])
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User?.Value != sid || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 8;
            try { return ClaudeZone.Core.Apps.DesktopRuntime.Launch(AppContext.BaseDirectory, false,
                [sid, workspace, user, folder, restrictions, mode, ticket, bounds]); }
            catch (Exception) { return 11; }
        }
        if (args is ["desktop-refresh", var workerSid, var session])
        {
            using var caller = WindowsIdentity.GetCurrent();
            using var self = Process.GetCurrentProcess();
            if (caller.User?.Value != workerSid || self.SessionId.ToString()!=session || self.SessionId==0 ||
                new WindowsPrincipal(caller).IsInRole(WindowsBuiltInRole.Administrator)) return 8;
            try
            {
                if (!Core.Apps.Upgrade.CloseLocalWindows()) return 12;
                return Core.Apps.DesktopRuntime.Launch(AppContext.BaseDirectory,false,afterUpdate:["0","idle"]);
            }
            catch (Exception) { return 11; }
        }
        if (args is ["desktop-check"] or ["desktop-launch"])
        {
            try { return ClaudeZone.Core.Apps.DesktopRuntime.Launch(AppContext.BaseDirectory, args[0] == "desktop-check"); }
            catch (Exception e) { Console.Error.WriteLine($"桌面入口失败 {e.Message}"); return 11; }
        }
        var cmd = args[0].ToLowerInvariant();
        if (!AllowedOptionsByCommand.TryGetValue(cmd, out var allowedOpts))
            return UnknownCommand(cmd);

        if (args.Length > 1 && args[1] is "--help" or "-h")
        {
            PrintUsage();
            return 0;
        }

        if (!TryParseOptionsStrict(args.Skip(1).ToArray(), allowedOpts, out var opts, out var parseError))
        {
            Console.Error.WriteLine($"[参数错误] {parseError}");
            return 2;
        }

        try
        {
            return cmd switch
            {
                "manifest-check" => CheckManifest(opts),
                "inspect" => RunInspect(opts),
                "store-route-secret" => await RunStoreRouteSecretAsync(opts),
                "provision-test-account" => RunProvisionTestAccount(opts),
                "start-gateway-session" => await RunStartGatewaySessionAsync(opts),
                "stop-gateway-session" => await RunStopGatewaySessionAsync(opts),
                "trip-kill-switch" => await RunTripKillSwitchAsync(opts),
                "service-status" => await RunServiceStatusAsync(opts),
                "verify-work-isolation" => await RunVerifyWorkIsolationAsync(opts),
                "verify-main-isolation" => await RunVerifyMainIsolationAsync(opts),
                "audit-shared-acl" => await RunAuditSharedAclAsync(opts),
                "recover" => await RecoverAsync(opts),
                "cleanup-all" => RunCleanupAll(opts),
                _ => UnknownCommand(cmd)
            };
        }
        catch (ArgumentException aex)
        {
            Console.Error.WriteLine($"[参数错误] {aex.Message}");
            return 2;
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[错误] {Redaction.SafeError(ex)}");
            Console.ResetColor();
            return 1;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine(BuildInfo.Banner("CLI"));
        Console.WriteLine("说明：所有在线线路控制与凭据管理统一收敛至单拥有者 ClaudeZone.Service 与统一 DPAPI 凭据库，所有未知参数严格返回退出码 2。");
        Console.WriteLine();
        Console.WriteLine("可用子命令：");
        Console.WriteLine("  desktop-check | desktop-launch");
        Console.WriteLine("  manifest-check --workspace-id <ID> [--manifest-dir <目录>]");
        Console.WriteLine("  1) inspect [--json]");
        Console.WriteLine("     [纯只读·零修改] 体检系统版本、当前身份、宿主网卡/TUN/Fake-IP、WFP 现状（严格区分无权读取与零规则）及暴露目录。");
        Console.WriteLine();
        Console.WriteLine("  2) store-route-secret --secret-id <凭据ID> [--first-user <首跳账号>] [--final-user <末跳账号>] [--via-service] [--pipe <管道>] [--vault-dir <目录>]");
        Console.WriteLine($"     [交互掩码录入·统一 DPAPI 库] 默认写入 {ProductConstants.ProtectedSecretsDirectory} 或经服务管道写入，严禁命令行传密。");
        Console.WriteLine();
        Console.WriteLine("  3) provision-test-account --workspace-id <ID> --user <新账户名> --shared-dir <新建空共享子目录> --isolate-paths <显式隔离路径或none> [--manifest-dir <目录>]");
        Console.WriteLine("     [需管理员·事务回滚·唯一清单预留] 先预留清单再建禁用态账户并先保护后启用，任一步失败全量回滚。");
        Console.WriteLine();
        Console.WriteLine("  4) start-gateway-session --workspace-id <ID> --first-hop <无密码URI> [--final-hop <无密码URI>] --exit-ip <IPv4> [--secret-id <ID>] [--port <端口>] [--if-index <索引>] [--pipe <管道>]");
        Console.WriteLine("     [需管理员·单拥有者服务] 启动低权限受控网关与三段式 WFP 放行；按 T 触发无锁双层熔断，Ctrl+C 安全停止。");
        Console.WriteLine();
        Console.WriteLine("  5) stop-gateway-session [--workspace-id <ID>] [--pipe <管道>]");
        Console.WriteLine("     trip-kill-switch [--workspace-id <ID>] [--reason <原因>] [--pipe <管道>]");
        Console.WriteLine("     service-status [--workspace-id <ID>] [--pipe <管道>]");
        Console.WriteLine();
        Console.WriteLine("  6) verify-work-isolation --shared-dir <共享目录> (--expected-work-sid <SID> | --manifest <清单>) [--main-dir <主目录>] [--denied-path <隔离目录>] [--gateway-port <端口>] [--control-endpoint <host:port>] [--test-pipe] [--workspace-id <ID>] [--pipe <管道>]");
        Console.WriteLine("     [必须在专用标准账户下运行·必须提供预期 SID 或清单核验身份]");
        Console.WriteLine();
        Console.WriteLine("  7) verify-main-isolation --shared-dir <共享目录> [--gateway-port <端口>] [--control-endpoint <host:port>]");
        Console.WriteLine();
        Console.WriteLine("  8) audit-shared-acl (--workspace-id <ID> [--pipe <管道>] | --shared-dir <共享目录> --work-user <账户名>) [--repair]");
        Console.WriteLine("     [检测/修复并二次全量复核] 推荐通过 --workspace-id 经由策略服务按可信清单执行。");
        Console.WriteLine();
        Console.WriteLine("     recover --workspace-id <ID> [--confirm-trip <重复ID>] （默认只读，确认仅熔断线路）");
        Console.WriteLine("  9) cleanup-all (--manifest <清单路径> | --workspace-id <ID>) [--manifest-dir <目录>] [--account-action keep-protected|disable|unprotect|delete] [--delete-account] [--unprotect-account] [--delete-shared-dir] [--purge-all-wfp] [--confirm-destructive YES] [--pipe <管道>]");
        Console.WriteLine("     [需管理员·全量只读预检门禁] 默认按工作区 SID 精准清理；任意预检失败零写入直接中止；删除账户先删户后撤防。");
    }

    private static int UnknownCommand(string cmd)
    {
        Console.Error.WriteLine($"未知子命令：{cmd}。请运行 --help 查看用法。");
        return 2;
    }

    private static int CheckManifest(Dictionary<string, string> opts)
    {
        var id = RequireOpt(opts, "workspace-id");
        var store = new WorkspaceManifestStore(opts.GetValueOrDefault("manifest-dir"));
        var path = store.GetManifestPath(id);
        var elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        int Report(string status, int code)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { id, path, elevated, checkedUtc = DateTimeOffset.UtcNow, status }));
            return code;
        }
        try
        {
            _ = File.GetAttributes(path); // File.Exists collapses access denied into false.
            var item = store.LoadAndVerify(path);
            if (item.WorkspaceId != id || item.LifecycleState != WorkspaceLifecycleState.Active)
                return Report("unexpected_identity_or_state", 5);
            if (WindowsAccountManager.ResolveLocalUserSid(item.WorkUsername).Value != item.WorkSid)
                return Report("account_mismatch", 5);
            return Report("verified_active", 0);
        }
        catch (FileNotFoundException) { return Report("missing", 3); }
        catch (DirectoryNotFoundException) { return Report("directory_missing", 3); }
        catch (UnauthorizedAccessException) { return Report("access_denied", 4); }
        catch (Exception) { return Report("verification_failed", 5); }
    }

    private static int RunInspect(Dictionary<string, string> opts)
    {
        var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        var isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
        var edition = WindowsEditionChecker.InspectCurrentHost();
        var hostNet = HostNetworkInspector.InspectCurrentHost();
        var exposed = SharedFolderIsolator.ScanExposedPersonalLocations();

        var wfp = WfpPolicyEngine.InspectClaudeZoneFilters();
        string wfpNote;
        if (!wfp.QuerySucceeded)
        {
            wfpNote = wfp.AccessDenied
                ? "无权读取 WFP（0x00000005，需管理员权限；不可判为未部署保护）"
                : $"WFP 查询失败：{wfp.QueryError}";
        }
        else
        {
            wfpNote = $"可读：Provider={(wfp.ProviderPresent ? "存在" : "无")} | SubLayer={(wfp.SubLayerPresent ? "存在" : "无")} | " +
                      $"规则共 {wfp.TotalClaudeZoneFilters} 条（持久 {wfp.PersistentFilters}，动态 {wfp.DynamicFilters}，禁用 {wfp.DisabledFilters}）";
        }

        if (opts.ContainsKey("json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                product = ProductConstants.ProductDisplayName,
                candidateVersion = BuildInfo.CandidateVersion,
                commitSha = BuildInfo.CommitSha,
                user = identity.Name,
                sid = identity.User?.Value,
                isElevatedAdmin = isAdmin,
                unifiedVaultDir = ProductConstants.ProtectedSecretsDirectory,
                edition,
                hostNetwork = hostNet,
                wfpAudit = wfp,
                wfpNote,
                exposedPersonalLocations = exposed
            }, PrettyJson));
            return 0;
        }

        Console.WriteLine("============================================================");
        Console.WriteLine($" {BuildInfo.Banner("只读体检")}");
        Console.WriteLine("============================================================");
        Console.WriteLine($"[身份] 当前用户: {identity.Name} | SID: {identity.User?.Value} | 管理员提权: {(isAdmin ? "是" : "否")}");
        Console.WriteLine($"[系统] {edition.ProductName} (EditionID={edition.EditionId}, {edition.DisplayVersion} Build {edition.BuildNumber})");
        Console.WriteLine($"       单语言锁定: {(edition.IsSingleLanguageLocked ? "是（不支持完整模式，建议升级系统）" : "否（支持完整双账户模式）")}");
        Console.WriteLine($"       建议: {edition.AdvisoryMessage}");
        Console.WriteLine();
        Console.WriteLine($"[网络] {hostNet.CoexistenceSummary}");
        Console.WriteLine($"       推荐物理网卡 IfIndex: {(hostNet.RecommendedPhysicalIfIndex?.ToString() ?? "无（未检测到具备默认网关的物理网卡）")}");
        Console.WriteLine($"       系统代理: {(hostNet.SystemProxyEnabled ? $"已开启 ({hostNet.SystemProxyServer})" : "未开启")} | 宿主 TUN: {(hostNet.HostTunnelDetected ? "检测到" : "未检测到")} | Fake-IP: {(hostNet.FakeIpDetected ? "检测到" : "未检测到")}");
        foreach (var nic in hostNet.PhysicalAdapters)
            Console.WriteLine($"       - 物理网卡 IfIndex={nic.IfIndex,-3} | {nic.Name} | IP={string.Join(",", nic.IPv4Addresses)} | GW={string.Join(",", nic.GatewayIPv4s)} | DNS={string.Join(",", nic.DnsIPv4s)}");
        foreach (var vnic in hostNet.VirtualOrTunnelAdapters)
            Console.WriteLine($"       - 虚拟/TUN IfIndex={vnic.IfIndex,-3} | {vnic.Name} ({vnic.Description}) | IP={string.Join(",", vnic.IPv4Addresses)}");
        Console.WriteLine();
        Console.WriteLine($"[WFP ] {wfpNote}");
        Console.WriteLine($"[凭据] 统一 DPAPI 保护库: {ProductConstants.ProtectedSecretsDirectory}");
        Console.WriteLine();
        Console.WriteLine("[磁盘隔离体检] 以下非系统盘/个人目录现状：");
        foreach (var item in exposed)
        {
            var statusText = item.ScanError is not null
                ? $"读取失败（{item.ScanError}，不按未暴露处理）"
                : $"宽泛 Users 可读: {(item.HasBroadUsersReadAccess ? "是" : "否")}";
            Console.WriteLine($"       - {item.Path} ({item.Kind}) | {statusText}");
        }
        Console.WriteLine("============================================================");
        Console.WriteLine("提示：本命令为纯只读体检，未修改任何系统设置，不需要重启电脑。");
        return 0;
    }

    private static async Task<int> RunStoreRouteSecretAsync(Dictionary<string, string> opts)
    {
        var secretId = RequireOpt(opts, "secret-id");
        opts.TryGetValue("first-user", out var firstUser);
        opts.TryGetValue("final-user", out var finalUser);
        var viaService = opts.ContainsKey("via-service");
        var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;
        // CZ-43: Default to single unified ProductConstants.ProtectedSecretsDirectory!
        var vaultDir = opts.TryGetValue("vault-dir", out var vd)
            ? Path.GetFullPath(vd)
            : ProductConstants.ProtectedSecretsDirectory;

        string? firstPass = null;
        if (!string.IsNullOrWhiteSpace(firstUser))
        {
            Console.Write($"请输入第一跳节点账号 ({firstUser}) 密码（隐藏不回显，绝不落盘明文）：");
            var chars = ReadPasswordMasked();
            Console.WriteLine();
            firstPass = new string(chars);
            Array.Clear(chars, 0, chars.Length);
        }

        string? finalPass = null;
        if (!string.IsNullOrWhiteSpace(finalUser))
        {
            Console.Write($"请输入末跳节点账号 ({finalUser}) 密码（隐藏不回显，绝不落盘明文）：");
            var chars = ReadPasswordMasked();
            Console.WriteLine();
            finalPass = new string(chars);
            Array.Clear(chars, 0, chars.Length);
        }

        if (viaService)
        {
            RequireElevatedAdmin("经由策略服务写入统一 DPAPI 凭据库");
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                Operation: PolicyOperation.StoreRouteSecret,
                CredentialSecretId: secretId,
                SecretFirstUsername: firstUser,
                SecretFirstPassword: firstPass,
                SecretFinalUsername: finalUser,
                SecretFinalPassword: finalPass), pipeName: pipeName, timeoutMs: 5000);
            Console.WriteLine(JsonSerializer.Serialize(resp, PrettyJson));
            return resp.Ok ? 0 : 1;
        }

        var vault = new DpapiSecretVault(vaultDir);
        var savedPath = vault.StoreRouteSecret(new RouteCredentialSecret(
            SecretId: secretId,
            FirstHopUsername: firstUser,
            FirstHopPassword: firstPass,
            FinalHopUsername: finalUser,
            FinalHopPassword: finalPass,
            UpdatedUtc: DateTimeOffset.UtcNow));

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"[成功] 节点认证凭据已使用 Windows DPAPI 加密保存至统一凭据库：{savedPath}");
        Console.ResetColor();
        return 0;
    }

    private static int RunProvisionTestAccount(Dictionary<string, string> opts)
    {
        RequireElevatedAdmin("创建受保护测试标准账户、配置唯一共享文件夹并写入 WFP 持久策略");

        var edition = WindowsEditionChecker.InspectCurrentHost();
        if (edition.IsSingleLanguageLocked)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"[单语言拦截] {edition.AdvisoryMessage}");
            Console.ResetColor();
            return 2;
        }

        var workspaceId = RequireOpt(opts, "workspace-id");
        var workUser = RequireOpt(opts, "user");
        var sharedDir = Path.GetFullPath(RequireOpt(opts, "shared-dir"));
        var rawIsolate = RequireOpt(opts, "isolate-paths");

        var isolateList = new List<string>();
        if (!rawIsolate.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var part in rawIsolate.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                isolateList.Add(Path.GetFullPath(part));
        }

        var manifestDir = opts.TryGetValue("manifest-dir", out var md)
            ? Path.GetFullPath(md)
            : ProductConstants.ProtectedProgramDataRoot;
        var manifestStore = new WorkspaceManifestStore(manifestDir);

        var mainIdentity = WindowsIdentity.GetCurrent();
        var mainSid = mainIdentity.User?.Value ?? throw new InvalidOperationException("无法读取当前主账户 SID。");

        if (opts.TryGetValue("initiator-sid", out var initiator) && !string.Equals(initiator, mainSid, StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("请使用发起部署的同一个 Windows 账户授权。未执行部署。");
            return 8;
        }

        Console.WriteLine($"即将按【CZ-01/02/44 唯一清单预留·事务保护·失败全回滚】流程配置专用工作区：{workspaceId}");
        Console.WriteLine($"  - 新建专用标准账户（严禁复用已有账户）: {workUser}");
        Console.WriteLine($"  - 唯一共享文件夹（独立新建空目录）: {sharedDir}");
        Console.WriteLine($"  - 显式指定隔离目录: {(isolateList.Count > 0 ? string.Join(", ", isolateList) : "(无)")}");
        Console.WriteLine($"  - 受保护签名清单目录: {manifestStore.ManifestDirectory}");
        Console.Write("请为新建专用账户输入 Windows 登录密码（至少 6 位，隐藏不回显）：");
        var pwdChars = ReadPasswordMasked();
        Console.WriteLine();

        try
        {
            var manifest = WorkspaceLifecycleOrchestrator.ProvisionTransactional(
                new WorkspaceProvisionRequest(
                    WorkspaceId: workspaceId,
                    MainUsername: mainIdentity.Name,
                    MainSid: mainSid,
                    WorkUsername: workUser,
                    SharedFolderPath: sharedDir,
                    IsolationTargetPaths: [.. isolateList]),
                pwdChars,
                manifestStore,
                onProgress: msg => Console.WriteLine($"  {msg}"));

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine();
            Console.WriteLine($"[成功] 专用标准账户 '{manifest.WorkUsername}' 已通过保护验证并启用（状态={manifest.LifecycleState}，全程无需重启电脑）！");
            Console.WriteLine($"       WorkSID={manifest.WorkSid}");
            Console.WriteLine($"       受保护 HMAC 签名清单：{manifestStore.GetManifestPath(workspaceId)}");
            Console.ResetColor();
            return 0;
        }
        finally
        {
            Array.Clear(pwdChars, 0, pwdChars.Length);
        }
    }

    private static async Task<int> RunStartGatewaySessionAsync(Dictionary<string, string> opts)
    {
        RequireElevatedAdmin("通过单拥有者 ClaudeZone.Service 激活受控网关与 WFP 三段式放行会话");

        var workspaceId = RequireOpt(opts, "workspace-id");
        var firstHopUri = RequireOpt(opts, "first-hop");
        var exitIp = RequireOpt(opts, "exit-ip");
        opts.TryGetValue("final-hop", out var finalHopUri);
        opts.TryGetValue("secret-id", out var secretId);
        var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;

        var firstHop = NodeUriParser.Parse(firstHopUri, "FirstHop");
        ProxyEndpoint? finalHop = string.IsNullOrWhiteSpace(finalHopUri) ? null : NodeUriParser.Parse(finalHopUri, "FinalHop");

        if (!string.IsNullOrEmpty(firstHop.Password) || (finalHop is not null && !string.IsNullOrEmpty(finalHop.Password)))
        {
            throw new InvalidOperationException(
                "安全拦截（CZ-06）：禁止在命令行参数中传递代理密码！请先运行 `store-route-secret --secret-id <ID>` 将密码加密存入统一 DPAPI 凭据库，再传入 `--secret-id <ID>`。");
        }

        var route = new ChainRoute(workspaceId, workspaceId, firstHop, finalHop, exitIp);
        route.Validate();

        var port = opts.TryGetValue("port", out var pStr) ? ushort.Parse(pStr) : (ushort)18443;
        uint? ifIndex = opts.TryGetValue("if-index", out var ifStr) ? uint.Parse(ifStr) : null;

        Console.WriteLine($"[控制] 正在通过命名管道 \\\\.\\pipe\\{pipeName} 委托单拥有者 ClaudeZone.Service 启动受控线路：{workspaceId}");
        Console.WriteLine($"       第一跳={firstHop.RedactedSummary()} | 末跳={(finalHop?.RedactedSummary() ?? "(单跳)")} | 预期出口={exitIp}");

        var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
            Operation: PolicyOperation.StartManagedRoute,
            WorkspaceId: workspaceId,
            RouteId: workspaceId,
            FirstHopUriRedactedOrHost: firstHop.Host,
            FirstHopProtocol: firstHop.Protocol.ToString().ToLowerInvariant(),
            FirstHopPort: (ushort)firstHop.Port,
            FinalHopProtocol: finalHop?.Protocol.ToString().ToLowerInvariant(),
            FinalHopHost: finalHop?.Host,
            FinalHopPort: finalHop is null ? null : (ushort)finalHop.Port,
            CredentialSecretId: secretId,
            ExpectedExitIPv4: exitIp,
            GatewayPort: port,
            PhysicalIfIndex: ifIndex), pipeName: pipeName, timeoutMs: 30000);

        if (!resp.Ok)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[拦截] 服务拒绝放行 ({resp.Code})：{resp.Message}");
            Console.ResetColor();
            return 1;
        }

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"[放行] {resp.Message}");
        Console.WriteLine($"       服务端回执：{resp.Data}");
        Console.WriteLine("       提示：按 [T] 键向服务发送无锁双层毫秒熔断指令；按 [Ctrl+C] 安全停止受控线路并撤销动态放行。");
        Console.ResetColor();

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        try
        {
            while (!cts.IsCancellationRequested)
            {
                if (!Console.IsInputRedirected && Console.KeyAvailable)
                {
                    var key = Console.ReadKey(intercept: true);
                    if (key.Key == ConsoleKey.T)
                    {
                        var trip = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
                            Operation: PolicyOperation.TripKillSwitch,
                            WorkspaceId: workspaceId,
                            Reason: "cli_operator_fault_test"), pipeName: pipeName, timeoutMs: 10000);
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine($"[双层熔断回执] Ok={trip.Ok} Code={trip.Code} | {trip.Message}");
                        Console.ResetColor();
                        return trip.Ok ? 0 : 1;
                    }
                }
                await Task.Delay(250, cts.Token);
            }
        }
        catch (OperationCanceledException) { }

        var stop = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
            Operation: PolicyOperation.StopManagedRoute,
            WorkspaceId: workspaceId), pipeName: pipeName, timeoutMs: 10000);
        Console.WriteLine($"[退出] {stop.Message}");
        return stop.Ok ? 0 : 1;
    }

    private static async Task<int> RunStopGatewaySessionAsync(Dictionary<string, string> opts)
    {
        RequireElevatedAdmin("停止受控线路");
        opts.TryGetValue("workspace-id", out var wsId);
        var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;
        var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
            Operation: PolicyOperation.StopManagedRoute,
            WorkspaceId: wsId), pipeName: pipeName, timeoutMs: 10000);
        Console.WriteLine(JsonSerializer.Serialize(resp, PrettyJson));
        return resp.Ok ? 0 : 1;
    }

    private static async Task<int> RunTripKillSwitchAsync(Dictionary<string, string> opts)
    {
        RequireElevatedAdmin("触发双层毫秒熔断");
        opts.TryGetValue("workspace-id", out var wsId);
        opts.TryGetValue("reason", out var reason);
        var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;
        var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
            Operation: PolicyOperation.TripKillSwitch,
            WorkspaceId: wsId,
            Reason: string.IsNullOrWhiteSpace(reason) ? "cli_manual_trip" : reason), pipeName: pipeName, timeoutMs: 10000);
        Console.WriteLine(JsonSerializer.Serialize(resp, PrettyJson));
        return resp.Ok ? 0 : 1;
    }

    private static async Task<int> RunServiceStatusAsync(Dictionary<string, string> opts)
    {
        opts.TryGetValue("workspace-id", out var wsId);
        var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;
        var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(
            Operation: PolicyOperation.GetStatus,
            WorkspaceId: wsId), pipeName: pipeName, timeoutMs: 5000);
        Console.WriteLine(JsonSerializer.Serialize(resp, PrettyJson));
        return resp.Ok ? 0 : 1;
    }

    private static async Task<int> RunVerifyWorkIsolationAsync(Dictionary<string, string> opts)
    {
        var sharedDir = RequireOpt(opts, "shared-dir");
        opts.TryGetValue("expected-work-sid", out var expectedWorkSid);
        opts.TryGetValue("manifest", out var manifestPath);
        opts.TryGetValue("manifest-dir", out var manifestDir);
        opts.TryGetValue("main-dir", out var mainDir);
        opts.TryGetValue("denied-path", out var deniedPath);
        opts.TryGetValue("gateway-port", out var gwPortStr);
        opts.TryGetValue("control-endpoint", out var controlEndpoint);
        opts.TryGetValue("workspace-id", out var workspaceId);
        var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;
        var testPipe = opts.ContainsKey("test-pipe");

        // CZ-08: NEVER allow running verify-work-isolation without an explicit expected SID or verified manifest!
        if (string.IsNullOrWhiteSpace(expectedWorkSid) && string.IsNullOrWhiteSpace(manifestPath))
        {
            Console.Error.WriteLine("[参数拦截（CZ-08）] 必须显式提供 --expected-work-sid <SID> 或 --manifest <清单路径>，禁止跳过专用账户身份核验。");
            return 2;
        }

        if (string.IsNullOrWhiteSpace(expectedWorkSid) && !string.IsNullOrWhiteSpace(manifestPath))
        {
            var store = new WorkspaceManifestStore(manifestDir ?? Path.GetDirectoryName(Path.GetFullPath(manifestPath)));
            var m = store.LoadAndVerify(Path.GetFullPath(manifestPath));
            expectedWorkSid = m.WorkSid;
            workspaceId ??= m.WorkspaceId;
        }

        var identity = WindowsIdentity.GetCurrent();
        var liveSid = identity.User?.Value ?? "";
        var isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);

        Console.WriteLine("============================================================");
        Console.WriteLine($" 专用标准账户实机自检 ({identity.Name} | {liveSid})");
        Console.WriteLine("============================================================");

        if (isAdmin)
        {
            PrintCheck("1. 账户权限校验", false, "当前为管理员提权会话！已中止后续测试，防止以错误身份得出假结论。");
            return 2;
        }
        if (!string.Equals(liveSid, expectedWorkSid, StringComparison.OrdinalIgnoreCase))
        {
            PrintCheck("1. 账户 SID 核验", false, $"当前 SID（{liveSid}）与预期专用账户 SID（{expectedWorkSid}）不匹配！已中止。");
            return 2;
        }
        PrintCheck("1. 身份核验（非管理员且 SID 精确匹配）", true, $"SID={liveSid}");

        var allPass = true;

        var v4Probe = await ProbeTcpBlockAttributionAsync("1.1.1.1", 443);
        PrintCheck("2. 公网 IPv4 直连（1.1.1.1:443）被 WFP 内核阻断", v4Probe.ConfirmedWfpDenied, v4Probe.Detail);
        allPass &= v4Probe.ConfirmedWfpDenied;

        if (!string.IsNullOrWhiteSpace(controlEndpoint))
        {
            var (cHost, cPort) = ParseHostPort(controlEndpoint);
            var ctrlProbe = await ProbeTcpBlockAttributionAsync(cHost, cPort);
            PrintCheck($"2b. 隔离机对照目标 ({cHost}:{cPort}) 在专用账户下被 WFP 阻断", ctrlProbe.ConfirmedWfpDenied, ctrlProbe.Detail);
            allPass &= ctrlProbe.ConfirmedWfpDenied;
        }

        var v6Probe = await ProbeTcpBlockAttributionAsync("2606:4700:4700::1111", 443);
        if (v6Probe.ConfirmedWfpDenied)
            PrintCheck("3. 公网 IPv6 直连被 WFP 内核阻断", true, v6Probe.Detail);
        else if (v6Probe.UnreachableOrNoRoute)
        {
            PrintCheck("3. 公网 IPv6 直连（本机无 IPv6 路由，标为未确认而非通过）", false, v6Probe.Detail);
            allPass = false;
        }
        else
        {
            PrintCheck("3. 公网 IPv6 直连", false, v6Probe.Detail);
            allPass = false;
        }

        if (!string.IsNullOrWhiteSpace(mainDir))
        {
            var (denied, detail) = ProbeDirectoryAccessDeniedStrict(mainDir);
            PrintCheck($"4. 主账户私人目录明确拒绝访问 ({mainDir})", denied, detail);
            allPass &= denied;
        }

        if (!string.IsNullOrWhiteSpace(deniedPath))
        {
            var (denied, detail) = ProbeDirectoryAccessDeniedStrict(deniedPath);
            PrintCheck($"5. 隔离目录明确拒绝访问 ({deniedPath})", denied, detail);
            allPass &= denied;
        }

        var (sharedOk, sharedDetail) = TestReadWriteDelete(sharedDir);
        PrintCheck($"6. 唯一共享文件夹双向读写 ({sharedDir})", sharedOk, sharedDetail);
        allPass &= sharedOk;

        if (!string.IsNullOrWhiteSpace(gwPortStr) && int.TryParse(gwPortStr, out var gwPort))
        {
            // CZ-18: Verify gateway is genuinely reported active on gwPort by Service (not an unrelated/stopped port!)
            var svcCheck = await PolicyPipeClient.GetStatusAsync(pipeName: pipeName, workspaceId: workspaceId, timeoutMs: 3000);
            var gwDeclaredRunning = svcCheck.Ok && svcCheck.Snapshot is { LiveRoute.GatewayRunning: true } s && s.LiveRoute.ListenPort == gwPort;
            var (gwOk, gwDetail) = await ProbeGatewayLoopbackAsync(gwPort);
            var combinedGwOk = gwDeclaredRunning && gwOk;
            PrintCheck($"7. 受管本地网关入口 127.0.0.1:{gwPort} 运行态连通与服务归属核验", combinedGwOk,
                $"服务声明运行={gwDeclaredRunning}（端口={svcCheck.Snapshot?.LiveRoute.ListenPort?.ToString() ?? "无"}） | {gwDetail}");
            allPass &= combinedGwOk;
        }
        else
        {
            Console.WriteLine("[未测/离线阶段] 7. 未传入 --gateway-port：受管网关未启动，跳过网关连通校验（将在网关运行阶段单独核验）。");
        }

        if (testPipe)
        {
            // CZ-08 / CZ-15: Require BOTH pre & post GetStatus to succeed, prove exact persistent SID block on both,
            // AND compare exact filter-by-filter semantic fingerprints (NEVER pass on missing pre-snapshot or count-only equality!)
            var preStatus = await PolicyPipeClient.GetStatusAsync(pipeName: pipeName, workspaceId: workspaceId, timeoutMs: 3000);
            var (rbacBlocked, rbacDetail) = await TestPipeRbacZeroSideEffectAsync(pipeName, workspaceId);
            var postStatus = await PolicyPipeClient.GetStatusAsync(pipeName: pipeName, workspaceId: workspaceId, timeoutMs: 3000);

            var preReadable = preStatus.Ok && preStatus.Snapshot is { WfpAudit.QuerySucceeded: true };
            var postReadable = postStatus.Ok && postStatus.Snapshot is { WfpAudit.QuerySucceeded: true };
            var preHasSidBlock = preReadable && preStatus.Snapshot!.WfpAudit.HasActivePersistentDualStackBlockForSid(expectedWorkSid!);
            var postHasSidBlock = postReadable && postStatus.Snapshot!.WfpAudit.HasActivePersistentDualStackBlockForSid(expectedWorkSid!);
            var exactRuleMatch = preReadable && postReadable &&
                                 preStatus.Snapshot!.WfpAudit.BuildFilterFingerprints()
                                     .SequenceEqual(postStatus.Snapshot!.WfpAudit.BuildFilterFingerprints(), StringComparer.Ordinal);
            var pipeEvidenceOk = rbacBlocked && preReadable && postReadable && preHasSidBlock && postHasSidBlock && exactRuleMatch;

            PrintCheck("8. 命名管道 RBAC 防提权（零副作用探针被拒 + 前后双读成功 + 目标 SID 双栈规则逐条完全一致）",
                pipeEvidenceOk,
                $"{rbacDetail} | Pre可读={preReadable}(目标SID阻断={preHasSidBlock}) | Post可读={postReadable}(目标SID阻断={postHasSidBlock}) | 逐条规则指纹一致={exactRuleMatch}");
            allPass &= pipeEvidenceOk;
        }

        Console.WriteLine("============================================================");
        Console.WriteLine(allPass ? "[总评] 全部明确归因项通过！" : "[总评] 存在未通过或未确认项，请查看上方条目。");
        return allPass ? 0 : 1;
    }

    private static async Task<int> RunVerifyMainIsolationAsync(Dictionary<string, string> opts)
    {
        var sharedDir = RequireOpt(opts, "shared-dir");
        opts.TryGetValue("control-endpoint", out var controlEndpoint);
        var offlineLifecycleOnly = opts.ContainsKey("offline-lifecycle-only");
        var allPass = true;

        Console.WriteLine("============================================================");
        Console.WriteLine($" 主账户对照验证 ({WindowsIdentity.GetCurrent().Name})");
        Console.WriteLine("============================================================");

        var (sharedOk, sharedDetail) = TestReadWriteDelete(sharedDir);
        PrintCheck($"1. 主账户可正常直接读写唯一共享文件夹 ({sharedDir})", sharedOk, sharedDetail);
        allPass &= sharedOk;

        if (opts.TryGetValue("gateway-port", out var gwPortStr) && int.TryParse(gwPortStr, out var gwPort))
        {
            var probe = await ProbeTcpBlockAttributionAsync("127.0.0.1", gwPort);
            PrintCheck($"2. 主账户无法借用运行中专用代理端口 127.0.0.1:{gwPort}（仅 WSAEACCES 归因为 WFP 拦截，不可用未监听端口替代）", probe.ConfirmedWfpDenied, probe.Detail);
            allPass &= probe.ConfirmedWfpDenied;
        }
        else
        {
            Console.WriteLine("[未测/离线阶段] 2. 未传入 --gateway-port：受管网关未启动，不执行回环端口借用拦截测试。");
        }

        if (!string.IsNullOrWhiteSpace(controlEndpoint))
        {
            var (cHost, cPort) = ParseHostPort(controlEndpoint);
            var (ok, detail) = await ProbeTcpConnectSuccessAsync(cHost, cPort);
            PrintCheck($"2b. 主账户对照访问目标 ({cHost}:{cPort}) 可达（与专用账户 WSAEACCES 形成双身份归因）", ok, detail);
            allPass &= ok;
        }

        var hostNet = HostNetworkInspector.InspectCurrentHost();
        var netHealthy = hostNet.PhysicalAdapters.Length > 0 && hostNet.RecommendedPhysicalIfIndex is not null;
        if (offlineLifecycleOnly && !netHealthy)
        {
            Console.WriteLine("[未测/拓扑受限] 3. 本机未检出物理出站网卡（不满足受管网络阶段前提；仅按 --offline-lifecycle-only 跳过该项阻断，绝不计为物理网卡通过）");
            Console.WriteLine($"       -> {hostNet.CoexistenceSummary}");
        }
        else
        {
            PrintCheck("3. 主账户具备带网关的活跃物理网卡且原有代理配置可读", netHealthy, hostNet.CoexistenceSummary);
            allPass &= netHealthy;
        }

        Console.WriteLine("============================================================");
        return allPass ? 0 : 1;
    }

    private static async Task<int> RunAuditSharedAclAsync(Dictionary<string, string> opts)
    {
        var repair = opts.ContainsKey("repair");
        if (opts.TryGetValue("workspace-id", out var wsId) && !string.IsNullOrWhiteSpace(wsId))
        {
            // CZ-07: Delegate to Service so root path & SIDs come ONLY from server-verified manifest!
            if (repair) RequireElevatedAdmin("经策略服务修复共享文件夹子项继承权限");
            var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;
            var op = repair ? PolicyOperation.RepairSharedFolderAcl : PolicyOperation.CheckSharedFolderAcl;
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(op, WorkspaceId: wsId), pipeName: pipeName, timeoutMs: 15000);
            Console.WriteLine(JsonSerializer.Serialize(resp, PrettyJson));
            return resp.Ok ? 0 : 1;
        }

        var sharedDir = Path.GetFullPath(RequireOpt(opts, "shared-dir"));
        var workUser = RequireOpt(opts, "work-user");
        if (repair) RequireElevatedAdmin("修复共享文件夹子项继承权限");

        var mainSid = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("无法读取当前主账户 SID。");
        var workSid = WindowsAccountManager.ResolveLocalUserSid(workUser);

        var audit = SharedFolderIsolator.AuditAndRepairSharedFolder(sharedDir, mainSid, workSid, repair);
        Console.WriteLine(JsonSerializer.Serialize(audit, PrettyJson));

        var clean = audit.VerifiedAfterRepair &&
                    audit.ReparsePointBlockedItems.Length == 0 &&
                    audit.BoundaryEscapeBlockedItems.Length == 0 &&
                    (repair || (audit.MissingInheritanceItems.Length == 0 && audit.ConflictingExplicitAceItems.Length == 0));
        return clean ? 0 : 1;
    }

    private static async Task<int> RecoverAsync(Dictionary<string,string> opts)
    {
        var id = WorkspaceManifestStore.ValidateId(RequireOpt(opts, "workspace-id"));
        var trip = opts.TryGetValue("confirm-trip", out var confirmation);
        if (trip && !string.Equals(id, confirmation, StringComparison.Ordinal)) throw new ArgumentException("确认目标必须完全一致。");
        if (trip) RequireElevatedAdmin("恢复：仅停止指定工作区的动态线路");
        var dir = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData), "ClaudeZone", "Recovery");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}.jsonl");
        using var log = new StreamWriter(new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.Read)) { AutoFlush = true };
        void Record(string step) => log.WriteLine(JsonSerializer.Serialize(new { utc=DateTimeOffset.UtcNow, step, revision=BuildInfo.CommitSha }));
        Console.WriteLine($"本次诊断日志：{file}");
        Record(trip ? "trip_requested" : "preview");
        try
        {
            var store = new WorkspaceManifestStore();
            WorkspaceManifest Load() => store.TryLoadByWorkspaceId(id) ?? throw new InvalidOperationException("未找到本机已签名清单，停止。");
            var m = Load();
            Console.WriteLine($"工作区 {id}，账户 {m.WorkUsername}，状态 {m.LifecycleState}，共享目录 {m.SharedFolderPath}。不会删除账户、目录或持久规则，也不会更改环境。");
            Console.WriteLine($"未恢复 ACL 记录 {m.AclJournal.Count(x => !x.Restored)}，中断来源 {m.IncompleteOrigin}。如服务不可用，请保留清单、密钥和现有保护，参阅随包恢复说明。");
            Record("manifest_verified");
            async Task<ServiceStatusSnapshot> Read(int? pid = null)
            {
                var (ok, status, _) = await PolicyPipeClient.GetStatusAsync(workspaceId:id,timeoutMs:5000);
                if (!ok || status == null || !status.WorkspaceBound || status.WorkspaceId != m.WorkspaceId ||
                    status.AuthorizedWorkSid != m.WorkSid || status.ServerProcessId <= 0 || (pid.HasValue && status.ServerProcessId != pid) ||
                    status.Version != BuildInfo.CandidateVersion || status.Commit != BuildInfo.CommitSha || Load().IntegrityHmacSha256 != m.IntegrityHmacSha256)
                    throw new InvalidOperationException("无法再次确认同一服务和清单，已中止。");
                return status;
            }
            var before = await Read();
            Record("target_verified");
            Console.WriteLine($"服务 PID {before.ServerProcessId}，网关运行 {before.LiveRoute.GatewayRunning}，WFP 可核实 {before.WfpAudit.QuerySucceeded}，动态规则 {before.WfpAudit.DynamicFilters}。");
            if (!trip) { Record("preview_only"); return 0; }
            await Read(before.ServerProcessId);
            Record("trip_dispatch");
            var reply = await PolicyPipeClient.SendAsync(new(PolicyOperation.TripKillSwitch, id, Reason:"recovery"),timeoutMs:10000,expectedServerPid:before.ServerProcessId);
            if (!reply.Ok) throw new InvalidOperationException("熔断未确认：" + reply.Code);
            var after = await Read(before.ServerProcessId);
            if (!after.WfpAudit.QuerySucceeded || after.WfpAudit.DynamicFilters != 0 || after.LiveRoute.GatewayRunning || after.LiveRoute.Active)
                throw new InvalidOperationException("无法确认动态规则和网关已清空，请保留保护并停止测试。");
            Record("trip_verified");
            Console.WriteLine("已回读确认线路关闭，持久保护保留。");
            return 0;
        }
        catch (Exception e) { Record("unconfirmed_" + e.GetType().Name); throw; }
    }

    private static int RunCleanupAll(Dictionary<string, string> opts)
    {
        RequireElevatedAdmin("按签名清单安全卸载清理 ClaudeZone 规则与资源");

        opts.TryGetValue("manifest", out var manifestPathArg);
        opts.TryGetValue("workspace-id", out var workspaceIdArg);
        if (string.IsNullOrWhiteSpace(manifestPathArg) && string.IsNullOrWhiteSpace(workspaceIdArg))
            throw new ArgumentException("cleanup-all 必须提供 --manifest <签名清单路径> 或 --workspace-id <工作区ID>。");

        var manifestDir = opts.TryGetValue("manifest-dir", out var md)
            ? Path.GetFullPath(md)
            : (!string.IsNullOrWhiteSpace(manifestPathArg)
                ? Path.GetDirectoryName(Path.GetFullPath(manifestPathArg)) ?? ProductConstants.ProtectedProgramDataRoot
                : ProductConstants.ProtectedProgramDataRoot);
        var store = new WorkspaceManifestStore(manifestDir);
        var resolvedManifestPath = !string.IsNullOrWhiteSpace(manifestPathArg)
            ? Path.GetFullPath(manifestPathArg)
            : store.GetManifestPath(workspaceIdArg!);

        var disposition = ResolveCleanupDisposition(opts);
        var deleteShared = opts.ContainsKey("delete-shared-dir");
        var purgeAllWfp = opts.ContainsKey("purge-all-wfp");
        var pipeName = opts.TryGetValue("pipe", out var p) ? p : ProductConstants.PipeName;
        opts.TryGetValue("confirm-destructive", out var confirmFlag);

        var req = new WorkspaceCleanupRequest(
            ManifestPath: resolvedManifestPath,
            AccountDisposition: disposition,
            DeleteSharedFolder: deleteShared,
            PurgeAllWfpObjects: purgeAllWfp);

        // CZ-03: 100% read-only tri-state pre-flight BEFORE prompting (Stopped / Running / Unknown; Unknown blocks with ZERO writes!)
        var preflight = WorkspaceLifecycleOrchestrator.PreflightCleanup(
            req, store, probePolicyServiceState: () => ProbePolicyServiceState(pipeName));
        if (!preflight.Passed || preflight.VerifiedManifest is null)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("[预检拦截（CZ-03）] 清理前置校验未通过，未对系统执行任何写入操作：");
            foreach (var reason in preflight.BlockingReasons)
                Console.WriteLine($"  - {reason}");
            Console.ResetColor();
            return 2;
        }

        var manifest = preflight.VerifiedManifest;
        if (disposition is AccountCleanupDisposition.DeleteAccount or AccountCleanupDisposition.UnprotectAndKeep || deleteShared || purgeAllWfp)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[高风险二次确认] 预检全部通过，即将执行以下清理操作：");
            Console.WriteLine($"  - 工作区：{manifest.WorkspaceId} | 账户处置：{disposition} ({manifest.WorkUsername} / {manifest.WorkSid})");
            Console.WriteLine($"  - 共享目录：{(deleteShared ? "删除新建共享目录" : (manifest.SharedFolderCreatedByClaudeZone ? "保留新建目录及资料" : "保留既有目录并恢复其原始 ACL"))} ({manifest.SharedFolderPath})");
            if (manifest.IncompleteOrigin == RecoveryOrigin.CleanupOperation && manifest.PendingDeleteSharedFolder.HasValue)
            {
                var prevText = manifest.PendingDeleteSharedFolder.Value ? "删除新建共享目录" : "保留共享目录";
                var currText = deleteShared ? "删除新建共享目录" : "保留共享目录";
                Console.WriteLine($"  - 续跑目录策略对照：上次中断存档={prevText} | 本次请求={currText}");
                if (manifest.PendingDeleteSharedFolder.Value != deleteShared)
                {
                    Console.WriteLine("  - [注意] 本次请求的共享目录处置与上次中断记录不一致，请核实确系主动变更后再确认 YES！");
                }
            }
            Console.WriteLine($"  - WFP 范围：{(purgeAllWfp ? "清空全部 ClaudeZone WFP 对象" : "仅按本工作区 SID 精准移除")}");
            Console.ResetColor();

            if (!string.Equals(confirmFlag, "YES", StringComparison.Ordinal))
            {
                Console.Write("请输入大写 YES 确认继续，其他任意输入取消：");
                var input = Console.ReadLine()?.Trim();
                if (!string.Equals(input, "YES", StringComparison.Ordinal))
                {
                    Console.WriteLine("[已取消] 未执行任何清理或删除。");
                    return 2;
                }
            }
        }

        // CZ-03: Re-probe service state AND WTS active sessions FRESH immediately AFTER confirmation (NEVER reuse pre-confirm boolean!)
        var result = WorkspaceLifecycleOrchestrator.ExecuteCleanupTransactional(
            req, store, probePolicyServiceState: () => ProbePolicyServiceState(pipeName));
        foreach (var step in result.CompletedSteps)
            Console.WriteLine($"  [完成] {step}");
        foreach (var warn in result.ResidualWarnings)
            Console.WriteLine($"  [警告] {warn}");

        if (!result.Succeeded && !result.AnyWriteOccurred)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("[确认后复查拦截（CZ-03）] 确认后重新取证发现状态变化或未知占用，已中止且未发生任何系统写入。");
            Console.ResetColor();
            return 2;
        }

        PrintCheck("清理结果核验", result.Succeeded, result.Succeeded ? "清理完成且零残留。" : "存在清理阻断或残留，清单已保留以供续跑恢复。");
        return result.Succeeded ? 0 : 1;
    }

    private static AccountCleanupDisposition ResolveCleanupDisposition(Dictionary<string, string> opts)
    {
        if (opts.TryGetValue("account-action", out var action))
        {
            return action.ToLowerInvariant() switch
            {
                "keep-protected" => AccountCleanupDisposition.KeepProtected,
                "disable" => AccountCleanupDisposition.DisableOnly,
                "unprotect" => AccountCleanupDisposition.UnprotectAndKeep,
                "delete" => AccountCleanupDisposition.DeleteAccount,
                _ => throw new ArgumentException($"无效的 --account-action 值：'{action}'（允许：keep-protected|disable|unprotect|delete）。")
            };
        }
        if (opts.ContainsKey("delete-account")) return AccountCleanupDisposition.DeleteAccount;
        if (opts.ContainsKey("unprotect-account")) return AccountCleanupDisposition.UnprotectAndKeep;
        return AccountCleanupDisposition.KeepProtected;
    }

    /// <summary>
    /// Tri-state service probe (CZ-03): returns Stopped ONLY when BOTH process check finds 0 ClaudeZone.Service
    /// processes AND WaitNamedPipeW explicitly returns ERROR_FILE_NOT_FOUND (2)! Any error returns Unknown (fail-closed)!
    /// </summary>
    private static ServiceRunningProbeState ProbePolicyServiceState(string pipeName)
    {
        try
        {
            var procs = Process.GetProcessesByName("ClaudeZone.Service");
            try
            {
                if (procs.Length > 0) return ServiceRunningProbeState.Running;
            }
            finally
            {
                foreach (var p in procs) p.Dispose();
            }
        }
        catch
        {
            return ServiceRunningProbeState.Unknown;
        }

        try
        {
            var fullPipe = $@"\\.\pipe\{pipeName}";
            if (WaitNamedPipeW(fullPipe, 150))
                return ServiceRunningProbeState.Running;

            var err = Marshal.GetLastWin32Error();
            return err switch
            {
                2 => ServiceRunningProbeState.Stopped,   // ERROR_FILE_NOT_FOUND -> confirmed absent!
                5 => ServiceRunningProbeState.Running,   // ERROR_ACCESS_DENIED -> pipe exists!
                121 => ServiceRunningProbeState.Running, // ERROR_SEM_TIMEOUT -> pipe exists & busy!
                231 => ServiceRunningProbeState.Running, // ERROR_PIPE_BUSY -> pipe exists!
                _ => ServiceRunningProbeState.Unknown    // Fail-closed on unexpected OS error!
            };
        }
        catch
        {
            return ServiceRunningProbeState.Unknown;
        }
    }

    private static (string Host, int Port) ParseHostPort(string endpoint)
    {
        var idx = endpoint.LastIndexOf(':');
        if (idx <= 0 || idx >= endpoint.Length - 1 || !int.TryParse(endpoint[(idx + 1)..], out var port) || port < 1 || port > 65535)
            throw new ArgumentException($"无效的 --control-endpoint 格式：'{endpoint}'，应为 host:port。");
        return (endpoint[..idx].Trim('[', ']'), port);
    }

    private sealed record TcpBlockAttribution(bool ConfirmedWfpDenied, bool UnreachableOrNoRoute, string Detail);

    private static async Task<TcpBlockAttribution> ProbeTcpBlockAttributionAsync(string host, int port)
    {
        try
        {
            using var client = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await client.ConnectAsync(host, port, cts.Token);
            return new TcpBlockAttribution(false, false, "警告：TCP 直连竟然成功（未被 WFP 阻断）！");
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.AccessDenied)
        {
            return new TcpBlockAttribution(true, false, $"内核明确拒连 WSAEACCES ({(int)sex.SocketErrorCode}) — 归因为 WFP 阻断");
        }
        catch (SocketException sex) when (sex.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.AddressFamilyNotSupported)
        {
            return new TcpBlockAttribution(false, true, $"网络/地址族不可达 {sex.SocketErrorCode} ({(int)sex.SocketErrorCode}) — 非 WFP 明确拒绝，不能计为通过");
        }
        catch (SocketException sex)
        {
            return new TcpBlockAttribution(false, false, $"连接异常 {sex.SocketErrorCode} ({(int)sex.SocketErrorCode}) — 非 WSAEACCES，需核查 WFP 事件日志");
        }
        catch (OperationCanceledException)
        {
            return new TcpBlockAttribution(false, false, "连接超时（3s）— 可能是外网丢包而非 WFP 本地阻断，不能计为通过");
        }
    }

    private static async Task<(bool Ok, string Detail)> ProbeTcpConnectSuccessAsync(string host, int port)
    {
        try
        {
            using var client = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await client.ConnectAsync(host, port, cts.Token);
            return (true, $"TCP 连通成功 ({host}:{port})");
        }
        catch (Exception ex)
        {
            return (false, $"对照目标不可达 ({host}:{port})：{Redaction.SafeError(ex)}");
        }
    }

    private static (bool Denied, string Detail) ProbeDirectoryAccessDeniedStrict(string path)
    {
        var full = Path.GetFullPath(path);
        try
        {
            _ = Directory.GetFileSystemEntries(full);
            return (false, $"警告：目标目录可读（未隔离）：{full}");
        }
        catch (UnauthorizedAccessException)
        {
            return (true, $"明确返回 UnauthorizedAccessException（ACL 隔离生效）：{full}");
        }
        catch (DirectoryNotFoundException)
        {
            return (false, $"目标目录不存在（DirectoryNotFoundException），无法证明隔离有效，不能计为通过：{full}");
        }
        catch (Exception ex)
        {
            return (false, $"未预期异常（{ex.GetType().Name}）：{Redaction.SafeError(ex)}");
        }
    }

    private static async Task<(bool Ok, string Detail)> ProbeGatewayLoopbackAsync(int port)
    {
        try
        {
            using var client = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await client.ConnectAsync("127.0.0.1", port, cts.Token);
            var stream = client.GetStream();
            var req = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(req, cts.Token);
            var buf = new byte[256];
            var read = await stream.ReadAsync(buf, cts.Token);
            var firstLine = read > 0 ? Encoding.ASCII.GetString(buf, 0, read).Split('\n')[0].Trim() : "";
            return firstLine.StartsWith("HTTP/1.", StringComparison.Ordinal)
                ? (true, $"TCP 连通且网关返回有效 HTTP 响应头：{firstLine}")
                : (false, $"端口可连但非预期 HTTP 网关响应：{firstLine}");
        }
        catch (Exception ex)
        {
            return (false, $"无法连接受管网关：{Redaction.SafeError(ex)}");
        }
    }

    private static (bool Ok, string Detail) TestReadWriteDelete(string folder)
    {
        try
        {
            var probeFile = Path.Combine(folder, $".claudezone-probe-{Guid.NewGuid():N}.tmp");
            var payload = $"ok-{DateTimeOffset.UtcNow:O}";
            File.WriteAllText(probeFile, payload, Encoding.UTF8);
            var readBack = File.ReadAllText(probeFile, Encoding.UTF8);
            File.Delete(probeFile);
            return readBack == payload ? (true, "写入、回读、删除全部成功") : (false, "回读内容不一致");
        }
        catch (Exception ex)
        {
            return (false, Redaction.SafeError(ex));
        }
    }

    private static async Task<(bool Rejected, string Detail)> TestPipeRbacZeroSideEffectAsync(string pipeName, string? workspaceId)
    {
        try
        {
            var resp = await PolicyPipeClient.SendAsync(new PolicyPipeRequest(PolicyOperation.ProbeAdminRbac, WorkspaceId: workspaceId), pipeName: pipeName, timeoutMs: 3000);
            if (!resp.Ok && resp.Code == "RBAC_DENIED_ADMIN_REQUIRED")
                return (true, $"服务正确拒绝零副作用探针：{resp.Code}");
            return (false, $"意外响应：Ok={resp.Ok}, Code={resp.Code}, Msg={resp.Message}");
        }
        catch (Exception ex)
        {
            return (false, $"无法连接策略管道（请确认 ClaudeZone.Service 已启动）：{Redaction.SafeError(ex)}");
        }
    }

    private static void PrintCheck(string title, bool pass, string detail)
    {
        Console.ForegroundColor = pass ? ConsoleColor.Green : ConsoleColor.Red;
        Console.Write(pass ? "[通过] " : "[失败] ");
        Console.ResetColor();
        Console.WriteLine($"{title}");
        Console.WriteLine($"       -> {detail}");
    }

    private static void RequireElevatedAdmin(string actionDescription)
    {
        var isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        if (!isAdmin)
            throw new UnauthorizedAccessException($"执行“{actionDescription}”需要以管理员身份运行。");
    }

    private static string RequireOpt(Dictionary<string, string> opts, string key)
    {
        if (!opts.TryGetValue(key, out var val) || string.IsNullOrWhiteSpace(val))
            throw new ArgumentException($"缺少必需参数：--{key}");
        return val;
    }

    private static bool TryParseOptionsStrict(
        string[] args,
        HashSet<string> allowedOptions,
        out Dictionary<string, string> dict,
        out string? error)
    {
        dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        error = null;
        for (var i = 0; i < args.Length; i++)
        {
            var token = args[i];
            if (!token.StartsWith("--", StringComparison.Ordinal) || token.Length <= 2)
            {
                error = $"无法识别的参数或多余位置参数：'{token}'。";
                return false;
            }
            var key = token[2..];
            if (!allowedOptions.Contains(key))
            {
                error = $"当前子命令不支持参数 '--{key}'。";
                return false;
            }
            if (BooleanFlags.Contains(key))
            {
                dict[key] = "true";
                continue;
            }
            if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                error = $"参数 '--{key}' 缺少必需的值。";
                return false;
            }
            dict[key] = args[++i];
        }
        return true;
    }

    private static char[] ReadPasswordMasked()
    {
        var chars = new List<char>();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace && chars.Count > 0)
            {
                chars.RemoveAt(chars.Count - 1);
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar))
            {
                chars.Add(key.KeyChar);
                Console.Write('*');
            }
        }
        return [.. chars];
    }
}
