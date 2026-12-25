using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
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

namespace ClaudeZone.Tests;

/// <summary>
/// Zero-dependency offline unit &amp; regression test suite for Claude Zone R2 (CZ-01..CZ-41).
/// Runs strictly in memory or inside an isolated temporary directory under bin,
/// making ZERO modifications to host accounts, WFP, registry, or network configuration.
/// </summary>
internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static int Main(string[] args)
    {
        if (args is ["--gateway-smoke" or "--gateway-smoke-admin", var exe])
        {
            if (args[0] == "--gateway-smoke-admin" && !new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                return 5;
            Run("[CZ-10] 受限网关启动、检测与正式控制管道", () => GatewaySmoke.RunAsync(Path.GetFullPath(exe)).GetAwaiter().GetResult());
            return _failed == 0 ? 0 : 1;
        }
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine($"=== {BuildInfo.Banner("离线回归测试套件")} ===");

        Run("[Desktop] Windows 用户目录路径长度限制和异常结果", TestProfilePath);
        Run("[Setup] 升级只恢复仍有效且匹配的线路，拒绝目录外的同名程序", () =>
        {
            var now=DateTimeOffset.UtcNow;
            var live=new LiveRouteSnapshot(true,true,true,"primary",18001,1,"192.0.2.1","192.0.2.1","JP",2,2,[],now,now.AddMinutes(1),null,"run");
            var key=Upgrade.ResumeKey(live,"workspace","worker");
            Assert(key==Upgrade.Fingerprint("workspace","worker","primary","192.0.2.1",18001),"valid connection");
            foreach (var changed in new[]{ live with { Active=false },live with { GatewayRunning=false },live with { IsLeaseCurrentlyValid=false },
                live with { LeaseExpiresUtc=now },live with { LastTripReason="manual" },live with { RunId=null },live with { MeasuredExitIPv4="192.0.2.2" } })
                Assert(Upgrade.ResumeKey(changed,"workspace","worker")=="idle","unsafe reconnect");
            Assert(Upgrade.ResumeKey(live,"another","worker")!=key && Upgrade.ResumeKey(live,"workspace","another")!=key &&
                Upgrade.ResumeKey(live with { ListenPort=18002 },"workspace","worker")!=key,"wrong binding");
            if (!OperatingSystem.IsWindows()) return;
            const string app=@"app\ClaudeZone.App.exe";
            Assert(Upgrade.InstalledVersion(Path.Combine(Upgrade.Root,"ClaudeZone-0.1.1",app),app)=="0.1.1","old installation");
            foreach(var d in new[]{"ClaudeZone-0.1.1-copy","ClaudeZone-0.1.1\\nested","ClaudeZone-0.1.1\\..\\other","..\\ClaudeZone-0.1.1"})
                Assert(Upgrade.InstalledVersion(Path.Combine(Upgrade.Root,d,app),app)==null,"unexpected executable");
        });
        Run("[Setup] 安装目录不能用于共享或隔离", () =>
        {
            if (!OperatingSystem.IsWindows()) return;
            var root=Path.Combine(Path.GetPathRoot(System.Environment.SystemDirectory)!,"ClaudeZone");
            var path=Path.Combine(root,"ClaudeZone-0.1.2","app");
            Assert(SharedFolderIsolator.IsProtectedOsPath(root) && SharedFolderIsolator.IsProtectedOsPath(path),"安装根目录必须受保护");
            Assert(!SharedFolderIsolator.IsProtectedOsPath(root+"Shared"),"同名前缀的共享目录不应被禁止");
        });
        Run("[Network] 保存、重连、身份变化、撤销与工作区边界", TestRememberedRules);
        Run("[Network] 专用代理生命周期与异常回滚", NetworkAppsTests.Lifecycle);
        Run("[Network] 应用扫描、快捷方式与代理参数", NetworkAppsTests.Discovery);
        Run("[Network] 商店域名范围与原代理恢复", NetworkAppsTests.StoreScope);
        Run("[Network] 直连范围、专用应用隔离与程序身份", NetworkAppsTests.DirectScope);
        Run("[Network] 已有代理、PAC、手动修改与权限隔离", NetworkAppsTests.Conflicts);
        Run("[Desktop] 专用桌面权限范围、回滚和快捷方式保护", TestWorkDesktop);
        Run("[R7.4] 会话关闭失败保留句柄并可重试", R74Tests.CloseRetry);
        Run("[R7.4] 明确指定的工作区必须与目标一致", R74Tests.ExplicitTargets);
        Run("[R7.4] 桌面运行时独立单条件拒绝与恢复", R74Tests.RuntimeMatrix);
        Run("[R7.5] 16 路分段、限流、暂停、回退与校验清理", TransferTests.Run);
        Run("[R7.5] 语言包进度、并发隔离与安装阶段", LanguageProgressTests.Run);
        Run("[R7.5] GitHub 更新来源、版本与安装包哈希", GitHubUpdatesTests.Run);
        Run("[Nodes] 订阅下载、配置兼容、链式导入与脱敏", () => SubscriptionTests.Run().GetAwaiter().GetResult());
        // Core Policy, Identity, Security & Redaction
        Run("[CZ-41] BuildInfo: 统一候选版本号与构建标识一致性", TestUnifiedVersionStamp);
        Run("[Core] IsolationPolicy: 公网 IPv4 / 私网 / Fake-IP / IPv6 校验", TestIsolationPolicy);
        Run("[R01] IsolationPolicy: 三种模式安全等级分层校验", TestModeTiers);
        Run("[CZ-29] NodeUriParser & SavedRouteStore: 单跳/两跳/批量Base64导入与多线路CRUD", TestNodeParsingAndBatchStore);
        Run("[R02] WindowsEditionChecker: 单语言版拦截与专业版放行", TestSingleLanguageDetection);
        Run("[CZ-27] WorkspaceEvidenceStore: 9状态、epoch防迟到覆盖与TTL过期", TestEvidenceStore);
        Run("[CZ-06] Redaction & DpapiSecretVault: 空用户名密码/Cookie/ApiKey/Token/SID/路径脱敏与DPAPI库", TestRedactionAndVault);
        Run("[CZ-06] DpapiSecretStore: 严格用户级 DPAPI 加密解密往返", TestDpapiUserScope);

        // WFP, Low-Privilege Token & Named Pipe RBAC
        Run("[CZ-09/15] WfpNative & WfpPolicyEngine: x64 ABI对齐、UINT64权重层次与SID安全描述符", TestWfpAbiAndUint64Weights);
        Run("[CZ-10] LowPrivilegeProcessLauncher: CreateRestrictedToken 剥离管理员权限验证", TestRestrictedTokenCreation);
        Run("[CZ-08/16] PolicyRbacAuthorizer: 零副作用ProbeAdminRbac、未绑定默认拒绝与SessionId核验", TestPipeRbacHardened);

        // Account Safety, Signed Manifest & Shared Folder ACL
        Run("[CZ-01] WindowsAccountManager: 账户名校验与严禁复用已有账户保护", TestAccountNameAndNoHijack);
        Run("[CZ-02/03] WorkspaceManifestStore: HMAC防篡改验真、缺清单拒清与删户SID强校验", TestManifestSigningAndTamperRejection);
        Run("[CZ-02/07/17] SharedFolderIsolator: 拒盘符根/非空目录/第三方Allow、防Junction越界与冲突ACE清理修复", TestSharedFolderHardenedSandbox);

        // Environment Baseline, Preview, Surgical Rollback & Strict Locale
        Run("[CZ-24] LocaleTemplateCatalog & TimeZoneCompliance: 禁多时区猜城、自动时区/W32Time/时钟偏差强校验", TestStrictLocaleAndTzCompliance);
        Run("[CZ-22] EnvironmentBaselineStore & Restore: 首次基线永不覆盖与短日期/时制/货币三项对称恢复", TestMultiHopBaselineAndSymmetricRestore);
        Run("[CZ-19/20] EnvironmentPreviewEngine: 回读不符触发回滚、异常触发局部回滚与Deferred状态分离", TestReadbackMismatchExceptionRollbackAndDeferred);

        Run("[R7.5] 桌面代理归属及 Code 官网版本校验", TestClaudeLaunchInputs);
        // App Launch Gate, Browser Confirmation & Cowork
        Run("[地区] 系统扩展地区、半小时与四分之一时区、同规则浏览器映射", TestSystemRegions);
        Run("[地区] 全部城市的冬夏时差、浏览器时区与原设置恢复", TestRegionalRules);
        Run("[自动检查] 浏览器实测、地区差异、错误页与无效出口", TestBrowserObservation);
        Run("[自动检查] 登录会话匹配、断开与显式绑定", TestDesktopSession);
        Run("[CZ-25/26] LaunchReadinessGate & Chrome: 未就绪拒启、禁回退UserProfile、无实测出口禁确认", TestLaunchGateAndBrowserConfirmation);
        Run("[CZ-30] ClaudeApps & Cowork: pwsh首选/CLI环境变量/直连SSH拦截与四层Cowork结论", TestClaudeCliAndCoworkBoundary);

        // Media Privacy Cleaners & Diagnostic Export
        Run("[CZ-31/40] ImagePrivacyCleaner: JPEG方向6保留+SOS后COM清除+WebP方向6保留+字段选择+取消", TestImageOrientationPostSosAndOptions);
        Run("[CZ-32] ImagePrivacyCleaner: 拒绝损坏JPEG/仅签名PNG/错CRC/空WebP/伪造扩展名与并发CreateNew", TestCorruptedImageRejectionAndConcurrency);
        Run("[CZ-33/34] VideoPrivacyCleaner: -map 0:V 排除attached_pic、GPL/静态构建拦截与空JSON拒判", TestVideoAttachedPicAndLgplEnforcement);
        Run("[CZ-06/35] ProfileAndDiagnosticManager: 多档案CRUD、脱敏导入导出与诊断ZIP全量零泄露", TestProfilesAndDiagnosticZipZeroSecretLeak);

        // R3 Cross-Module Integration & Fault-Injection Regression Suite (CZ-01..CZ-44)
        Run("[R3 CZ-01/02/44] WorkspaceLifecycle: 账户创建全阶段故障注入回滚与重复WorkspaceId拦截", R3IntegrationTests.TestProvisionFaultInjectionAllStagesAndDuplicateReserve);
        Run("[R3 CZ-03] WorkspaceLifecycle: 卸载只读预检零写入、多区禁清空WFP与先删户后撤防顺序", R3IntegrationTests.TestCleanupPreflightZeroWritesAndDeleteBeforeUnprotectOrder);
        Run("[R3 CZ-17] SharedFolderIsolator: 独立双SID共享目录、重解析点禁报通过与空目录SDDL回滚", R3IntegrationTests.TestSharedFolderDualDistinctSidsAndEmptyDirSddlRestore);
        Run("[R3 CZ-12/13/14/42/43] ManagedRouteOrchestrator: 3段式WFP、无锁并发熔断(<500ms)、闪退/网卡变动撤权与强类型契约", R3IntegrationTests.TestManagedRouteOrchestratorFaultsLockFreeKillAndContracts);
        Run("[R3 CZ-16] PipeRbac: WorkspaceId 绑定与未绑定 SessionId 标准账户拦截", R3IntegrationTests.TestRbacWorkspaceIdAndUnboundSession);
        Run("[R3 CZ-20/21/22/23/24] Environment & SessionHelper: 账本异常回滚、保留用户漂移、跨SID隔离、3项回读与未测时钟偏差拦截", R3IntegrationTests.TestCodexEnvironmentReproducers);
        Run("[R3 CZ-31/40] ImagePrivacyCleaner: PNG 方向 1-8 全保留与 eXIf/tEXt 选项解耦", R3IntegrationTests.TestPngOrientations1To8AndOptionDecoupling);
        Run("[R3 CZ-08/38/41] Compiled EXEs: CLI/Service/SessionHelper 严格参数解析、未知参数退出码2与版本一致", R3IntegrationTests.TestCompiledExecutablesStrictArgContracts);

        // R4 Phase-1 Admission Blocker Regression Suite (CZ-45, CZ-46, CZ-03, CZ-04, CZ-08, CZ-12, CZ-15)
        Run("[R4 CZ-45] WorkspaceLifecycle: 组合回滚(failDelete/failAcl/末步签盘)+既有目录原ACL恢复与幂等续跑", R4Phase1AdmissionTests.TestCz45CompoundFailuresPreExistingAclAndIdempotentRetry);
        Run("[R4 CZ-03] WorkspaceLifecycle: 三态服务探测(Unknown零写)+WTS会话查询异常+确认后状态漂移拦截", R4Phase1AdmissionTests.TestCz03TriStateServiceUnknownSessionErrorAndPostConfirmDrift);
        Run("[R4 CZ-04/08/15] WfpPolicyEngine: 精确SID/AppID/目标IP语义回读(拒绝SD占位)与逐条指纹差异检测", R4Phase1AdmissionTests.TestCz04Cz08Cz15ExactWfpSemanticVerification);
        Run("[R4 CZ-12/46] Orchestrator撤权后置补撤核验与HostNetworkInspector虚拟网卡严格识别保持", R4Phase1AdmissionTests.TestCz12PostRevokeVerificationAndCz46VirtualNicIntegrity);

        // R5 Phase-1A Blocker & Recovery Regression Suite (Items A, B, C, D)
        Run("[R5 Item A / CZ-45] WorkspaceLifecycle: 早期组加入失败落盘WorkSid可续跑 + SID未确认严禁猜测删户", R5AdmissionTests.TestItemAEarlyGroupAndSidFailureRecovery);
        Run("[R5 Item B / CZ-03] WindowsAccountManager: WTS单会话用户查询失败闭环(确认前后零写入) + 实机只读冒烟", R5AdmissionTests.TestItemBWtsPerSessionQueryFailClosed);
        Run("[R5 Item D / CZ-03/45] WorkspaceLifecycle: 正常卸载续跑保留用户新建共享目录(空目录+含文件目录)且区分建区回滚", R5AdmissionTests.TestItemDDeleteRetryPreservesUserSharedFolder);
        Run("[R5 Item C / CZ-38] EmergencyRunbook: 仅归档清单JSON拒直接验签 + 原受保护库续跑成功且归档完好", R5AdmissionTests.TestItemCEmergencyRunbookArchiveAndOriginalStoreDrill);

        // R6 Phase-1A Real-Machine P1A-01a WFP Enumeration Fix Regression (0x80320004)
        Run("[R6 P1A-01a / CZ-15] WfpPolicyEngine: 跨层NULL模板枚举无0x80320004、归属精准匹配与实机只读审计闭环", R6RealMachineWfpTests.TestWfpNullTemplateEnumOwnershipAndLiveReadOnlyAudit);

        Run("[R7 P1A-04-8] Pipe ACL: 服务端可创建后续实例，工作账户只读写", R7PipeTests.CheckAccessRules);
        Run("[R7 P1A-04-8] Pipe listener: 保持首连接后连续三次请求及并发回读", R7PipeTests.CheckOverlappingConnections);
        Run("[R7.1] Windows 完整 AppID 与同名文件", R71RegressionTests.FullPath);
        Run("[R7.1] 中英文时间与阈值", R71RegressionTests.Clock);
        Run("[R7.1] 未同步与陈旧样本", R71RegressionTests.UnusableClock);
        Run("[R7.1] 原会话写入约束", R71RegressionTests.WriteSession);
        Run("[R7.1] 重登换号与复用", R71RegressionTests.Relogin);
        Run("[R7.1] 复核状态持久化", R71RegressionTests.Persist);
        Run("[R7.3] 批量线路不得推断出口，凭据失败不能保存", () =>
        {
            var temp = Directory.CreateTempSubdirectory("cz-import-");
            try
            {
                var store = new SavedRouteStore(Path.Combine(temp.FullName, "routes.json"));
                var node = new ProxyEndpoint("synthetic", ProxyProtocol.Http, "8.8.8.8", 8080, "sample", "synthetic-value");
                int calls = 0;
                Task<string> Fail(string key) { calls++; throw new IOException("injected"); }
                AssertThrows<ArgumentException>(() => store.ImportAsync("r", node, "", false, Fail).GetAwaiter().GetResult(), "empty exit");
                Assert(calls == 0, "invalid route reached vault");
                AssertThrows<IOException>(() => store.ImportAsync("r", node, "1.1.1.1", false, Fail).GetAwaiter().GetResult(), "vault failure");
                Assert(store.LoadAll().Count == 0 && calls == 1, "failed import saved");
                store.ImportAsync("r", node, "1.1.1.1", true, Task.FromResult).GetAwaiter().GetResult();
                var saved = store.LoadAll().Single();
                Assert(saved.ExpectedExitIPv4 == "1.1.1.1" && saved.IsBackupRoute && saved.SecretVaultId == new ChainRoute("r","r",node,null,"1.1.1.1").CredentialKey(), "wrong imported binding");
                Assert(!File.ReadAllText(Path.Combine(temp.FullName, "routes.json")).Contains("synthetic-value"), "stored inline password");
            }
            finally { temp.Delete(true); }
        });
        Run("[R7.3] 凭据键分离线路、账号与两跳，密码更新不改键", () =>
        {
            var node = new ProxyEndpoint("n", ProxyProtocol.Http, "8.8.8.8", 8080, "user", "synthetic");
            var r = new ChainRoute("a.b", "n", node, null, "1.1.1.1");
            var id = r.CredentialKey();
            Assert(id.Length <= 64 && id != (r with { RouteId="ab" }).CredentialKey(), "ID alias");
            Assert(id != (r with { FirstHop=node with { Username="user2" } }).CredentialKey(), "user alias");
            Assert(id != (r with { FirstHop=node with { Port=8800 } }).CredentialKey(), "port alias");
            Assert(id != (r with { FinalHop=node }).CredentialKey(), "chain alias");
            Assert(id == (r with { RouteId="A.B", FirstHop=node with {Password="changed"} }).CredentialKey(), "rotation");
        });
        Run("[R7.5] 多语言别名、地区差异及未完成账户恢复", R72RegressionTests.LocaleRecovery);
        Run("[R7.2] 分阶段与过期预览", R72RegressionTests.Scope);
        Run("[R7.2] 完整键盘布局", R72RegressionTests.Keyboard);
        Run("[R7.2] 浏览器语言与重登", R72RegressionTests.Browser);
        Run("[R7.2] 双账户及两轮漂移", R72RegressionTests.Verified);
        Run("[R7.2] 持久化故障与撤销", R72RegressionTests.Atomic);
        Run("[R7.2] MSIX 注册和残留", R72RegressionTests.StoreDesktop);
        Run("[应用联网] 官网入口、桌面 Code 和独立命令行", TestDesktopChannel);
        Run("[官网安装] 受控代理、下载域名、发布者和签名", TestDesktopInstaller);
        Run("[官网部署] 整机授权、会话复查与失败分类", TestDesktopProvisioning);
        Run("[应用联网] 双向端口、并发连接、后台服务切换", TestTraffic);
        Run("[应用联网] 真实 IPv4 / IPv6 本机连接表读取", TestLocalTcp);
        Run("[R7.2] 窗口、运行时和清单路径", R72RegressionTests.Launch);

        Console.WriteLine();
        Console.WriteLine($"测试完成：通过 {_passed} 项，失败 {_failed} 项。");
        return _failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action test)
    {
        try
        {
            test();
            _passed++;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.Write("[PASS] ");
            Console.ResetColor();
            Console.WriteLine(name);
        }
        catch (Exception ex)
        {
            _failed++;
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Write("[FAIL] ");
            Console.ResetColor();
            Console.WriteLine($"{name}\n       -> {ex.Message}");
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static void AssertThrows<TException>(Action action, string context) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        throw new Exception($"预期抛出 {typeof(TException).Name}（{context}），但未抛出。");
    }

    private static void TestProfilePath()
    {
        const int badStub = unchecked((int)0x800706F7);
        const string expected = @"C:\Users\专用账户.TEST";
        var path = WorkDesktop.CreateProfilePath("test-sid", "专用账户", (sid, name, buffer, size) =>
        {
            if (size > 260 || size > buffer.Capacity) return badStub;
            if (size <= expected.Length || sid != "test-sid" || name != "专用账户") return unchecked((int)0x80070057);
            buffer.Append(expected);
            return 0;
        });
        Assert(path == expected, "应使用系统返回的完整目录而非猜测用户名");
        AssertThrows<IOException>(() => WorkDesktop.CreateProfilePath("test", "test", (_, _, b, _) =>
        {
            b.Append(expected);
            return badStub;
        }), "API 失败时不得使用输出缓冲区");
        AssertThrows<IOException>(() => WorkDesktop.CreateProfilePath("test", "test", (_, _, _, _) => 0), "空路径必须停止");
    }

    private static void TestWorkDesktop()
    {
        var sandbox = Directory.CreateTempSubdirectory("zone-desktop-");
        try
        {
            var desktop = sandbox.CreateSubdirectory("Desktop");
            var folder = Path.Combine(sandbox.FullName, "Programs");
            var sid = new SecurityIdentifier("S-1-5-21-118324567-234856789-123456788-8765");
            var linkPath = Path.Combine(desktop.FullName, "Microsoft Edge.lnk");
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
            dynamic link = shell.CreateShortcut(linkPath);
            link.TargetPath = Path.Combine(sandbox.FullName, "msedge.exe");
            link.Arguments = "--profile-directory=personal";
            link.Save();
            var original = desktop.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);
            Assert(WorkDesktop.SetListRule(desktop.FullName, sid, true), "未隐藏测试目录");
            Assert(WorkDesktop.SetListRule(desktop.FullName, sid, true), "重复应用失败");
            Assert(!new FileInfo(linkPath).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
                .OfType<FileSystemAccessRule>().Any(r => r.IdentityReference.Equals(sid)), "不得下传到快捷方式");
            var backend = new RealWorkspaceProtectionBackend();
            var entry = backend.CapturePreChangeJournal(desktop.FullName, WorkDesktop.JournalKind, sid);
            Assert(backend.InspectAclEntryRestored(entry, sid) == false && backend.RestoreAclJournalEntry(entry, sid) &&
                backend.InspectAclEntryRestored(entry, sid) == true && backend.RestoreAclJournalEntry(entry, sid), "撤销公共目录权限失败");
            Assert(desktop.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access) == original, "其他权限发生变化");
            WorkDesktop.CollectBrowserLinks(desktop.FullName, folder);
            Assert(File.Exists(linkPath), "不能移动自定义浏览器快捷方式");
            link.Arguments = "";
            link.Save();
            var bytes = File.ReadAllBytes(linkPath);
            WorkDesktop.CollectBrowserLinks(desktop.FullName, folder);
            Assert(!File.Exists(linkPath) && File.ReadAllBytes(Path.Combine(folder, Path.GetFileName(linkPath))).SequenceEqual(bytes), "原快捷方式丢失");
            File.WriteAllBytes(linkPath, bytes);
            WorkDesktop.CollectBrowserLinks(desktop.FullName, folder);
            Assert(File.Exists(linkPath), "不能覆盖同名快捷方式");
            File.WriteAllText(Path.Combine(sandbox.FullName, "ClaudeZone.Cli.exe"), "");
            File.WriteAllText(Path.Combine(sandbox.CreateSubdirectory("app").FullName, "ClaudeZone.App.exe"), "");
            Assert(WorkDesktop.WriteLauncher(desktop.FullName, sandbox.FullName, true) &&
                !WorkDesktop.WriteLauncher(desktop.FullName, sandbox.FullName, true), "新建入口不能覆盖已存在文件");
            WorkDesktop.WriteComputer(desktop.FullName);
            dynamic computer = shell.CreateShortcut(Path.Combine(desktop.FullName, "此电脑.lnk"));
            Assert((string)computer.Arguments == "shell:MyComputerFolder" && Path.GetFileName((string)computer.TargetPath) == "explorer.exe", "此电脑入口错误");
            dynamic launch = shell.CreateShortcut(Path.Combine(desktop.FullName, "Claude Zone.lnk"));
            Assert((string)launch.Arguments == "desktop-launch" && (string)launch.TargetPath == Path.Combine(sandbox.FullName, "ClaudeZone.Cli.exe"), "专用桌面入口错误");
        }
        finally { sandbox.Delete(recursive: true); }
    }

    private static void TestUnifiedVersionStamp()
    {
        Assert(BuildInfo.CandidateVersion == "0.1.2", $"CandidateVersion 预期 0.1.2，实际 {BuildInfo.CandidateVersion}");
        Assert(ProductConstants.Version == BuildInfo.CandidateVersion, "ProductConstants.Version 必须统一指向 BuildInfo.CandidateVersion");
        Assert(BuildInfo.Banner("CLI").Contains("0.1.2"), "Banner 必须包含统一候选版本号");
    }

    private static void TestIsolationPolicy()
    {
        Assert(IsolationPolicy.IsPublicIPv4(IPAddress.Parse("8.8.8.8")), "8.8.8.8 应为公网 IPv4");
        Assert(IsolationPolicy.IsPublicIPv4(IPAddress.Parse("45.77.88.99")), "45.77.88.99 应为公网 IPv4");
        Assert(IsolationPolicy.IsFakeIpRange(IPAddress.Parse("198.18.0.1")), "198.18.0.1 应识别为 Fake-IP");
        Assert(!IsolationPolicy.IsPublicIPv4(IPAddress.Parse("198.18.0.1")), "Fake-IP 不可作为公网 IPv4");
        Assert(!IsolationPolicy.IsPublicIPv4(IPAddress.Parse("127.0.0.1")), "回环地址不可作为公网 IPv4");
        Assert(!IsolationPolicy.IsPublicIPv4(IPAddress.Parse("192.168.1.10")), "私网地址不可作为公网 IPv4");
        Assert(!IsolationPolicy.IsPublicIPv4(IPAddress.Parse("100.64.0.1")), "CGNAT 不可作为公网 IPv4");
        Assert(!IsolationPolicy.IsPublicIPv4(IPAddress.Parse("2001:db8::1")), "IPv6 不可通过 IPv4 校验");
    }

    private static void TestModeTiers()
    {
        Assert(IsolationPolicy.GetIsolationTier(WorkspaceMode.SingleAccountSoft) == NetworkIsolationTier.ExplicitProxySoft, "单账户模式必须为显式代理级软隔离");
        Assert(IsolationPolicy.GetIsolationTier(WorkspaceMode.DualAccountStandard) == NetworkIsolationTier.KernelWfpSidStrong, "双账户标准模式必须为内核级强隔离");
        Assert(IsolationPolicy.GetIsolationTier(WorkspaceMode.DualAccountDeep) == NetworkIsolationTier.KernelWfpSidStrong, "双账户深度模式必须为内核级强隔离");
    }

    private static void TestNodeParsingAndBatchStore()
    {
        var ep = NodeUriParser.Parse("socks5://alice:s3cr3t@45.77.88.99:1080#US-LA");
        Assert(ep.Protocol == ProxyProtocol.Socks5 && ep.Host == "45.77.88.99" && ep.Port == 1080, "SOCKS5 解析失败");
        Assert(!ep.RedactedSummary().Contains("s3cr3t"), "脱敏摘要不得泄露密码");

        AssertThrows<ArgumentException>(() => NodeUriParser.Parse("http://198.18.0.2:7890"), "应拒绝 Fake-IP 节点");
        AssertThrows<ArgumentException>(() => NodeUriParser.Parse("http://127.0.0.1:7890"), "应拒绝本机回环节点");

        // CZ-29: Batch Base64 decode & explicit rejection of unsupported schemes
        var rawSub = "socks5://45.77.88.99:1080#LA\nvmess://unsupported-node\nhttp://1.2.3.4:8080#JP\n";
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawSub));
        var batch = NodeUriParser.ParseBatch(b64);
        Assert(batch.ParsedEndpoints.Length == 2, $"应解析 2 条受支持节点，实际 {batch.ParsedEndpoints.Length}");
        Assert(batch.RejectedLines.Length == 1 && batch.RejectedLines[0].Contains("vmess"), "应明确列出被拒绝的 vmess 行");

        var sandbox = CreateTempSandbox("routes");
        try
        {
            var rs = new SavedRouteStore(Path.Combine(sandbox, "routes.json"));
            rs.Save(new SavedRouteRecord("r1", "LA", ProxyProtocol.Socks5, "45.77.88.99", 1080, "alice", null, null, 0, null, "45.77.88.99", "US", "Los Angeles", "Pacific Standard Time", false, 80, null, null, "sec-r1"));
            rs.Save(new SavedRouteRecord("r2", "JP", ProxyProtocol.Http, "1.2.3.4", 8080, null, null, null, 0, null, "1.2.3.4", "JP", "Tokyo", "Tokyo Standard Time", true, 55, null, null, null));
            Assert(rs.LoadAll().Count == 2, "多线路保存后应读回 2 条");
            Assert(rs.Delete("r1") && rs.LoadAll().Count == 1, "删除线路失败");
        }
        finally { DeleteQuiet(sandbox); }
    }

    private static void TestSingleLanguageDetection()
    {
        var sl = WindowsEditionChecker.Evaluate("Windows 11 家庭中文版", "CoreCountrySpecific", "24H2", "26100");
        Assert(sl.IsSingleLanguageLocked && !sl.SupportsCompleteMode, "家庭中文版必须拦截完整模式");
        var sl2 = WindowsEditionChecker.Evaluate("Windows 11 Home Single Language", "CoreSingleLanguage", "24H2", "26100");
        Assert(sl2.IsSingleLanguageLocked && !sl2.SupportsCompleteMode, "CoreSingleLanguage 必须拦截完整模式");
        var pro = WindowsEditionChecker.Evaluate("Windows 11 Pro", "Professional", "26H2", "26300");
        Assert(!pro.IsSingleLanguageLocked && pro.SupportsCompleteMode, "专业版必须允许完整模式");
    }

    private static void TestEvidenceStore()
    {
        var store = new WorkspaceEvidenceStore();
        var b1 = new EvidenceBinding("S-1-5-21-1", 2, "route-la", "45.77.88.99", 12, "0.5.1-r2", "e1", "0.5.1-r2");
        var epoch1 = store.SetBinding(b1);
        var now = DateTimeOffset.UtcNow;
        Assert(store.TryRecordResult(epoch1, new EvidenceCheckItem("07", "exit", "出口核验", VerificationStatus.Passed, "一致", "", now, now.AddMinutes(5), "Gateway")), "同 epoch 记录应成功");

        var epoch2 = store.SetBinding(b1 with { RouteId = "route-jp", ExpectedExitIPv4 = "103.1.2.3" });
        Assert(epoch2 > epoch1, "切换线路后 epoch 必须递增");
        Assert(!store.TryRecordResult(epoch1, new EvidenceCheckItem("07", "exit", "出口核验", VerificationStatus.Passed, "迟到旧结果", "", now, now.AddMinutes(5))), "旧线路迟到异步结果严禁覆盖新状态");

        store.TryRecordResult(epoch2, new EvidenceCheckItem("07", "exit", "出口核验", VerificationStatus.Passed, "日本一致", "", now, now.AddSeconds(10)));
        Assert(store.Snapshot(now.AddSeconds(15))[0].Status == VerificationStatus.PreviouslyPassed, "过期证据应自动降级");
    }

    private static void TestRedactionAndVault()
    {
        // CZ-06: Empty-username :pass@, token@, Cookie, Set-Cookie, X-Api-Key, access_token, SID, C:\Users\...
        var raw = """
                  socks5://:EmptyUserPass99@45.77.88.99:1080
                  http://BareToken88@1.2.3.4:8080
                  Cookie: session=MyCookieVal77; theme=dark
                  Set-Cookie: sid=SetCookieVal66; HttpOnly
                  X-Api-Key: sk-ant-secret-55
                  access_token=TokAccess44&refresh_token=TokRefresh33
                  user=C:\Users\AliceRealName\Desktop SID=S-1-5-21-1234567890-987654321-11223344-1005
                  """;
        var clean = Redaction.SanitizeText(raw, redactIdentityPaths: true);
        foreach (var forbidden in new[] { "EmptyUserPass99", "BareToken88", "MyCookieVal77", "SetCookieVal66", "sk-ant-secret-55", "TokAccess44", "TokRefresh33", "AliceRealName", "1234567890" })
            Assert(!clean.Contains(forbidden, StringComparison.Ordinal), $"CZ-06 脱敏漏网：{forbidden} 仍在输出中");

        var sandbox = CreateTempSandbox("vault");
        try
        {
            var vault = new DpapiSecretVault(sandbox);
            vault.StoreRouteSecret(new RouteCredentialSecret("route_la", "u1", "P@ssFirst1", "u2", "P@ssFinal2", DateTimeOffset.UtcNow));
            var diskBytes = File.ReadAllText(Path.Combine(sandbox, "route_la.dpapi"), Encoding.Latin1);
            Assert(!diskBytes.Contains("P@ssFirst1") && !diskBytes.Contains("P@ssFinal2"), "DPAPI 密文文件不得含明文密码");
            var loaded = vault.LoadRouteSecret("route_la");
            Assert(loaded is { FirstHopPassword: "P@ssFirst1", FinalHopPassword: "P@ssFinal2" }, "DPAPI 凭据库往返解密失败");
            AssertThrows<ArgumentException>(() => vault.LoadRouteSecret("../evil"), "凭据 ID 必须阻止路径穿越");
        }
        finally { DeleteQuiet(sandbox); }
    }

    private static void TestDpapiUserScope()
    {
        const string secret = "ClaudeZone-SuperSecret-ProxyPass-2026!";
        var cipher = DpapiSecretStore.ProtectStringToBase64(secret);
        Assert(!cipher.Contains("SuperSecret"), "密文不得包含明文");
        Assert(DpapiSecretStore.UnprotectStringFromBase64(cipher) == secret, "DPAPI 解密回读不一致");
    }

    private static void TestWfpAbiAndUint64Weights()
    {
        Assert(Marshal.SizeOf<WfpNative.FwpValue0>() == 16, $"FwpValue0 x64 size expected 16, got {Marshal.SizeOf<WfpNative.FwpValue0>()}");
        Assert(Marshal.SizeOf<WfpNative.FwpmAction0>() == 20, $"FwpmAction0 x64 size expected 20, got {Marshal.SizeOf<WfpNative.FwpmAction0>()}");
        Assert(Marshal.SizeOf<WfpNative.FwpmFilterContextUnion>() == 16, $"FwpmFilterContextUnion size expected 16, got {Marshal.SizeOf<WfpNative.FwpmFilterContextUnion>()}");
        Assert((uint)WfpNative.FwpDataType.Uint64 == 4, "FWP_UINT64 必须为 4 (CZ-09)");

        // CZ-09: Verify explicit UINT64 weight ordering invariant
        Assert(WfpPolicyEngine.WeightWorkPersistentBlock < WfpPolicyEngine.WeightGatewayDefaultBlock, "持久阻断权重应低于网关默认阻断");
        Assert(WfpPolicyEngine.WeightGatewayDefaultBlock < WfpPolicyEngine.WeightNonWorkGatewayPortBlock, "网关默认阻断应低于非专用账户回环拦截");
        Assert(WfpPolicyEngine.WeightNonWorkGatewayPortBlock < WfpPolicyEngine.WeightWorkCallbackPermit, "非专用账户拦截应低于已核验回调放行");
        Assert(WfpPolicyEngine.WeightWorkCallbackPermit < WfpPolicyEngine.WeightGatewayBootstrapDnsPermit, "回调放行应低于 Bootstrap DNS 放行");
        Assert(WfpPolicyEngine.WeightGatewayBootstrapDnsPermit < WfpPolicyEngine.WeightGatewayFirstHopPermit, "DNS 权重应低于第一跳固定放行");
        Assert(WfpPolicyEngine.WeightGatewayFirstHopPermit < WfpPolicyEngine.WeightWorkGatewayPortPermit, "专用账户连接网关权重必须最高（高于非专用账户拦截与持久阻断）");

        var currentSid = WindowsIdentity.GetCurrent().User!;
        var sdBytes = WfpPolicyEngine.BuildUserSidSecurityDescriptorBytes(currentSid);
        var parsedSd = new CommonSecurityDescriptor(false, false, sdBytes, 0);
        Assert(parsedSd.DiscretionaryAcl is { Count: 1 }, "WFP SD DACL 应包含 1 条 MATCH_FILTER ACE");

        // CZ-15: InspectClaudeZoneFilters returns honest snapshot (either AccessDenied or QuerySucceeded) without throwing
        var snap = WfpPolicyEngine.InspectClaudeZoneFilters();
        Assert(snap.QuerySucceeded || snap.AccessDenied, "WFP 只读审计必须明确成功或标记 AccessDenied");
    }

    private static void TestRestrictedTokenCreation()
    {
        // CZ-10: CreateDeprivilegedToken MUST disable BuiltinAdministrators SID and strip privileges
        using var restricted = LowPrivilegeProcessLauncher.CreateDeprivilegedToken();
        Assert(!restricted.IsInvalid, "CreateDeprivilegedToken 应返回有效受限令牌句柄");
        using var restrictedId = new WindowsIdentity(restricted.DangerousGetHandle());
        var principal = new WindowsPrincipal(restrictedId);
        Assert(!principal.IsInRole(WindowsBuiltInRole.Administrator), "受限令牌绝不可拥有 BuiltinAdministrators 权限");
    }

    private static void TestPipeRbacHardened()
    {
        const string workSid = "S-1-5-21-1000-2000-3000-1005";
        var ctx = new PipeServerAuthContext(workSid, AuthorizedWorkSessionId: 2, AuthorizedWorkspaceId: "ws-1");
        var stdGood = new PipeCallerIdentity(1234, workSid, 2, IsElevatedAdmin: false);
        var stdWrongSession = new PipeCallerIdentity(1235, workSid, 9, IsElevatedAdmin: false);
        var stranger = new PipeCallerIdentity(1236, "S-1-5-21-1000-2000-3000-1099", 2, IsElevatedAdmin: false);
        var admin = new PipeCallerIdentity(1237, "S-1-5-21-1000-2000-3000-1001", 1, IsElevatedAdmin: true);

        // CZ-16: Unbound service MUST default-DENY standard callers!
        var unboundCtx = new PipeServerAuthContext(null, null, null);
        var unboundRes = PolicyRbacAuthorizer.Authorize(stdGood, PolicyOperation.GetStatus, unboundCtx);
        Assert(!unboundRes.Allowed && unboundRes.Code == "RBAC_DENIED_UNBOUND_SERVICE", "未绑定 WorkSID 时服务必须默认拒绝非管理员请求");

        // CZ-16: Wrong Windows SessionId MUST be denied!
        var wrongSess = PolicyRbacAuthorizer.Authorize(stdWrongSession, PolicyOperation.GetStatus, ctx);
        Assert(!wrongSess.Allowed && wrongSess.Code == "RBAC_DENIED_SESSION_MISMATCH", "SessionId 不匹配必须被拒绝");

        Assert(PolicyRbacAuthorizer.Authorize(stdGood, PolicyOperation.GetStatus, ctx).Allowed, "合法标准账户同会话 GetStatus 应放行");
        Assert(!PolicyRbacAuthorizer.Authorize(stranger, PolicyOperation.GetStatus, ctx).Allowed, "未知非管理员 SID 必须拒绝");

        // CZ-08: Zero-side-effect ProbeAdminRbac denies standard user & dry-run allows admin!
        var probeStd = PolicyRbacAuthorizer.Authorize(stdGood, PolicyOperation.ProbeAdminRbac, ctx);
        Assert(!probeStd.Allowed && probeStd.Code == "RBAC_DENIED_ADMIN_REQUIRED", "标准账户调用 ProbeAdminRbac 必须被拒绝");
        var probeAdm = PolicyRbacAuthorizer.Authorize(admin, PolicyOperation.ProbeAdminRbac, ctx);
        Assert(probeAdm.Allowed && probeAdm.Code == "ADMIN_DRYRUN_WOULD_ALLOW", "管理员调用 ProbeAdminRbac 必须返回零副作用预检码");
    }

    private static void TestAccountNameAndNoHijack()
    {
        WindowsAccountManager.ValidateAccountName("ClaudeZoneWork");
        AssertThrows<ArgumentException>(() => WindowsAccountManager.ValidateAccountName("Administrator"), "禁止保留名");
        AssertThrows<ArgumentException>(() => WindowsAccountManager.ValidateAccountName("Work User"), "禁止空格");
        AssertThrows<ArgumentException>(() => WindowsAccountManager.ValidateAccountName("A12345678901234567890"), "超过 20 字符应拒绝");

        // CZ-01: ProvisionNewProtectedStandardAccount MUST refuse ANY pre-existing local account (using current user read-only check!)
        var currentShortName = System.Environment.UserName;
        var currentInfo = WindowsAccountManager.InspectAccount(currentShortName);
        if (currentInfo.Exists)
        {
            AssertThrows<InvalidOperationException>(() =>
                WindowsAccountManager.ProvisionNewProtectedStandardAccount(
                    new AccountCreationPlan(currentShortName, "should reject"),
                    "Abc12345!".ToCharArray(),
                    _ => true),
                "CZ-01 必须拒绝复用任何已存在的本地账户");
        }
    }

    private static void TestRememberedRules()
    {
        if (!OperatingSystem.IsWindows()) return;
        var dir = CreateTempSandbox("rule-store");
        try
        {
            var manifests = new WorkspaceManifestStore(dir);
            var ws = manifests.ReserveNewWorkspace(new WorkspaceManifest("2.0","rule-test",BuildInfo.CandidateVersion,
                DateTimeOffset.UtcNow,"Main","S-1-5-21-1-1001","User","S-1-5-21-1-1009",true,true,dir,true,[],[],""));
            var store = new SavedAppRules(dir,ws);
            var exe = System.Environment.ProcessPath!;
            var block = new SavedAppRule(new(exe,AppMode.Block),null);
            var missing = new SavedAppRule(new(Path.Combine(dir,"Missing.exe"),AppMode.ClientDirect),new string('A',64));
            Assert(store.Read().Length==0,"全新工作区不能继承其他授权");
            if (System.Environment.GetEnvironmentVariable("ZONE_TEST_SIGNED_APP") is { Length: > 0 } signed)
            {
                var allow = new AppRule(signed, AppMode.ClientDirect);
                using (var prepared = new PreparedRule(allow)) store.Change(prepared.Entry,()=>{});
                var persisted = new SavedAppRules(dir,ws).Read().Single();
                using var valid = new RuleRestore();
                valid.Prepare([persisted],default);
                Assert(valid.Ready.Single().Entry==persisted,"同一签名文件应通过身份复核");
                using var changed = new RuleRestore();
                changed.Prepare([persisted with {Identity=new string('0',64)}],default);
                Assert(changed.Ready.Count==0 && changed.Skipped.Single()==allow,"已变化的程序不能恢复旧授权");
                store.Change(new(allow with {Mode=AppMode.Zone},null),()=>{});
                Assert(store.Read().Length==0,"删除后重连不应放行");
                Console.WriteLine("[PASS] Signed client: save, reopen, reject mismatched digest, forget");
            }
            store.Change(block,()=>{});
            store.Change(missing,()=>{});
            var reopened = new SavedAppRules(dir,ws);
            using (var restore = new RuleRestore())
            {
                restore.Prepare(reopened.Read(),default);
                Assert(restore.Ready.Single().Entry==block && restore.Skipped.Single()==missing.Rule,"缺失程序不能恢复直连，禁止规则仍生效");
            }
            AssertThrows<InvalidDataException>(()=>new SavedAppRules(dir,ws with {WorkSid="S-1-5-21-1-1010"}).Read(),"换账户不能继承授权");
            AssertThrows<InvalidDataException>(()=>new SavedAppRules(dir,ws with {CreatedUtc=ws.CreatedUtc.AddSeconds(1)}).Read(),"同名新建工作区不能继承授权");
            var forget = new SavedAppRule(missing.Rule with { Mode=AppMode.Zone },null);
            AssertThrows<IOException>(()=>store.Change(forget,()=>throw new IOException()),"应用失败必须回滚");
            Assert(store.Read().Length==2 && !Directory.EnumerateFiles(dir,"*.tmp").Any(),"原设置保留，暂存已清除");
            store.Change(forget,()=>{});
            Assert(reopened.Read().Single()==block,"跟随 Zone 必须清除未恢复条目");
            var file=SavedAppRules.FilePath(dir,ws.WorkspaceId);
            var bytes=File.ReadAllBytes(file);
            bytes[^1]^=1;
            File.WriteAllBytes(file,bytes);
            AssertThrows<System.ComponentModel.Win32Exception>(()=>store.Read(),"损坏规则不应进入恢复流程");
            Assert(manifests.DeleteManifest(ws.WorkspaceId) && !File.Exists(file),"移除工作区应同步清理规则");
        }
        finally { DeleteQuiet(dir); }
    }

    private static void TestManifestSigningAndTamperRejection()
    {
        var sandbox = CreateTempSandbox("manifest");
        try
        {
            var store = new WorkspaceManifestStore(sandbox);
            var signed = store.SaveSigned(new WorkspaceManifest(
                "2.0", "ws-test", BuildInfo.CandidateVersion, DateTimeOffset.UtcNow,
                "MainUser", "S-1-5-21-1-1001", "WorkUser", "S-1-5-21-1-1009",
                AccountCreatedByClaudeZone: true, AccountOriginallyDisabled: true,
                SharedFolderPath: Path.Combine(sandbox, "Shared"), SharedFolderCreatedByClaudeZone: true,
                AclJournal: [], PersistentWfpFilterIds: [101, 102], IntegrityHmacSha256: ""));

            var path = store.GetManifestPath("ws-test");
            var loaded = store.LoadAndVerify(path);
            var misnamed = store.GetManifestPath("ws-other");
            File.Copy(path, misnamed);
            AssertThrows<InvalidOperationException>(() => store.ListVerifiedManifests(), "身份不匹配时不能将其他工作区视为不存在");
            File.Delete(misnamed);
            Assert(loaded.WorkSid == signed.WorkSid && loaded.IntegrityHmacSha256 == signed.IntegrityHmacSha256, "签名清单回读验真失败");

            // Tamper with 1 field -> MUST fail cryptographic HMAC verification (CZ-03)!
            var tampered = File.ReadAllText(path, Encoding.UTF8).Replace("WorkUser", "VictimUser");
            File.WriteAllText(path, tampered, Encoding.UTF8);
            AssertThrows<InvalidOperationException>(() => store.LoadAndVerify(path), "篡改后的清单必须被 HMAC 校验拒绝");

            // Missing manifest -> MUST throw FileNotFoundException (never proceed blindly!)
            AssertThrows<FileNotFoundException>(() => store.LoadAndVerify(Path.Combine(sandbox, "missing.json")), "缺失清单必须拒绝清理");

            // CZ-03: DeleteLocalUserByVerifiedSid refuses non-ClaudeZone account even without touching OS!
            AssertThrows<InvalidOperationException>(() =>
                WindowsAccountManager.DeleteLocalUserByVerifiedSid("CZTestFake", "S-1-5-21-1-9999", createdByClaudeZone: false),
                "非本软件新建账户严禁删除");
        }
        finally { DeleteQuiet(sandbox); }
    }

    private static void TestSharedFolderHardenedSandbox()
    {
        // CZ-02: Volume root, OS dirs, UserProfile, AppBase, and non-empty directories MUST all be rejected!
        AssertThrows<InvalidOperationException>(() => SharedFolderIsolator.ValidateCandidateSharedFolderPath(@"D:\"), "CZ-02 禁止将盘符根目录设为共享文件夹");
        AssertThrows<InvalidOperationException>(() => SharedFolderIsolator.ValidateCandidateSharedFolderPath(@"C:\Windows\Temp\CZ"), "CZ-02 禁止系统目录");
        AssertThrows<InvalidOperationException>(() => SharedFolderIsolator.ValidateCandidateSharedFolderPath(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile)), "CZ-02 禁止主账户目录重叠");
        AssertThrows<InvalidOperationException>(() => SharedFolderIsolator.ValidateCandidateSharedFolderPath(AppContext.BaseDirectory), "CZ-02 禁止程序安装目录重叠");

        var sandbox = Path.Combine(Path.GetPathRoot(AppContext.BaseDirectory) ?? @"D:\", "CZTestSandbox-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(sandbox);
        try
        {
            // Non-empty pre-existing directory MUST be rejected!
            var nonEmpty = Path.Combine(sandbox, "HasFiles");
            Directory.CreateDirectory(nonEmpty);
            File.WriteAllText(Path.Combine(nonEmpty, "existing.txt"), "precious");
            AssertThrows<InvalidOperationException>(() => SharedFolderIsolator.ValidateCandidateSharedFolderPath(nonEmpty), "CZ-02 禁止将已有非空目录直接覆盖为共享目录");

            var currentSid = WindowsIdentity.GetCurrent().User!;
            var shared = Path.Combine(sandbox, "UniqueShared");
            var journal = SharedFolderIsolator.ConfigureUniqueSharedFolder(shared, currentSid, currentSid);
            Assert(!journal.ExistedBefore, "新建共享目录日志应记录 ExistedBefore=false");
            Assert(SharedFolderIsolator.VerifyUniqueSharedFolderAcl(shared, currentSid, currentSid), "共享目录 ACL 验真应通过");

            // CZ-17: Adding an extraneous 3rd-party Allow (Users) MUST fail VerifyUniqueSharedFolderAcl!
            var dirInfo = new DirectoryInfo(shared);
            var badAcl = dirInfo.GetAccessControl();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var usersRule = new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow);
            badAcl.AddAccessRule(usersRule);
            dirInfo.SetAccessControl(badAcl);
            Assert(!SharedFolderIsolator.VerifyUniqueSharedFolderAcl(shared, currentSid, currentSid), "CZ-17 存在多余 BuiltinUsers Allow 时必须判为不通过");
            badAcl.RemoveAccessRuleSpecific(usersRule);
            dirInfo.SetAccessControl(badAcl);
            Assert(SharedFolderIsolator.VerifyUniqueSharedFolderAcl(shared, currentSid, currentSid), "移除多余 ACE 后应重新通过");

            // CZ-17: Child file with BOTH broken inheritance AND conflicting explicit Allow(Users) -> Repair MUST strip conflicting explicit ACE & pass re-verify!
            var movedFile = Path.Combine(shared, "moved_conflict.txt");
            File.WriteAllText(movedFile, "hello");
            var fInfo = new FileInfo(movedFile);
            var fSec = fInfo.GetAccessControl();
            fSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
            fSec.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.Read, AccessControlType.Allow));
            fInfo.SetAccessControl(fSec);

            // CZ-07: NTFS Junction escaping shared root MUST be blocked by handle verification!
            var outsideTarget = Path.Combine(sandbox, "OutsideSecret");
            Directory.CreateDirectory(outsideTarget);
            var otherSid = new SecurityIdentifier(WellKnownSidType.BuiltinGuestsSid, null);
            Assert(!SharedFolderIsolator.VerifyRestrictedDirectory(outsideTarget, otherSid), "不得推断目录已限制");
            SharedFolderIsolator.ApplyWorkSidDenyIsolation(outsideTarget, otherSid);
            Assert(SharedFolderIsolator.VerifyRestrictedDirectory(outsideTarget, otherSid) &&
                !SharedFolderIsolator.VerifyRestrictedDirectory(outsideTarget, usersSid), "必须核对限制目录的目标账户");
            var junctionPath = Path.Combine(shared, "EvilJunction");
            using (var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionPath}\" \"{outsideTarget}\"") { UseShellExecute = false, CreateNoWindow = true }))
                p?.WaitForExit(3000);

            AssertThrows<InvalidOperationException>(() => SharedFolderIsolator.VerifyHandleNoReparseAndWithinRoot(junctionPath, shared), "CZ-07 句柄核验必须拦截 Junction");

            var auditBefore = SharedFolderIsolator.AuditAndRepairSharedFolder(shared, currentSid, currentSid, applyRepair: false);
            Assert(auditBefore.MissingInheritanceItems.Length == 1 && auditBefore.ConflictingExplicitAceItems.Length == 1 && auditBefore.ReparsePointBlockedItems.Length == 1,
                "应同时检出继承缺失、显式冲突 ACE 与 Junction");

            var auditAfter = SharedFolderIsolator.AuditAndRepairSharedFolder(shared, currentSid, currentSid, applyRepair: true);
            Assert(auditAfter.RepairedItems == 1 && !auditAfter.VerifiedAfterRepair && auditAfter.ReparsePointBlockedItems.Length == 1,
                "CZ-17 修复应清除冲突显式 ACE，但存在 Junction 时 VerifiedAfterRepair 必须为 false");
            Directory.Delete(junctionPath);
            var auditFinal = SharedFolderIsolator.AuditAndRepairSharedFolder(shared, currentSid, currentSid, applyRepair: false);
            Assert(auditFinal.VerifiedAfterRepair, "移除 Junction 后二次全量复核应通过");
        }
        finally
        {
            var jp = Path.Combine(sandbox, "UniqueShared", "EvilJunction");
            if (Directory.Exists(jp)) Directory.Delete(jp);
            DeleteQuiet(sandbox);
        }
    }

    private static void TestStrictLocaleAndTzCompliance()
    {
        var winterUtc = new DateTimeOffset(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);
        var summerUtc = new DateTimeOffset(2026, 7, 15, 12, 0, 0, TimeSpan.Zero);
        Assert(LocaleTemplateCatalog.ComputeExpectedOffsetAtUtc("Pacific Standard Time", winterUtc) == TimeSpan.FromHours(-8), "洛杉矶冬令时应为 UTC-8");
        Assert(LocaleTemplateCatalog.ComputeExpectedOffsetAtUtc("Pacific Standard Time", summerUtc) == TimeSpan.FromHours(-7), "洛杉矶夏令时应为 UTC-7");

        // CZ-24: Multi-timezone country without city MUST NEVER guess Los Angeles!
        var usNoCity = LocaleTemplateCatalog.MatchStrict(ianaTimeZone: null, countryCode: "US", city: null);
        Assert(usNoCity.IsAmbiguousMultiTimezone && usNoCity.Matched is null, "CZ-24 多时区国家缺城市时严禁自动猜测默认城市");
        var jpOnly = LocaleTemplateCatalog.MatchStrict(ianaTimeZone: null, countryCode: "JP", city: null);
        Assert(!jpOnly.IsAmbiguousMultiTimezone && jpOnly.Matched?.TemplateId == "jp-tokyo", "单时区国家日本应可确定匹配东京");

        // CZ-24: TimeZoneCompliance MUST fail when AutoTzDisabled==false OR W32TimeRunning==false OR ClockDrift > 30s!
        var failAutoTz = WindowsEnvironmentInspector.CheckTimeZoneCompliance("Pacific Standard Time", "Pacific Standard Time", autoTzDisabled: false, w32TimeRunning: true, winterUtc);
        Assert(!failAutoTz.IsCompliant, "CZ-24 自动时区未关闭时严禁判为合规");
        var failW32 = WindowsEnvironmentInspector.CheckTimeZoneCompliance("Pacific Standard Time", "Pacific Standard Time", autoTzDisabled: true, w32TimeRunning: false, winterUtc);
        Assert(!failW32.IsCompliant, "CZ-24 W32Time 未运行时严禁判为合规");
        var failDrift = WindowsEnvironmentInspector.CheckTimeZoneCompliance("Pacific Standard Time", "Pacific Standard Time", autoTzDisabled: true, w32TimeRunning: true, winterUtc, observedClockDriftSeconds: 45.0);
        Assert(!failDrift.IsCompliant, "CZ-24 UTC 偏差超过 30 秒时严禁判为合规");
        var passAll = WindowsEnvironmentInspector.CheckTimeZoneCompliance("Pacific Standard Time", "Pacific Standard Time", autoTzDisabled: true, w32TimeRunning: true, winterUtc, dynamicDstDisabled: false, expectedObservesDst: true, observedClockDriftSeconds: 1.5);
        Assert(passAll.IsCompliant, "全部条件满足时应通过合规检查");
    }

    internal static EnvironmentSnapshot MakeTestSnapshot(string tz, string shortDate = "yyyy/M/d", bool use24h = true, string currency = "¥") =>
        new(
            CapturedUtc: DateTimeOffset.UtcNow, SnapshotLabel: "Test",
            SystemTimeZoneId: tz, DynamicDaylightTimeDisabled: false, AutoTimeZoneDisabled: false,
            TzAutoUpdateOriginalStart: 3, TzAutoUpdateKeyExisted: true, W32TimeRunning: true,
            SystemNonUnicodeLocale: "zh-CN", SystemPreferredUiLanguage: "zh-CN",
            AccountSid: "S-1-5-21-1005", AccountDisplayLanguage: "zh-CN", AccountPreferredLanguages: ["zh-CN"],
            AccountCultureName: "zh-CN", AccountGeoId: 45, AccountKeyboardLayout: "00000804",
            AccountKeyboardPreloadList: ["00000804"], KeepUsLoginKeyboard: false,
            AccountShortDate: shortDate, AccountUses24HourClock: use24h, AccountCurrencySymbol: currency,
            AccountMeasurementSystem: "Metric", BrowserLanguage: "zh-CN",
            OriginalProxyEnabled: false, OriginalProxyServer: "");

    private static void TestMultiHopBaselineAndSymmetricRestore()
    {
        var sandbox = CreateTempSandbox("env");
        try
        {
            var store = new EnvironmentBaselineStore(Path.Combine(sandbox, "baseline.json"));
            var original = MakeTestSnapshot("China Standard Time", "yyyy/M/d", true, "¥");
            Assert(store.EnsureFirstBaselineFrozen(original), "首次基线冻结应返回 true");
            Assert(!store.EnsureFirstBaselineFrozen(original with { SystemTimeZoneId = "Tokyo Standard Time" }), "后续冻结严禁覆盖首次基线");

            // CZ-22: Modify ONLY ShortDate, Uses24HourClock, CurrencySymbol -> BuildRestoreDailyPreview MUST produce 3 WillChange items!
            var mutated3 = original with { AccountShortDate = "M/d/yyyy", AccountUses24HourClock = false, AccountCurrencySymbol = "$" };
            var restore3 = EnvironmentPreviewEngine.BuildRestoreDailyPreview(mutated3, original, mutated3);
            var changedKeys = restore3.Items.Where(i => i.WillChange).Select(i => i.FieldKey).ToHashSet();
            Assert(changedKeys.SetEquals(["AccountShortDate", "AccountUses24HourClock", "AccountCurrencySymbol"]),
                $"CZ-22 预期恢复短日期/时制/货币 3 项，实际生成 {changedKeys.Count} 项 ({string.Join(",", changedKeys)})");
        }
        finally { DeleteQuiet(sandbox); }
    }

    private static void TestReadbackMismatchExceptionRollbackAndDeferred()
    {
        var current = MakeTestSnapshot("China Standard Time");
        var tokyo = LocaleTemplateCatalog.FindById("jp-tokyo")!;
        var plan = EnvironmentPreviewEngine.BuildApplyTemplatePreview(current, tokyo, WorkspaceMode.DualAccountStandard,
            new EnvironmentApplyOptions(false, false, KeepUsKeyboardForLogin: true));

        // 1) CZ-19: Mismatched readback MUST fail and trigger rollback (when live value mutated to TargetValue!)
        var rolledBackOnMismatch = 0;
        var resMismatch = EnvironmentPreviewEngine.ExecuteWithSurgicalRollback(
            plan, userExplicitlyConfirmed: true,
            writeAndReadback: item => item.FieldKey == "SystemTimeZoneId"
                ? new FieldWriteOutcome(FieldExecutionStatus.AppliedAndVerified, "WRONG_TZ_READBACK", null)
                : new FieldWriteOutcome(FieldExecutionStatus.AppliedAndVerified, item.TargetValue, null),
            readCurrentValue: k => k == "SystemTimeZoneId" ? tokyo.WindowsTimeZoneId : "",
            rollbackField: (_, _) => { rolledBackOnMismatch++; return true; });
        Assert(!resMismatch.FullyApplied && resMismatch.RolledBack && rolledBackOnMismatch == 1, "CZ-19 回读不符必须判定失败并回滚");

        // 2) CZ-20: Thrown exception on 2nd field MUST catch and trigger surgical rollback of 1st field!
        var state = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var step = 0;
        var resEx = EnvironmentPreviewEngine.ExecuteWithSurgicalRollback(
            plan, userExplicitlyConfirmed: true,
            writeAndReadback: item =>
            {
                step++;
                if (step == 2) throw new UnauthorizedAccessException("模拟第 2 项抛异常");
                state[item.FieldKey] = item.TargetValue;
                return new FieldWriteOutcome(FieldExecutionStatus.AppliedAndVerified, item.TargetValue, null);
            },
            readCurrentValue: k => state.TryGetValue(k, out var v) ? v : "",
            rollbackField: (k, orig) => { state[k] = orig; return true; });
        Assert(!resEx.FullyApplied && resEx.RolledBack && resEx.RolledBackFields.Count == 1 && state["SystemTimeZoneId"] == "China Standard Time",
            "CZ-20 写入抛出异常时必须捕获并回滚之前已写字段");

        // 3) CZ-19: Deferred account tasks MUST be separated (HasDeferredAccountTasks=true, FullyApplied=false!)
        var resDef = EnvironmentPreviewEngine.ExecuteWithSurgicalRollback(
            plan, userExplicitlyConfirmed: true,
            writeAndReadback: item => item.Scope == EnvironmentFieldScope.MachineSystem
                ? new FieldWriteOutcome(FieldExecutionStatus.AppliedAndVerified, item.TargetValue, null)
                : new FieldWriteOutcome(FieldExecutionStatus.DeferredToTargetSession, null, "待目标会话"),
            readCurrentValue: _ => "",
            rollbackField: (_, _) => true);
        Assert(!resDef.FullyApplied && resDef.HasDeferredAccountTasks && resDef.DeferredFields.Count > 0,
            "CZ-19 账户待办项绝不可计为 FullyApplied");
    }

    private static void TestSystemRegions()
    {
        var all = LocaleTemplateCatalog.All;
        Assert(all.Count == all.Select(t => t.TemplateId).Distinct().Count(), "地区标识冲突");
        foreach (var t in all)
        {
            Assert(LocaleTemplateCatalog.MatchStrict(t.IanaTimeZoneId, t.CountryCode, null).Matched == t, t.TemplateId + " 时区回读");
            Assert(LocaleTemplateCatalog.FindById(t.TemplateId) == t && t.WindowsGeoId > 0, t.TemplateId + " 地区回读");
            _ = ChromeWorkspaceManager.BuildHardenedLaunchArguments("test-profile", 18443, t.DisplayLanguageTag);
        }
        foreach (var (cc, iana, minutes) in new[] { ("CA", "America/Toronto", -300), ("CA", "America/Vancouver", -480),
            ("AU", "Australia/Sydney", 660), ("AU", "Australia/Adelaide", 630), ("IN", "Asia/Kolkata", 330),
            ("NP", "Asia/Kathmandu", 345), ("KR", "Asia/Seoul", 540), ("NL", "Europe/Amsterdam", 60), ("US", "America/Denver", -420) })
        {
            var target = LocaleTemplateCatalog.MatchStrict(iana, cc, null).Matched;
            Assert(target != null && LocaleTemplateCatalog.ComputeExpectedOffsetAtUtc(target.WindowsTimeZoneId,
                new DateTimeOffset(2026, 1, 15, 12, 0, 0, TimeSpan.Zero)).TotalMinutes == minutes, cc + iana);
        }
        Assert(LocaleTemplateCatalog.MatchStrict(null, "CA", null).Matched == null &&
               LocaleTemplateCatalog.MatchStrict("Asia/Tokyo", "KR", null).Matched == null &&
               LocaleTemplateCatalog.MatchStrict("Europe/Amsterdam", "DE", null).Matched == null &&
               LocaleTemplateCatalog.MatchStrict("Etc/GMT-9", "JP", null).Matched == null, "不能根据相同时差或冲突国家匹配");
        var nl = LocaleTemplateCatalog.MatchStrict(null, "NL", null).Matched!;
        var obs = new BrowserObservation("45.77.88.99", "nl-NL", "Europe/Berlin");
        Assert(obs.Compare(obs.Ip, nl, "route", 4).Status == VerificationStatus.Passed, "兼容 Windows 规则的代表时区");
    }

    private static void TestRegionalRules()
    {
        var offsets = new Dictionary<string, (int January, int July)> {
            ["us-los-angeles"] = (-8,-7), ["us-new-york"] = (-5,-4), ["us-chicago"] = (-6,-5),
            ["us-phoenix"] = (-7,-7), ["us-honolulu"] = (-10,-10), ["jp-tokyo"] = (9,9),
            ["gb-london"] = (0,1), ["sg-singapore"] = (8,8), ["de-frankfurt"] = (1,2)
        };
        foreach (var city in LocaleTemplateCatalog.BuiltInTemplates)
        {
            var id = city.WindowsTimeZoneId;
            var hours = offsets[city.TemplateId];
            Assert(TimeZoneInfo.TryConvertWindowsIdToIanaId(id, out var iana) && iana == city.IanaTimeZoneId, city.TemplateId + " Windows/IANA 对照");
            foreach (var (month, offset) in new[] { (1, hours.January), (7, hours.July) })
            {
                var utc = new DateTimeOffset(2026, month, 15, 12, 0, 0, TimeSpan.Zero);
                TimeZoneComplianceReport Check(bool? disabled) => WindowsEnvironmentInspector.CheckTimeZoneCompliance(
                    id, id, true, true, utc, disabled, city.ObservesDaylightSaving, 0);
                Assert(Check(false) is { IsCompliant: true } result && result.ActualCurrentOffset == TimeSpan.FromHours(offset) &&
                    !Check(true).IsCompliant && !Check(null).IsCompliant, $"{id} month={month}");
            }
            var old = MakeTestSnapshot(id) with { DynamicDaylightTimeDisabled = true };
            var fixedRules = old with { DynamicDaylightTimeDisabled = false };
            EnvironmentDiffItem Rule(EnvironmentSnapshot snap) => EnvironmentPreviewEngine.BuildApplyTemplatePreview(snap, city,
                WorkspaceMode.DualAccountStandard, new EnvironmentApplyOptions(false, false, true)).Items.Single(i => i.FieldKey == "DynamicDaylightTimeDisabled");
            Assert(Rule(old) is { WillChange: true, TargetValue: "已启用" } && !Rule(fixedRules).WillChange, id + " 日期规则幂等");
            Assert(EnvironmentPreviewEngine.BuildRestoreDailyPreview(fixedRules, old, fixedRules).Items.Any(i =>
                i.FieldKey == "DynamicDaylightTimeDisabled" && i.WillChange && i.TargetValue == "已关闭"), id + " 恢复原设置");
            var browser = new BrowserObservation("45.77.88.99", city.DisplayLanguageTag, city.IanaTimeZoneId);
            Assert(browser.Compare(browser.Ip, city, "route", 3).Status == VerificationStatus.Passed, id + " 浏览器");
            var wrong = browser with { Zone = city.CountryCode == "JP" ? "Asia/Seoul" : "Etc/GMT" };
            var proof = wrong.Compare(browser.Ip, city, "route", 3);
            Assert(proof.Status == VerificationStatus.Failed && wrong.Summary(city, proof) == "时区不符", id + " 不以时差代替城市");
        }
    }

    private static void TestBrowserObservation()
    {
        const string locale = "<html><head></head><body>CZ1|ja|Asia/Tokyo|END</body></html>";
        const string address = "<html><head></head><body><pre>45.77.88.99</pre></body></html>";
        var jp = LocaleTemplateCatalog.BuiltInTemplates.Single(x => x.TemplateId == "jp-tokyo");
        var probe = BrowserProbe.Parse(address, locale);
        VerificationStatus Check(BrowserObservation observation) => observation.Compare("45.77.88.99", jp, "route", 4).Status;
        Assert(Check(probe) == VerificationStatus.Passed && probe.Language == "ja", "中性语言代码应保留");
        Assert(Check(probe with { Language = "en-US" }) == VerificationStatus.Failed &&
            Check(probe with { Zone = "Etc/GMT-9" }) == VerificationStatus.Failed &&
            Check(probe with { Zone = "Asia/Shanghai" }) == VerificationStatus.Failed &&
            Check(probe with { Ip = "1.1.1.1" }) == VerificationStatus.Failed, "任一项不一致不可通过");
        AssertThrows<InvalidDataException>(() => BrowserProbe.Parse(address.Replace("45.77.88.99", "127.0.0.1"), locale), "回环地址无效");
        AssertThrows<InvalidDataException>(() => BrowserProbe.Parse("error" + address, locale), "错误页不可采信");
        AssertThrows<InvalidDataException>(() => BrowserProbe.Parse(address, ""), "环境缺失");
    }

    private static void TestDesktopProvisioning()
    {
        var path = DesktopProvisioning.PackagePath;
        var cmd = DesktopProvisioning.Command(path, path);
        Assert(cmd.FileName == Path.Combine(System.Environment.SystemDirectory, "Dism.exe") && !cmd.UseShellExecute &&
            cmd.Verb == "" && cmd.CreateNoWindow && cmd.WorkingDirectory == System.Environment.SystemDirectory &&
            cmd.ArgumentList.Contains("/NoRestart") && cmd.ArgumentList.Contains("/Add-ProvisionedAppxPackage") &&
            cmd.ArgumentList.Contains("/Region:all") && cmd.ArgumentList.Contains("/PackagePath:" + path), "固定 Windows 工具及完整包，不经 App Installer");
        AssertThrows<InvalidDataException>(() => DesktopProvisioning.Command(path + ".other.msix", path), "拒绝其他包路径");
        AssertThrows<InvalidDataException>(() => DesktopProvisioning.Command(@"\\server\share\Claude.msix", path), "拒绝网络共享");
        Assert(DesktopProvisioning.RequiresSignOut(100, 90) && !DesktopProvisioning.RequiresSignOut(100, 110) &&
            !DesktopProvisioning.RequiresSignOut(0, 90) && !DesktopProvisioning.RequiresSignOut(100, null), "锁屏不等于注销，不永久阻止重试");
        var start = new DesktopProvisioning.Result(DesktopProvisioning.Step.Start, 1223);
        var failed = new DesktopProvisioning.Result(DesktopProvisioning.Step.Deploy, unchecked((int)0x800704C7));
        Assert(start.Message.Contains("没有启动") && start.Message.Contains("0x800704C7") &&
            failed.Message.Contains("取消") && failed.Message.Contains("0x800704C7"), "区分启动和部署，统一错误码");
        var version = new Version(19, 56994, 1, 0);
        const string row = "PackageName : Claude_19.56994.1.0_x64__pzs8sxrjxfjjc\r\n";
        Assert(DesktopProvisioning.HasOfficialPackage("other\n" + row, version) &&
            !DesktopProvisioning.HasOfficialPackage(row, new Version(20, 0)) &&
            !DesktopProvisioning.HasOfficialPackage(row.Replace("pzs8sxrjxfjjc", "fnn82j28hfe8t"), version) &&
            !DesktopProvisioning.HasOfficialPackage(row.Replace("PackageName", "DisplayName"), version) &&
            !DesktopProvisioning.HasOfficialPackage("Staged", version), "整机记录必须匹配官网身份及版本，暂存与商店版不算");
        var file = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".msix");
        try
        {
            File.WriteAllText(file, "not a signed Claude package");
            AssertThrows<InvalidDataException>(() => { using var locked = new DesktopProvisioning.LockedPackage(file); }, "签名无效时拒绝进入授权");
            using var handle = File.Open(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        }
        finally { File.Delete(file); }
    }

    private static void TestDesktopInstaller()
    {
        var release = new Uri("https://downloads.claude.ai/releases/win32/x64/1/Claude.msix");
        using var handler = DesktopInstaller.Handler(18443);
        Assert(handler.UseProxy && !handler.AllowAutoRedirect && !handler.UseCookies &&
            handler.Proxy?.GetProxy(release)?.AbsoluteUri == "http://127.0.0.1:18443/", "必须固定使用受控端口");
        Assert(DesktopInstaller.IsRelease(release) && !DesktopInstaller.IsRelease(new Uri("/local", UriKind.Relative)), "要求绝对下载地址");
        foreach (var bad in new[] { "http://downloads.claude.ai", "https://downloads.claude.ai.example", "https://downloads.claude.ai:9090", "https://user@downloads.claude.ai" })
            Assert(!DesktopInstaller.IsRelease(new Uri(bad + release.AbsolutePath)), "拒绝不可信重定向");
        Assert(!DesktopInstaller.IsRelease(new Uri(release.AbsoluteUri + ".exe")), "拒绝引导安装器");
        Assert(DesktopInstaller.OfficialPublisher("""CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US, SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US""") && !DesktopInstaller.OfficialPublisher("CN=Anthropic"), "官网发布者与包族必须相符");
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".msix");
        try
        {
            File.WriteAllText(path, "not an installer");
            try { DesktopInstaller.Verify(path); throw new Exception("未拒绝伪安装包"); }
            catch (InvalidDataException) { }
        }
        finally { File.Delete(path); }
    }

    private static void TestDesktopChannel()
    {
        string[] packages = ["AnthropicPBC.Claude_9.1.0.0_x64__fnn82j28hfe8t", "Claude_5.0.0.0_x64__pzs8sxrjxfjjc"];
        var app = DesktopPackage.Classify(packages, false);
        Assert(!app.DirectReady && !app.StoreOnly && app.Version == "5.0.0.0", "没有 Windows 入口不能直接启动");
        Assert((app with { ApplicationId = "Claude_pzs8sxrjxfjjc!Claude" }).DirectReady, "官网版优先");
        Assert(!DesktopPackage.Classify(["Claude_5.0.0.0_x64__other"], true).Installed, "拒绝同名包");
        var store = DesktopPackage.Classify([packages[0]], false) with { ApplicationId = "AnthropicPBC.Claude_fnn82j28hfe8t!Claude" };
        Assert(store.StoreOnly && !store.DirectReady, "商店版不得代替官网版");
        bool Bundled(string path) => AppTraffic.BundledCode(path, @"C:\Local", @"C:\Roaming");
        Assert(Bundled(@"C:\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.0\abcdef\claude.exe") &&
            Bundled(@"C:\Roaming\Claude\claude-code\2.1.0\claude.exe"), "桌面 Code 数据目录");
        Assert(!Bundled(@"C:\Local\Claude-Data\other\claude-code\2.1.0\claude.exe") &&
            !Bundled(@"C:\Users\someone\.local\bin\claude.exe"), "不混入其他进程");
    }

    private static void TestTraffic()
    {
        AppSocket client = new(10, 51111, 18443, true, false), server = new(20, 18443, 51111, true, false);
        string Check(params AppSocket[] rows) => AppTraffic.Describe([..rows], [10], 20, 18443);
        Assert(Check(client, server).Contains("连接 Zone"), "匹配网关");
        Assert(!Check(client).Contains("连接 Zone") && !Check(client, server with { Pid = 30 }).Contains("连接 Zone") &&
            !Check(client, server with { PeerPort = 51112 }).Contains("连接 Zone") && !Check(server).Contains("连接 Zone"), "不能仅凭端口判定");
        Assert(Check(client, server, new(10, 51112, 443, false, true)).Contains("其他非本机"), "不能隐藏其他连接");
        Assert(AppTraffic.ServiceStatus(([10], false), ([11], false), [client,server], 20, 18443).Contains("无法"), "服务重启");
        Assert(AppTraffic.ServiceStatus(([10,11], false), ([10,11], false), [client,server], 20, 18443).Contains("多个"), "多个服务");
    }

    private static void TestLocalTcp()
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            if (address.Equals(IPAddress.IPv6Loopback) && !System.Net.Sockets.Socket.OSSupportsIPv6) continue;
            using var listener = new System.Net.Sockets.TcpListener(address, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var client = new System.Net.Sockets.TcpClient(address.AddressFamily);
            client.Connect(address, port);
            using var accepted = listener.AcceptTcpClient();
            int localPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
            int pid = System.Environment.ProcessId;
            var rows = AppTcpTable.Read([pid]);
            bool pair = address.Equals(IPAddress.Loopback);
            Assert(rows.Contains(new(pid, localPort, port, pair, false)) && rows.Contains(new(pid, port, localPort, pair, false)), "真实双向端口 " + address);
        }
    }

    private static void TestDesktopSession()
    {
        var context = new PipeServerAuthContext("work", null, "zone");
        var caller = new PipeCallerIdentity(1, "work", 3, false);
        var active = new InteractiveLogon("work", 3, 100);
        bool Allowed(InteractiveLogon? desktop) => PolicyRbacAuthorizer.Authorize(caller, PolicyOperation.RequestLaunchAuthorization,
            PolicyRbacAuthorizer.BindActiveDesktop(context, caller, _ => desktop)).Allowed;
        Assert(Allowed(active) && !Allowed(null) && !Allowed(active with { Sid = "other" }) &&
            !Allowed(active with { SessionId = 4 }) && !Allowed(active with { LogonFileTime = 0 }), "只允许同一活动专用会话");
        context = context with { AuthorizedWorkSessionId = 4 };
        Assert(!Allowed(active), "显式绑定优先");
    }

    private static void TestLaunchGateAndBrowserConfirmation()
    {
        // CZ-25: Gate blocks unready state & terminal refuses missing dir (no UserProfile fallback!)
        var blocked = LaunchReadinessGate.Evaluate(new LaunchReadinessInput(
            LaunchPurpose.BusinessWork, WorkspaceMode.DualAccountDeep, IsSingleLanguageEdition: false,
            ServiceConnected: false, GatewayRunning: false, AuthoritativeGatewayPort: 0,
            MeasuredGatewayExitIPv4: null, RouteLeaseActive: false, TimeZoneCompliant: false,
            RunningAsAdministrator: true, RunningAsAuthorizedWorkAccount: false, WorkingDirectory: @"Z:\NonExistentDir"));
        Assert(!blocked.Allowed && blocked.BlockingReasons.Length >= 5, "CZ-25 未就绪状态必须被启动门禁拦截");

        AssertThrows<DirectoryNotFoundException>(() =>
            ClaudeAppsManager.BuildControlledTerminalStartInfo(18443, Path.Combine(AppContext.BaseDirectory, "does-not-exist-xyz")),
            "CZ-25 缺失工作目录时严禁静默回退到当前用户主目录");

        // CZ-26: Browser confirmation with NULL measuredGatewayExitIp MUST stay PendingConfirmation & MatchesMeasuredExit=false!
        var noMeasured = ChromeWorkspaceManager.CompareBrowserExit("45.77.88.99", null, "en-US", "America/Los_Angeles");
        Assert(!noMeasured.MatchesMeasuredExit && noMeasured.Status == VerificationStatus.PendingConfirmation,
            "CZ-26 无网关实测出口时严禁返回已一致");
        var mismatch = ChromeWorkspaceManager.CompareBrowserExit("1.2.3.4", "45.77.88.99", "en-US", "America/Los_Angeles");
        Assert(!mismatch.MatchesMeasuredExit && mismatch.Status == VerificationStatus.Failed, "人工确认不可覆盖实测不一致");
        var matched = ChromeWorkspaceManager.CompareBrowserExit("45.77.88.99", "45.77.88.99", "en-US", "America/Los_Angeles");
        Assert(matched.MatchesMeasuredExit && matched.Status == VerificationStatus.Passed, "真实实测一致时应通过");
    }

    private static void TestClaudeLaunchInputs()
    {
        const string target = "http://127.0.0.1:12345";
        Assert(DesktopProxy.Managed(target, target), "应认领自己的代理");
        Assert(!DesktopProxy.Managed(target, null) && !DesktopProxy.Managed(target, target + "6"), "不能认领外部修改的值");
        foreach (var invalid in new[] { null, "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://localhost:80", target + "/", "http://192.0.2.1:8080" })
            Assert(!DesktopProxy.Managed(invalid, invalid), "非规范的本地端口不得删除");
        var json = """{"version":"2.1.5","platforms":{"win32-x64":{"binary":"claude.exe","size":123,"checksum":"HASH"}}}""".Replace("HASH", new string('a', 64));
        var release = CodeInstaller.Parse("2.1.5", json);
        Assert(release.Uri.Host == "downloads.claude.ai" && release.Size == 123, "下载地址不符");
        foreach (var bad in new[] { json.Replace("2.1.5", "2.1.4"), json.Replace("claude.exe", "other.exe"), json.Replace("123", "-1"), json.Replace("aaaa", "zzzz") })
            AssertThrows<InvalidDataException>(() => CodeInstaller.Parse("2.1.5", bad), "不合法的官网清单");
        AssertThrows<InvalidDataException>(() => CodeInstaller.Parse("wrong", json), "不合法版本");
    }

    private static void TestClaudeCliAndCoworkBoundary()
    {
        var env = ClaudeAppsManager.BuildControlledProxyEnvironment(18443, @"D:\Shared");
        Assert(env["HTTP_PROXY"] == "http://127.0.0.1:18443" && env["GIT_SSH_COMMAND"].Contains("exit 1"), "CLI 代理与 SSH 拦截配置错误");
        var cowork = CoworkCompatibilityInspector.InspectCurrentHost();
        Assert(!string.IsNullOrWhiteSpace(cowork.LocalDesktopConclusion) &&
               !string.IsNullOrWhiteSpace(cowork.SystemServiceConclusion) &&
               !string.IsNullOrWhiteSpace(cowork.VirtualNetworkConclusion) &&
               !string.IsNullOrWhiteSpace(cowork.CloudTaskConclusion), "CZ-30 Cowork 必须输出四层独立结论");
    }

    private static void TestImageOrientationPostSosAndOptions()
    {
        var sandbox = CreateTempSandbox("media-cz31");
        var outDir = Path.Combine(sandbox, "out");
        try
        {
            // 1) CZ-31: JPEG with Orientation=6, GPSInfo(0x8825), XMP, ICC, AND post-SOS COM segment!
            var jpgPath = Path.Combine(sandbox, "orient6_postsos.jpg");
            var jpgBytes = BuildValidJpegWithOrientation6GpsAndPostSosCom();
            File.WriteAllBytes(jpgPath, jpgBytes);

            var before = ImagePrivacyCleaner.Scan(jpgPath);
            Assert(before.IsStructurallyValid && before.OrientationValue == 6 && before.HasIccColorProfile, "JPEG 应识别有效结构、Orientation=6 及 ICC");
            Assert(before.Findings.Any(f => f.Category == "GPS"), "应按精确 TIFF Tag 0x8825 检出 GPS");
            Assert(before.Findings.Any(f => f.Category == "Comment" && f.Preview.Contains("PostSosSecret")), "CZ-31 必须扫描到 SOS 段后的 COM 注释");

            var clean = ImagePrivacyCleaner.CleanToNewCopy(jpgPath, outDir, ImageCleanOptions.Default);
            Assert(clean.Success && clean.RemainingFindingCountAfterRescan == 0 && clean.PreservedIccProfile && clean.PreservedOrientationValue == 6,
                $"CZ-31 JPEG 清理应清除全部隐私与 SOS 后注释且保留 Orientation=6 & ICC，实际：{clean.Summary}");
            var cleanedBytes = File.ReadAllBytes(clean.OutputCopyPath!);
            Assert(!Encoding.Latin1.GetString(cleanedBytes).Contains("PostSosSecret"), "CZ-31 清理副本不得残留 SOS 后 COM 字节");
            Assert(File.ReadAllBytes(jpgPath).SequenceEqual(jpgBytes), "原文件必须字节级零改动");

            // 2) CZ-40: Selectable option StripComments=false preserves COM when explicitly chosen
            var keepCom = ImagePrivacyCleaner.CleanToNewCopy(jpgPath, outDir, ImageCleanOptions.Default with { StripComments = false });
            Assert(keepCom.Success && Encoding.Latin1.GetString(File.ReadAllBytes(keepCom.OutputCopyPath!)).Contains("PostSosSecret"),
                "CZ-40 取消勾选剥离注释时应保留注释");

            // 3) CZ-40: CancellationToken honored
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            AssertThrows<OperationCanceledException>(() => ImagePrivacyCleaner.CleanToNewCopy(jpgPath, outDir, ImageCleanOptions.Default, null, cts.Token),
                "CZ-40 取消令牌必须中断清理");

            // 4) CZ-31: WebP with Orientation=6 + GPS + XMP + ICCP preserves Orientation=6 & ICCP!
            var webpPath = Path.Combine(sandbox, "orient6.webp");
            File.WriteAllBytes(webpPath, BuildValidWebPWithOrientation6AndMetadata());
            var webpClean = ImagePrivacyCleaner.CleanToNewCopy(webpPath, outDir, ImageCleanOptions.Default);
            Assert(webpClean.Success && webpClean.PreservedOrientationValue == 6 && webpClean.PreservedIccProfile && webpClean.RemainingFindingCountAfterRescan == 0,
                $"CZ-31 WebP 清理应保留 Orientation=6 与 ICCP 并剥离隐私，实际：{webpClean.Summary}");

            // 5) Valid PNG with real IEEE CRC-32!
            var pngPath = Path.Combine(sandbox, "valid.png");
            File.WriteAllBytes(pngPath, BuildValidPngWithRealCrc());
            var pngClean = ImagePrivacyCleaner.CleanToNewCopy(pngPath, outDir, ImageCleanOptions.Default);
            Assert(pngClean.Success && pngClean.PreservedIccProfile && pngClean.RemainingFindingCountAfterRescan == 0, "有效 PNG 清理应通过 CRC-32 与复扫");
        }
        finally { DeleteQuiet(sandbox); }
    }

    private static void TestCorruptedImageRejectionAndConcurrency()
    {
        var sandbox = CreateTempSandbox("media-cz32");
        var outDir = Path.Combine(sandbox, "out");
        try
        {
            // CZ-32: Corrupted / truncated inputs MUST NEVER return Success=true and MUST leave zero failed copies!
            var badJpg = Path.Combine(sandbox, "bad.jpg");
            File.WriteAllBytes(badJpg, [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]); // Truncated, no SOF/SOS/EOI
            Assert(!ImagePrivacyCleaner.CleanToNewCopy(badJpg, outDir).Success, "CZ-32 截断 JPEG 必须拒绝清理");

            var sigOnlyPng = Path.Combine(sandbox, "sigonly.png");
            File.WriteAllBytes(sigOnlyPng, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
            Assert(!ImagePrivacyCleaner.CleanToNewCopy(sigOnlyPng, outDir).Success, "CZ-32 仅签名 PNG 必须拒绝清理");

            var emptyWebp = Path.Combine(sandbox, "empty.webp");
            File.WriteAllBytes(emptyWebp, [.. Encoding.ASCII.GetBytes("RIFF"), 4, 0, 0, 0, .. Encoding.ASCII.GetBytes("WEBP")]);
            Assert(!ImagePrivacyCleaner.CleanToNewCopy(emptyWebp, outDir).Success, "CZ-32 空 WebP 容器必须拒绝清理");

            var fakeExt = Path.Combine(sandbox, "garbage.jpg");
            File.WriteAllBytes(fakeExt, Encoding.ASCII.GetBytes("NOT_A_JPEG_AT_ALL"));
            var fakeScan = ImagePrivacyCleaner.Scan(fakeExt);
            Assert(fakeScan.Format == "Unknown" && !fakeScan.SupportedForLosslessClean, "CZ-32 严禁按扩展名回退识别损坏文件");

            // Independent decoder rejection MUST delete the generated copy and return Success=false!
            var goodPng = Path.Combine(sandbox, "good.png");
            File.WriteAllBytes(goodPng, BuildValidPngWithRealCrc());
            var failDecode = ImagePrivacyCleaner.CleanToNewCopy(goodPng, outDir, ImageCleanOptions.Default,
                independentDecoder: _ => new ImageDecodeVerification(false, 0, 0, "模拟解码失败"));
            Assert(!failDecode.Success && failDecode.OutputCopyPath is null, "独立解码失败时必须删除副本并返回失败");

            // Concurrent CreateNew atomic allocation produces 4 unique non-colliding files!
            var tasks = Enumerable.Range(0, 4).Select(_ => Task.Run(() => ImagePrivacyCleaner.CleanToNewCopy(goodPng, outDir))).ToArray();
            Task.WaitAll(tasks);
            var outputs = tasks.Select(t => t.Result.OutputCopyPath).Where(p => p is not null).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            Assert(outputs.Length == 4, $"CZ-32 并发同名清理应生成 4 个不冲突副本，实际 {outputs.Length}");
        }
        finally { DeleteQuiet(sandbox); }
    }

    private static void TestVideoAttachedPicAndLgplEnforcement()
    {
        // CZ-33: Must use uppercase -map 0:V (NOT -map 0:v) and detect disposition.attached_pic == 1!
        var args = VideoPrivacyCleaner.BuildLosslessStripArguments("中文目录\\in.mp4", "中文目录\\out.mp4");
        Assert(args.Contains("-map 0:V ") && !args.Contains("-map 0:v ") && args.Contains("-map_metadata -1") && args.Contains("-map_metadata:s -1"),
            $"CZ-33 FFmpeg 参数必须使用大写 -map 0:V 排除封面并清理流标签，实际：{args}");

        const string sampleJson = """
        {
          "format": {
            "format_name": "mov,mp4",
            "duration": "12.500",
            "tags": { "com.apple.quicktime.location.ISO6709": "+34.0523-118.2437/", "major_brand": "isom" }
          },
          "streams": [
            { "index": 0, "codec_type": "video", "codec_name": "h264", "disposition": { "attached_pic": 0 } },
            { "index": 1, "codec_type": "video", "codec_name": "mjpeg", "disposition": { "attached_pic": 1 } },
            { "index": 2, "codec_type": "audio", "codec_name": "aac", "tags": { "title": "SecretMic" } },
            { "index": 3, "codec_type": "data", "codec_name": "bin_data", "codec_tag_string": "tmcd" }
          ]
        }
        """;
        var rep = VideoPrivacyCleaner.ParseFfprobeJson("test.mp4", sampleJson, true, "LGPL");
        Assert(rep.ProbeSucceeded && rep.AttachedPicCount == 1 && rep.PrivateDataTrackCount == 1 &&
               rep.PrimaryVideoStreamCount == 1 && rep.AudioStreamCount == 1 &&
               rep.NonBenignContainerTagCount == 1 && rep.NonBenignStreamTagCount == 1,
            "CZ-33 ffprobe 解析必须准确统计 attached_pic、主视频轨、私有轨与非结构性标签");

        // Broken / empty ffprobe output MUST set ProbeSucceeded=false!
        var broken = VideoPrivacyCleaner.ParseFfprobeJson("broken.mp4", "{}", true, "LGPL");
        Assert(!broken.ProbeSucceeded, "CZ-33 空或损坏视频探测结果绝不可判为 ProbeSucceeded=true");

        // CZ-34: LGPL + --enable-shared banner enforcement (fail-closed!)
        var gplBanner = VideoPrivacyCleaner.EvaluateVersionBannerCompliance("ffmpeg version 7.1\nconfiguration: --enable-gpl --enable-shared");
        Assert(!gplBanner.IsLgpl, "CZ-34 GPL 构建必须拦截");
        var staticLgpl = VideoPrivacyCleaner.EvaluateVersionBannerCompliance("ffmpeg version 7.1\nconfiguration: --enable-static");
        Assert(!staticLgpl.IsShared, "CZ-34 静态链接构建必须拦截");
        var badBanner = VideoPrivacyCleaner.EvaluateVersionBannerCompliance("");
        Assert(!badBanner.RanOk && !badBanner.IsLgpl, "CZ-34 异常/空版本输出必须默认不合规");
        var goodBanner = VideoPrivacyCleaner.EvaluateVersionBannerCompliance("ffmpeg version 7.1\nconfiguration: --enable-shared --disable-static");
        Assert(goodBanner.RanOk && goodBanner.IsLgpl && goodBanner.IsShared, "LGPL 动态链接构建应放行");
    }

    private static void TestProfilesAndDiagnosticZipZeroSecretLeak()
    {
        var sandbox = CreateTempSandbox("diag");
        try
        {
            var mgr = new ProfileAndDiagnosticManager(Path.Combine(sandbox, "profiles.json"));
            mgr.SaveProfile(new SavedWorkspaceProfile("p1", "LA", WorkspaceMode.DualAccountDeep, "us-los-angeles", "CZWork", @"D:\Shared",
                "http://:EmptyPass1@1.2.3.4:8080", null, "45.77.88.99", "sec1", DateTimeOffset.UtcNow, "RAW_DPAPI_BLOB_999"));
            mgr.SaveProfile(new SavedWorkspaceProfile("p2", "JP", WorkspaceMode.DualAccountStandard, "jp-tokyo", "CZWork2", @"D:\Shared2",
                "socks5://u:Pass2@5.6.7.8:1080", null, "5.6.7.8", "sec2", DateTimeOffset.UtcNow));
            Assert(mgr.LoadProfiles().Count == 2, "CZ-35 多档案保存应返回 2 条");

            var bad = Path.Combine(sandbox, "bad.json");
            File.WriteAllText(bad, """[{"profileId":"new"},null]""");
            AssertThrows<InvalidDataException>(() => mgr.ImportProfiles(bad), "坏档案必须整批拒绝");
            Assert(mgr.GetProfile("new") == null && mgr.LoadProfiles().Count == 2, "不能部分写入");
            var exportedJson = mgr.ExportProfilesRedacted(Path.Combine(sandbox, "backup.json"));
            var backupText = File.ReadAllText(exportedJson, Encoding.UTF8);
            Assert(!backupText.Contains("EmptyPass1") && !backupText.Contains("Pass2") && !backupText.Contains("RAW_DPAPI_BLOB_999"), "配置导出不得泄露密码或凭据");

            var zipPath = Path.Combine(sandbox, "diag.zip");
            var dirtyLog = "Cookie: a=CookSecret1 X-Api-Key: ApiKeySecret2 http://:UriSecret3@9.9.9.9:80 SID=S-1-5-21-555-666-777-1005 C:\\Users\\RealUser99\\doc";
            ProfileAndDiagnosticManager.ExportSanitizedDiagnosticZip(zipPath, dirtyLog, mgr.LoadProfiles());

            using var archive = ZipFile.OpenRead(zipPath);
            foreach (var entry in archive.Entries)
            {
                using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                var text = reader.ReadToEnd();
                foreach (var secret in new[] { "CookSecret1", "ApiKeySecret2", "UriSecret3", "RealUser99", "555-666-777", "RAW_DPAPI_BLOB_999", "EmptyPass1" })
                    Assert(!text.Contains(secret, StringComparison.Ordinal), $"CZ-06 诊断 ZIP 条目 {entry.Name} 泄露了 {secret}");
            }
        }
        finally { DeleteQuiet(sandbox); }
    }

    // ==================== Synthetic Valid Test Media Builders ====================

    private static byte[] BuildTiffWithOrientation6AndGps()
    {
        // Little-endian TIFF with 2 IFD0 entries: 0x0112 (Orientation=6) and 0x8825 (GPSInfo IFD pointer)
        var buf = new byte[38];
        buf[0] = (byte)'I'; buf[1] = (byte)'I';
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(2, 2), 42);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 8);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(8, 2), 2); // 2 entries
        // Entry 1: Orientation = 6
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(10, 2), 0x0112);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(12, 2), 3);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(14, 4), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(18, 2), 6);
        // Entry 2: GPSInfo IFD pointer
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(22, 2), 0x8825);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(26, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(30, 4), 38);
        return buf;
    }

    private static byte[] BuildValidJpegWithOrientation6GpsAndPostSosCom()
    {
        using var ms = new MemoryStream();
        ms.Write([0xFF, 0xD8]); // SOI
        WriteJpegSeg(ms, 0xE1, [.. Encoding.ASCII.GetBytes("Exif\0\0"), .. BuildTiffWithOrientation6AndGps()]);
        WriteJpegSeg(ms, 0xE1, Encoding.ASCII.GetBytes("http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>"));
        WriteJpegSeg(ms, 0xE2, Encoding.ASCII.GetBytes("ICC_PROFILE\0\x01\x01SRGB"));
        // Minimal valid SOF0 (8-bit, 16x16, 1 component)
        WriteJpegSeg(ms, 0xC0, [0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00]);
        // SOS + entropy bytes (including byte-stuffed FF 00!)
        WriteJpegSeg(ms, 0xDA, [0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        ms.Write([0x11, 0xFF, 0x00, 0x22, 0x33]);
        // Post-SOS COM segment BEFORE EOI (CZ-31!)
        WriteJpegSeg(ms, 0xFE, Encoding.UTF8.GetBytes("PostSosSecretComment"));
        ms.Write([0xFF, 0xD9]); // EOI
        return ms.ToArray();
    }

    private static void WriteJpegSeg(MemoryStream ms, byte marker, byte[] payload)
    {
        ms.WriteByte(0xFF);
        ms.WriteByte(marker);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)(payload.Length + 2));
        ms.Write(len);
        ms.Write(payload);
    }

    private static byte[] BuildValidPngWithRealCrc()
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        // 1x1 RGB IHDR
        byte[] ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        WritePngChunkWithCrc(ms, "IHDR", ihdr);
        WritePngChunkWithCrc(ms, "iCCP", Encoding.ASCII.GetBytes("sRGB\0\0xyz"));
        WritePngChunkWithCrc(ms, "tEXt", Encoding.ASCII.GetBytes("Author\0SecretName"));
        WritePngChunkWithCrc(ms, "IDAT", [0x78, 0x9C, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01]);
        WritePngChunkWithCrc(ms, "IEND", []);
        return ms.ToArray();
    }

    private static void WritePngChunkWithCrc(MemoryStream ms, string type, byte[] data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        ms.Write(len);
        var typeBytes = Encoding.ASCII.GetBytes(type);
        ms.Write(typeBytes);
        ms.Write(data);
        var crcInput = new byte[4 + data.Length];
        Buffer.BlockCopy(typeBytes, 0, crcInput, 0, 4);
        Buffer.BlockCopy(data, 0, crcInput, 4, data.Length);
        var crc = ComputeCrc32(crcInput);
        Span<byte> crcBytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBytes, crc);
        ms.Write(crcBytes);
    }

    private static uint ComputeCrc32(byte[] bytes)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var b in bytes)
        {
            crc ^= b;
            for (var k = 0; k < 8; k++)
                crc = (crc & 1) != 0 ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
        return crc ^ 0xFFFFFFFFu;
    }

    private static byte[] BuildValidWebPWithOrientation6AndMetadata()
    {
        using var body = new MemoryStream();
        body.Write("WEBP"u8);
        // VP8X: flags = ICC(0x20)|EXIF(0x08)|XMP(0x04)=0x2C, canvas 16x16 (stored as w-1=15, h-1=15)
        WriteRiffChunk(body, "VP8X", [0x2C, 0, 0, 0, 15, 0, 0, 15, 0, 0]);
        WriteRiffChunk(body, "ICCP", Encoding.ASCII.GetBytes("ICC_DATA"));
        WriteRiffChunk(body, "EXIF", BuildTiffWithOrientation6AndGps());
        WriteRiffChunk(body, "XMP ", Encoding.ASCII.GetBytes("<xmp/>"));
        // Valid VP8L signature byte 0x2F + 16x16 dimensions
        WriteRiffChunk(body, "VP8L", [0x2F, 0x0F, 0xC0, 0x03, 0x00, 0x00]);

        var b = body.ToArray();
        var full = new byte[8 + b.Length];
        Encoding.ASCII.GetBytes("RIFF").CopyTo(full, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(full.AsSpan(4, 4), (uint)b.Length);
        Buffer.BlockCopy(b, 0, full, 8, b.Length);
        return full;
    }

    private static void WriteRiffChunk(MemoryStream ms, string fourCc, byte[] data)
    {
        ms.Write(Encoding.ASCII.GetBytes(fourCc));
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(len, (uint)data.Length);
        ms.Write(len);
        ms.Write(data);
        if ((data.Length & 1) == 1) ms.WriteByte(0);
    }

    private static string CreateTempSandbox(string prefix)
    {
        var path = Path.Combine(AppContext.BaseDirectory, $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void DeleteQuiet(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); } catch { }
    }
}
