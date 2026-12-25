using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace ClaudeZone.Core.Wfp;

public sealed record WfpFilterSummary(
    ulong FilterId,
    Guid FilterKey,
    string Name,
    string LayerName,
    string Action,
    bool IsPersistent,
    bool IsDisabled,
    ulong EffectiveWeight,
    uint ConditionCount,
    string[]? ConditionSummaries = null);

public sealed record WfpAuditSnapshot(
    bool QuerySucceeded,
    bool AccessDenied,
    string? QueryError,
    bool ProviderPresent,
    bool SubLayerPresent,
    int TotalClaudeZoneFilters,
    int PersistentFilters,
    int DynamicFilters,
    int DisabledFilters,
    WfpFilterSummary[] Filters)
{
    /// <summary>
    /// Strict semantic verification of active persistent dual-stack BLOCK rules for the exact target WorkSID (CZ-15).
    /// NEVER accepts missing ConditionSummaries or generic "SD(present)" placeholder without proving exact SID match!
    /// </summary>
    public bool HasActivePersistentDualStackBlockForSid(string workSidValue)
    {
        if (!QuerySucceeded || !ProviderPresent || !SubLayerPresent || string.IsNullOrWhiteSpace(workSidValue))
            return false;

        static bool MatchesPersistentBlock(WfpFilterSummary f, string expectedName, string expectedLayer, string sid) =>
            f.IsPersistent &&
            !f.IsDisabled &&
            f.Action == "BLOCK" &&
            f.LayerName == expectedLayer &&
            f.EffectiveWeight == WfpPolicyEngine.WeightWorkPersistentBlock &&
            f.ConditionCount == 1 &&
            f.Name.Equals(expectedName, StringComparison.OrdinalIgnoreCase) &&
            WfpPolicyEngine.ConditionSummariesMatchExactUserSid(f.ConditionSummaries, sid);

        var v4 = Filters.Any(f => MatchesPersistentBlock(f, WfpPolicyEngine.PersistentBlockV4Name(workSidValue), "ALE_AUTH_CONNECT_V4", workSidValue));
        var v6 = Filters.Any(f => MatchesPersistentBlock(f, WfpPolicyEngine.PersistentBlockV6Name(workSidValue), "ALE_AUTH_CONNECT_V6", workSidValue));
        return v4 && v6;
    }

    /// <summary>
    /// Deterministic filter-by-filter semantic fingerprint list for pre/post integrity comparisons (CZ-08, CZ-15).
    /// </summary>
    public string[] BuildFilterFingerprints()
    {
        if (!QuerySucceeded) return [];
        return Filters
            .OrderBy(f => f.FilterId)
            .Select(f =>
            {
                var conds = f.ConditionSummaries is { Length: > 0 }
                    ? string.Join(";", f.ConditionSummaries.OrderBy(c => c, StringComparer.OrdinalIgnoreCase))
                    : "<none>";
                return $"{f.FilterId}|{f.Name}|{f.LayerName}|{f.Action}|P={f.IsPersistent}|D={f.IsDisabled}|W={f.EffectiveWeight}|C={f.ConditionCount}|[{conds}]";
            })
            .ToArray();
    }

    public bool IsZeroResidue =>
        QuerySucceeded && !ProviderPresent && !SubLayerPresent && TotalClaudeZoneFilters == 0;
}

public sealed record WfpCleanupResult(
    int DeletedFilterCount,
    bool SubLayerDeletedOrAbsent,
    bool ProviderDeletedOrAbsent,
    WfpAuditSnapshot PostAudit,
    string? ResidualWarning);

/// <summary>
/// Hardened WFP Policy Engine (CZ-04, CZ-05, CZ-09, CZ-15):
/// - CZ-09: Uses FWP_UINT64 explicit weights for EVERY filter (never exceeds FWP_UINT8 0..15!).
/// - CZ-05: Per-SID persistent filter partitioning (installing for WorkSID_B NEVER wipes WorkSID_A!);
///   Provider.ServiceName left NULL so BFE enforces persistent WorkSID block filters from BFE startup
///   even without an SCM-registered auto-start user service.
/// - CZ-04: 3-stage Dynamic Session lifecycle:
///   Stage 1 (Confinement): Block Non-WorkSID -> GatewayPort + Block Gateway default egress + Allow Gateway -> BootstrapDNS ONLY.
///   Stage 2 (FirstHopPin): Allow Gateway -> exact resolved/pinned FirstHopIPv4s:Port ONLY.
///   Stage 3 (BusinessGrant): ONLY after strict >=2 probe passes -> Permit WorkSID -> GatewayPort + readback verify!
/// - CZ-15: Independent FwpmProviderGetByKey0 / FwpmSubLayerGetByKey0 readback, disabled-flag & weight inspection,
///   explicit FwpEInUse handling, and verified FwpmEngineClose0 return code!
/// </summary>
public sealed partial class WfpPolicyEngine : IDisposable
{
    // Valid explicit FWP_UINT64 weights (ascending precedence within ClaudeZone.WfpSubLayer)
    public const ulong WeightWorkPersistentBlock = 10;
    public const ulong WeightGatewayDefaultBlock = 40;
    public const ulong WeightNonWorkGatewayPortBlock = 50;
    public const ulong WeightWorkCallbackPermit = 90;
    public const ulong WeightGatewayBootstrapDnsPermit = 94;
    public const ulong WeightGatewayFirstHopPermit = 95;
    public const ulong WeightWorkGatewayPortPermit = 100;

    private readonly Action<IntPtr> _closeDynamic;
    public WfpPolicyEngine() => _closeDynamic = CloseEngineStrict;
    internal WfpPolicyEngine(IntPtr engine, Action<IntPtr> closeDynamic)
    {
        _dynamicEngine = engine;
        _closeDynamic = closeDynamic;
    }
    private readonly object _lock = new();
    private IntPtr _dynamicEngine = IntPtr.Zero;
    private readonly List<ulong> _dynamicFilterIds = [];
    private string? _activeWorkSid;
    private ushort _activeGatewayPort;

    public bool HasActiveDynamicSession
    {
        get { lock (_lock) return _dynamicEngine != IntPtr.Zero; }
    }

    public static string PersistentBlockV4Name(string sidValue) => $"ClaudeZone.PersistentBlock.IPv4.{sidValue}";
    public static string PersistentBlockV6Name(string sidValue) => $"ClaudeZone.PersistentBlock.IPv6.{sidValue}";

    public static bool ConditionSummariesMatchExactUserSid(string[]? conditions, string expectedSid)
    {
        if (conditions is null || conditions.Length == 0 || string.IsNullOrWhiteSpace(expectedSid))
            return false;
        foreach (var c in conditions)
        {
            if (!c.StartsWith("ALE_USER_ID=", StringComparison.Ordinal)) continue;
            var payload = c["ALE_USER_ID=".Length..];
            if (payload.StartsWith("SD(", StringComparison.OrdinalIgnoreCase)) continue; // Reject unparsed placeholder!
            var tokens = payload.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (tokens.Any(t => string.Equals(t, expectedSid, StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    public static string? ResolveGatewayAppId(string gatewayExePath)
    {
        if (string.IsNullOrWhiteSpace(gatewayExePath) || !Path.IsPathFullyQualified(gatewayExePath) ||
            !File.Exists(gatewayExePath)) return null;

        IntPtr blob = IntPtr.Zero;
        try
        {
            // Ask WFP for the same native device path used when adding the filter.
            if (WfpNative.FwpmGetAppIdFromFileName0(Path.GetFullPath(gatewayExePath), out blob) != 0)
                return null;
            var id = TryExtractUnicodeBlob(blob);
            return id is not null && id.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
                ? id : null;
        }
        finally
        {
            if (blob != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref blob);
        }
    }

    public static bool ConditionSummariesMatchGatewayAppId(string[]? conditions, string gatewayExePath)
    {
        if (conditions is null || ResolveGatewayAppId(gatewayExePath) is not { } expected) return false;
        const string prefix = "ALE_APP_ID=";
        var found = false;
        foreach (var c in conditions)
        {
            if (!c.StartsWith(prefix, StringComparison.Ordinal)) continue;
            if (found || !string.Equals(c[prefix.Length..], expected, StringComparison.OrdinalIgnoreCase))
                return false;
            found = true;
        }
        return found;
    }

    public static bool VerifyStage1SemanticFilters(
        WfpAuditSnapshot audit,
        ulong nonWorkBlockId,
        IReadOnlyList<(ulong FilterId, string DnsIp, byte Proto, ushort Port)> dnsGrants,
        ulong gwOtherV4Id,
        ulong gwAllV6Id,
        ushort gatewayLoopbackPort,
        string gatewayExePath)
    {
        if (!audit.QuerySucceeded) return false;
        var nonWorkOk = audit.Filters.Any(f =>
            f.FilterId == nonWorkBlockId && !f.IsDisabled && f.Action == "BLOCK" &&
            f.LayerName == "ALE_AUTH_CONNECT_V4" && f.EffectiveWeight == WeightNonWorkGatewayPortBlock &&
            f.ConditionCount == 3 && f.ConditionSummaries is { Length: >= 3 } &&
            f.ConditionSummaries.Contains("IP_REMOTE_ADDRESS=127.0.0.1") &&
            f.ConditionSummaries.Contains($"IP_REMOTE_PORT={gatewayLoopbackPort}") &&
            f.ConditionSummaries.Contains("IP_PROTOCOL=6"));

        var dnsOk = dnsGrants.All(d => audit.Filters.Any(f =>
            f.FilterId == d.FilterId && !f.IsDisabled && f.Action == "PERMIT" &&
            f.LayerName == "ALE_AUTH_CONNECT_V4" && f.EffectiveWeight == WeightGatewayBootstrapDnsPermit &&
            f.ConditionCount == 4 && f.ConditionSummaries is { Length: >= 4 } &&
            ConditionSummariesMatchGatewayAppId(f.ConditionSummaries, gatewayExePath) &&
            f.ConditionSummaries.Contains($"IP_REMOTE_ADDRESS={d.DnsIp}") &&
            f.ConditionSummaries.Contains($"IP_REMOTE_PORT={d.Port}") &&
            f.ConditionSummaries.Contains($"IP_PROTOCOL={d.Proto}")));

        var gwV4Ok = audit.Filters.Any(f =>
            f.FilterId == gwOtherV4Id && !f.IsDisabled && f.Action == "BLOCK" &&
            f.LayerName == "ALE_AUTH_CONNECT_V4" && f.EffectiveWeight == WeightGatewayDefaultBlock &&
            f.ConditionCount == 1 && ConditionSummariesMatchGatewayAppId(f.ConditionSummaries, gatewayExePath));

        var gwV6Ok = audit.Filters.Any(f =>
            f.FilterId == gwAllV6Id && !f.IsDisabled && f.Action == "BLOCK" &&
            f.LayerName == "ALE_AUTH_CONNECT_V6" && f.EffectiveWeight == WeightGatewayDefaultBlock &&
            f.ConditionCount == 1 && ConditionSummariesMatchGatewayAppId(f.ConditionSummaries, gatewayExePath));

        return nonWorkOk && dnsOk && gwV4Ok && gwV6Ok;
    }

    public static bool VerifyStage2SemanticFilters(
        WfpAuditSnapshot audit,
        IReadOnlyList<(ulong FilterId, string HopIp)> hopGrants,
        ushort approvedFirstHopPort,
        string gatewayExePath)
    {
        if (!audit.QuerySucceeded || hopGrants.Count == 0) return false;
        return hopGrants.All(h => audit.Filters.Any(f =>
            f.FilterId == h.FilterId && !f.IsDisabled && f.Action == "PERMIT" &&
            f.LayerName == "ALE_AUTH_CONNECT_V4" && f.EffectiveWeight == WeightGatewayFirstHopPermit &&
            f.ConditionCount == 4 && f.ConditionSummaries is { Length: >= 4 } &&
            ConditionSummariesMatchGatewayAppId(f.ConditionSummaries, gatewayExePath) &&
            f.ConditionSummaries.Contains($"IP_REMOTE_ADDRESS={h.HopIp}") &&
            f.ConditionSummaries.Contains($"IP_REMOTE_PORT={approvedFirstHopPort}") &&
            f.ConditionSummaries.Contains("IP_PROTOCOL=6")));
    }

    public static bool VerifyStage3SemanticFilter(
        WfpAuditSnapshot audit,
        ulong permitId,
        string expectedWorkSid,
        ushort gatewayLoopbackPort)
    {
        if (!audit.QuerySucceeded) return false;
        return audit.Filters.Any(f =>
            f.FilterId == permitId && !f.IsDisabled && f.Action == "PERMIT" &&
            f.LayerName == "ALE_AUTH_CONNECT_V4" && f.EffectiveWeight == WeightWorkGatewayPortPermit &&
            f.ConditionCount == 4 && f.ConditionSummaries is { Length: >= 4 } &&
            ConditionSummariesMatchExactUserSid(f.ConditionSummaries, expectedWorkSid) &&
            f.ConditionSummaries.Contains("IP_REMOTE_ADDRESS=127.0.0.1") &&
            f.ConditionSummaries.Contains($"IP_REMOTE_PORT={gatewayLoopbackPort}") &&
            f.ConditionSummaries.Contains("IP_PROTOCOL=6"));
    }

    public static byte[] BuildUserSidSecurityDescriptorBytes(SecurityIdentifier userSid)
    {
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var dacl = new DiscretionaryAcl(isContainer: false, isDS: false, capacity: 1);
        dacl.AddAccess(AccessControlType.Allow, userSid, WfpNative.FwpActrlMatchFilter, InheritanceFlags.None, PropagationFlags.None);

        var sd = new CommonSecurityDescriptor(false, false, ControlFlags.DiscretionaryAclPresent, systemSid, systemSid, null, dacl);
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    public static uint IPv4ToHostOrderUint32(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Expected IPv4 address.", nameof(address));
        var b = address.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    /// <summary>
    /// Installs per-SID persistent IPv4 + IPv6 default BLOCK rules (CZ-05, CZ-09).
    /// Partitioned strictly by target WorkSID: NEVER deletes persistent filters belonging to other managed SIDs!
    /// </summary>
    public static (ulong ipv4BlockId, ulong ipv6BlockId) InstallPersistentWorkAccountBlock(SecurityIdentifier workSid)
    {
        using var scope = new NativeAllocScope();
        var engine = OpenEngine(dynamicSession: false, "ClaudeZone Persistent Policy Session", scope);
        try
        {
            Check(WfpNative.FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            try
            {
                EnsureProviderAndSubLayer(engine, scope);

                // CZ-05: Delete ONLY pre-existing persistent filters for THIS exact workSid (never touch other SIDs!)
                var v4Name = PersistentBlockV4Name(workSid.Value);
                var v6Name = PersistentBlockV6Name(workSid.Value);
                foreach (var existing in EnumerateClaudeZoneFilters(engine))
                {
                    if (existing.IsPersistent &&
                        (existing.Name.Equals(v4Name, StringComparison.OrdinalIgnoreCase) ||
                         existing.Name.Equals(v6Name, StringComparison.OrdinalIgnoreCase)))
                    {
                        var delRc = WfpNative.FwpmFilterDeleteById0(engine, existing.FilterId);
                        if (delRc != 0 && delRc != WfpNative.FwpEFilterNotFound)
                            Check(delRc, $"FwpmFilterDeleteById0({existing.FilterId})");
                    }
                }

                var sdBlobPtr = scope.AllocByteBlob(BuildUserSidSecurityDescriptorBytes(workSid));
                var condUser = new[] { MakeUserCondition(sdBlobPtr) };

                var ipv4BlockId = AddFilterUint64Weight(
                    engine, scope,
                    name: v4Name,
                    description: "Fail-closed persistent IPv4 default egress block for dedicated workspace account",
                    layerKey: WfpNative.LayerAleAuthConnectV4,
                    weight: WeightWorkPersistentBlock,
                    actionType: WfpNative.FwpActionBlock,
                    persistent: true,
                    conditions: condUser);

                var ipv6BlockId = AddFilterUint64Weight(
                    engine, scope,
                    name: v6Name,
                    description: "Fail-closed persistent IPv6 default egress block for dedicated workspace account",
                    layerKey: WfpNative.LayerAleAuthConnectV6,
                    weight: WeightWorkPersistentBlock,
                    actionType: WfpNative.FwpActionBlock,
                    persistent: true,
                    conditions: condUser);

                Check(WfpNative.FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
                return (ipv4BlockId, ipv6BlockId);
            }
            catch
            {
                WfpNative.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            CloseEngineStrict(engine);
        }
    }

    /// <summary>
    /// Removes ONLY the persistent rules belonging to a specific WorkSID (CZ-05).
    /// </summary>
    public static int RemovePersistentWorkAccountBlock(SecurityIdentifier workSid)
    {
        using var scope = new NativeAllocScope();
        var engine = OpenEngine(dynamicSession: false, "ClaudeZone Remove Per-SID Session", scope);
        try
        {
            Check(WfpNative.FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0(RemoveSid)");
            try
            {
                var v4Name = PersistentBlockV4Name(workSid.Value);
                var v6Name = PersistentBlockV6Name(workSid.Value);
                var deleted = 0;
                foreach (var f in EnumerateClaudeZoneFilters(engine))
                {
                    if (f.Name.StartsWith(CoworkPrefix(workSid.Value),StringComparison.Ordinal) ||
                        f.Name.Equals(v4Name, StringComparison.OrdinalIgnoreCase) ||
                        f.Name.Equals(v6Name, StringComparison.OrdinalIgnoreCase))
                    {
                        var rc = WfpNative.FwpmFilterDeleteById0(engine, f.FilterId);
                        if (rc == 0) deleted++;
                        else if (rc != WfpNative.FwpEFilterNotFound) Check(rc, $"FwpmFilterDeleteById0({f.FilterId})");
                    }
                }
                Check(WfpNative.FwpmTransactionCommit0(engine), "FwpmTransactionCommit0(RemoveSid)");
                return deleted;
            }
            catch
            {
                WfpNative.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            CloseEngineStrict(engine);
        }
    }

    /// <summary>
    /// CZ-04 Stage 1 (Pre-Auth Confinement):
    /// MUST be called BEFORE starting gateway resolution/probing!
    /// 1) Verifies persistent dual-stack block for target WorkSID is active & enabled;
    /// 2) Opens DYNAMIC session confining gateway binary (default BLOCK IPv4+IPv6, PERMIT ONLY Bootstrap DNS);
    /// 3) Installs Weight 50 BLOCK on 127.0.0.1:GatewayPort for ALL non-WorkSID users (WorkSID is NOT permitted yet!).
    /// </summary>
    public int BeginConfinementSession(
        SecurityIdentifier workSid,
        ushort gatewayLoopbackPort,
        string gatewayExePath,
        string[] approvedBootstrapDnsIPv4s)
    {
        if (string.IsNullOrWhiteSpace(gatewayExePath) || !File.Exists(gatewayExePath))
            throw new FileNotFoundException($"无法定位网关可执行文件以绑定 WFP 进程白名单：{gatewayExePath}");

        var preAudit = InspectClaudeZoneFilters();
        if (!preAudit.HasActivePersistentDualStackBlockForSid(workSid.Value))
        {
            throw new InvalidOperationException(
                $"安全拦截（CZ-04）：未检测到目标专用账户 SID（{workSid.Value}）生效中的 IPv4+IPv6 WFP 持久阻断规则，拒绝启动网关与探针。");
        }

        lock (_lock)
        {
            RevokeDynamicGrantsLocked();
            EnsureCoworkBlocks(workSid.Value,CoworkImages());

            using var scope = new NativeAllocScope();
            var engine = OpenEngine(dynamicSession: true, "ClaudeZone Dynamic Confinement Session", scope);
            _dynamicEngine = engine;
            try
            {
                Check(WfpNative.FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0(Stage1)");
                bool committed = false;
                try
                {
                    var ids = new List<ulong>();
                    var dnsSpecs = new List<(ulong FilterId, string DnsIp, byte Proto, ushort Port)>();
                    ulong gwOtherV4Id = 0;
                    ulong gwAllV6Id = 0;
                    var loopbackIp = IPv4ToHostOrderUint32(IPAddress.Loopback);

                    // Weight 50 BLOCK: Nobody (not even Main Account) can connect to 127.0.0.1:GatewayPort yet
                    var nonWorkBlockId = AddFilterUint64Weight(
                        engine, scope,
                        name: $"ClaudeZone.DynamicBlock.NonWorkToGateway.{gatewayLoopbackPort}",
                        description: "Prevent Main Account or unauthorized callers from borrowing dedicated gateway port",
                        layerKey: WfpNative.LayerAleAuthConnectV4,
                        weight: WeightNonWorkGatewayPortBlock,
                        actionType: WfpNative.FwpActionBlock,
                        persistent: false,
                        conditions:
                        [
                            MakeRemoteIpv4Condition(loopbackIp),
                            MakeRemotePortCondition(gatewayLoopbackPort),
                            MakeProtocolCondition(6)
                        ]);
                    ids.Add(nonWorkBlockId);

                    var appIdPtr = IntPtr.Zero;
                    Check(WfpNative.FwpmGetAppIdFromFileName0(gatewayExePath, out appIdPtr), "FwpmGetAppIdFromFileName0");
                    try
                    {
                        // Weight 94 PERMIT: Gateway binary -> approved Bootstrap DNS servers only (UDP/TCP 53, TCP 443)
                        foreach (var dnsIpText in approvedBootstrapDnsIPv4s.Distinct(StringComparer.Ordinal))
                        {
                            var dnsIp = IPv4ToHostOrderUint32(IPAddress.Parse(dnsIpText));
                            foreach (var (proto, port) in new (byte, ushort)[] { (17, 53), (6, 53), (6, 443) })
                            {
                                var dnsId = AddFilterUint64Weight(
                                    engine, scope,
                                    name: $"ClaudeZone.DynamicAllow.GatewayBootstrapDns.{dnsIpText}.{proto}.{port}",
                                    description: "Allow gateway physical-interface bootstrap DNS resolution",
                                    layerKey: WfpNative.LayerAleAuthConnectV4,
                                    weight: WeightGatewayBootstrapDnsPermit,
                                    actionType: WfpNative.FwpActionPermit,
                                    persistent: false,
                                    conditions:
                                    [
                                        MakeAppIdCondition(appIdPtr),
                                        MakeRemoteIpv4Condition(dnsIp),
                                        MakeRemotePortCondition(port),
                                        MakeProtocolCondition(proto)
                                    ]);
                                ids.Add(dnsId);
                                dnsSpecs.Add((dnsId, dnsIpText, proto, port));
                            }
                        }

                        // Weight 40 BLOCK: Gateway binary CANNOT connect to ANY unapproved IPv4 or IPv6 destination
                        gwOtherV4Id = AddFilterUint64Weight(
                            engine, scope,
                            name: "ClaudeZone.DynamicBlock.GatewayOtherIPv4",
                            description: "Deny Claude Zone gateway binary from connecting to unapproved IPv4 destinations",
                            layerKey: WfpNative.LayerAleAuthConnectV4,
                            weight: WeightGatewayDefaultBlock,
                            actionType: WfpNative.FwpActionBlock,
                            persistent: false,
                            conditions: [MakeAppIdCondition(appIdPtr)]);
                        ids.Add(gwOtherV4Id);

                        gwAllV6Id = AddFilterUint64Weight(
                            engine, scope,
                            name: "ClaudeZone.DynamicBlock.GatewayAllIPv6",
                            description: "Deny Claude Zone gateway binary IPv6 outbound",
                            layerKey: WfpNative.LayerAleAuthConnectV6,
                            weight: WeightGatewayDefaultBlock,
                            actionType: WfpNative.FwpActionBlock,
                            persistent: false,
                            conditions: [MakeAppIdCondition(appIdPtr)]);
                        ids.Add(gwAllV6Id);
                    }
                    finally
                    {
                        if (appIdPtr != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref appIdPtr);
                    }

                    Check(WfpNative.FwpmTransactionCommit0(engine), "FwpmTransactionCommit0(Stage1)");
                    committed = true;
                    _dynamicFilterIds.AddRange(ids);
                    _activeWorkSid = workSid.Value;
                    _activeGatewayPort = gatewayLoopbackPort;

                    // Mandatory Stage-1 full semantic BFE readback verification (CZ-04, CZ-15)
                    var stage1Audit = InspectClaudeZoneFilters();
                    if (!VerifyStage1SemanticFilters(stage1Audit, nonWorkBlockId, dnsSpecs, gwOtherV4Id, gwAllV6Id, gatewayLoopbackPort, gatewayExePath))
                    {
                        throw new InvalidOperationException(
                            $"WFP Stage-1 受限动态会话逐条件语义回读校验失败（查询错误={stage1Audit.QueryError ?? "条件/权重/应用或目标不匹配"}），已立即撤销动态会话。");
                    }

                    return ids.Count;
                }
                catch
                {
                    if (!committed) WfpNative.FwpmTransactionAbort0(engine);
                    throw;
                }
            }
            catch
            {
                RevokeDynamicGrantsLocked();
                throw;
            }
        }
    }

    /// <summary>
    /// CZ-04 Stage 2 (First-Hop Pinning):
    /// Authorizes gateway binary ONLY to the exact pinned public IPv4 set + port so strict >=2 probing can run.
    /// WorkSID still has NO permit yet!
    /// </summary>
    public int AuthorizePinnedFirstHops(string gatewayExePath, string[] approvedFirstHopIPv4s, ushort approvedFirstHopPort)
    {
        if (approvedFirstHopIPv4s is null || approvedFirstHopIPv4s.Length == 0 || approvedFirstHopPort == 0)
            throw new ArgumentException("安全拦截（CZ-04）：批准的第一跳 IPv4 地址集合为空，拒绝放行网关出站。");

        lock (_lock)
        {
            if (_dynamicEngine == IntPtr.Zero)
                throw new InvalidOperationException("必须先调用 BeginConfinementSession 建立受限动态会话。");

            using var scope = new NativeAllocScope();
            Check(WfpNative.FwpmTransactionBegin0(_dynamicEngine, 0), "FwpmTransactionBegin0(Stage2)");
            bool committed = false;
            try
            {
                var added = new List<ulong>();
                var hopSpecs = new List<(ulong FilterId, string HopIp)>();
                var appIdPtr = IntPtr.Zero;
                Check(WfpNative.FwpmGetAppIdFromFileName0(gatewayExePath, out appIdPtr), "FwpmGetAppIdFromFileName0");
                try
                {
                    foreach (var hopIpText in approvedFirstHopIPv4s.Distinct(StringComparer.Ordinal))
                    {
                        var hopIp = IPv4ToHostOrderUint32(IPAddress.Parse(hopIpText));
                        var fid = AddFilterUint64Weight(
                            _dynamicEngine, scope,
                            name: $"ClaudeZone.DynamicAllow.GatewayFirstHop.{hopIpText}.{approvedFirstHopPort}",
                            description: "Allow Claude Zone gateway binary ONLY to approved first-hop node IP and port",
                            layerKey: WfpNative.LayerAleAuthConnectV4,
                            weight: WeightGatewayFirstHopPermit,
                            actionType: WfpNative.FwpActionPermit,
                            persistent: false,
                            conditions:
                            [
                                MakeAppIdCondition(appIdPtr),
                                MakeRemoteIpv4Condition(hopIp),
                                MakeRemotePortCondition(approvedFirstHopPort),
                                MakeProtocolCondition(6)
                            ]);
                        added.Add(fid);
                        hopSpecs.Add((fid, hopIpText));
                    }
                }
                finally
                {
                    if (appIdPtr != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref appIdPtr);
                }

                Check(WfpNative.FwpmTransactionCommit0(_dynamicEngine), "FwpmTransactionCommit0(Stage2)");
                committed = true;
                _dynamicFilterIds.AddRange(added);

                // Mandatory Stage-2 full semantic BFE readback verification (CZ-04, CZ-15): exact AppId + exact HopIP + Port + Protocol + Weight!
                var stage2Audit = InspectClaudeZoneFilters();
                if (!VerifyStage2SemanticFilters(stage2Audit, hopSpecs, approvedFirstHopPort, gatewayExePath))
                {
                    RevokeDynamicGrantsLocked();
                    throw new InvalidOperationException(
                        "WFP Stage-2 固定首跳规则逐条件语义回读失败（应用标识/首跳IP/端口/协议或权重不匹配），已立即撤销动态会话。");
                }

                return added.Count;
            }
            catch
            {
                if (!committed) WfpNative.FwpmTransactionAbort0(_dynamicEngine);
                throw;
            }
        }
    }

    /// <summary>
    /// CZ-04 Stage 3 (Final Business Grant):
    /// Called ONLY after strict >=2 independent-origin HTTPS probes pass and gateway lease is active!
    /// Grants Weight 100 PERMIT: WorkSID -> 127.0.0.1:GatewayPort TCP, then reads back BFE to verify!
    /// </summary>
    public ulong GrantWorkAccountBusinessAccess(SecurityIdentifier workSid, ushort[]? extraAllowedCallbackPorts = null)
    {
        lock (_lock)
        {
            if (_dynamicEngine == IntPtr.Zero || !string.Equals(_activeWorkSid, workSid.Value, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("动态受限会话未就绪或 SID 不匹配。");

            using var scope = new NativeAllocScope();
            var services=CoworkImages();
            EnsureCoworkBlocks(workSid.Value,services);
            Check(WfpNative.FwpmTransactionBegin0(_dynamicEngine, 0), "FwpmTransactionBegin0(Stage3)");
            bool committed = false;
            try
            {
                var loopbackIp = IPv4ToHostOrderUint32(IPAddress.Loopback);
                var sdBlobPtr = scope.AllocByteBlob(BuildUserSidSecurityDescriptorBytes(workSid));

                var permitId = AddFilterUint64Weight(
                    _dynamicEngine, scope,
                    name: $"ClaudeZone.DynamicAllow.WorkToGateway.{_activeGatewayPort}",
                    description: "Permit dedicated account to reach local Claude Zone HTTP CONNECT gateway only",
                    layerKey: WfpNative.LayerAleAuthConnectV4,
                    weight: WeightWorkGatewayPortPermit,
                    actionType: WfpNative.FwpActionPermit,
                    persistent: false,
                    conditions:
                    [
                        MakeUserCondition(sdBlobPtr),
                        MakeRemoteIpv4Condition(loopbackIp),
                        MakeRemotePortCondition(_activeGatewayPort),
                        MakeProtocolCondition(6)
                    ]);
                _dynamicFilterIds.Add(permitId);
                var servicePermits=new Dictionary<ulong,string>();
                foreach (var path in services)
                {
                    Check(WfpNative.FwpmGetAppIdFromFileName0(path,out var app),"Cowork service ID");
                    try
                    {
                        var system=MakeUserCondition(scope.AllocByteBlob(BuildUserSidSecurityDescriptorBytes(CoworkSystem)));
                        var id=AddFilterUint64Weight(_dynamicEngine,scope,"ClaudeZone.Cowork.Gateway","Cowork to verified gateway only",
                            WfpNative.LayerAleAuthConnectV4,WeightWorkGatewayPortPermit,WfpNative.FwpActionPermit,false,
                            [system,MakeAppIdCondition(app),MakeRemoteIpv4Condition(loopbackIp),MakeRemotePortCondition(_activeGatewayPort),MakeProtocolCondition(6)]);
                        _dynamicFilterIds.Add(id);
                        servicePermits.Add(id,path);
                    }
                    finally { WfpNative.FwpmFreeMemory0(ref app); }
                }

                if (extraAllowedCallbackPorts is { Length: > 0 })
                {
                    foreach (var cbPort in extraAllowedCallbackPorts.Distinct())
                    {
                        var cbId = AddFilterUint64Weight(
                            _dynamicEngine, scope,
                            name: $"ClaudeZone.DynamicAllow.WorkCallback.{cbPort}",
                            description: "Permit verified loopback login callback port for dedicated account",
                            layerKey: WfpNative.LayerAleAuthConnectV4,
                            weight: WeightWorkCallbackPermit,
                            actionType: WfpNative.FwpActionPermit,
                            persistent: false,
                            conditions:
                            [
                                MakeUserCondition(sdBlobPtr),
                                MakeRemoteIpv4Condition(loopbackIp),
                                MakeRemotePortCondition(cbPort),
                                MakeProtocolCondition(6)
                            ]);
                        _dynamicFilterIds.Add(cbId);
                    }
                }

                Check(WfpNative.FwpmTransactionCommit0(_dynamicEngine), "FwpmTransactionCommit0(Stage3)");
                committed = true;

                // Mandatory Stage-3 post-grant BFE exact semantic readback check (CZ-04, CZ-15):
                // Requires EXACT WorkSID match + 127.0.0.1 + GatewayPort + TCP(6) + WeightWorkGatewayPortPermit!
                var audit = InspectClaudeZoneFilters();
                if (!VerifyStage3SemanticFilter(audit, permitId, workSid.Value, _activeGatewayPort) ||
                    servicePermits.Any(pair=>!audit.Filters.Any(f=>f.FilterId==pair.Key && CoworkPermit(f,pair.Value,_activeGatewayPort))))
                {
                    RevokeDynamicGrantsLocked();
                    throw new InvalidOperationException("WFP Stage-3 业务放行规则精确语义回读验证失败（目标SID/地址/端口/协议或权重不匹配），已自动撤销动态会话。");
                }

                return permitId;
            }
            catch
            {
                if (!committed) WfpNative.FwpmTransactionAbort0(_dynamicEngine);
                throw;
            }
        }
    }

    public void RevokeDynamicGrants()
    {
        lock (_lock) RevokeDynamicGrantsLocked();
    }

    private void RevokeDynamicGrantsLocked()
    {
        if (_dynamicEngine != IntPtr.Zero)
        {
            _closeDynamic(_dynamicEngine); // Keep ownership and metadata if close fails.
            _dynamicEngine = IntPtr.Zero;
            _activeWorkSid = null;
            _activeGatewayPort = 0;
            _dynamicFilterIds.Clear();
            foreach (var rule in _appFilters.Values) rule.Lease?.Dispose();
            _appFilters.Clear();

        }
        else
        {
            _dynamicFilterIds.Clear();
        }
    }

    /// <summary>
    /// True independent WFP object & filter readback (CZ-15).
    /// Queries Provider and SubLayer directly via FwpmProviderGetByKey0 / FwpmSubLayerGetByKey0
    /// instead of inferring from filter count, and explicitly distinguishes AccessDenied (0x5) from zero rules!
    /// </summary>
    public static WfpAuditSnapshot InspectClaudeZoneFilters()
    {
        using var scope = new NativeAllocScope();
        var session = new WfpNative.FwpmSession0
        {
            DisplayData = new WfpNative.FwpmDisplayData0
            {
                Name = scope.AllocUnicode("ClaudeZone ReadOnly Audit Session"),
                Description = scope.AllocUnicode(ProductConstants.WfpProviderDescription)
            }
        };

        var openRc = WfpNative.FwpmEngineOpen0(null, WfpNative.RpcCAuthnDefault, IntPtr.Zero, ref session, out var engine);
        if (openRc != 0)
        {
            var denied = openRc == WfpNative.ErrorAccessDenied;
            return new WfpAuditSnapshot(
                QuerySucceeded: false,
                AccessDenied: denied,
                QueryError: denied ? "无权读取 WFP（0x00000005，需管理员权限）" : $"FwpmEngineOpen0 失败 (0x{openRc:X8})",
                ProviderPresent: false,
                SubLayerPresent: false,
                TotalClaudeZoneFilters: -1,
                PersistentFilters: -1,
                DynamicFilters: -1,
                DisabledFilters: -1,
                Filters: []);
        }

        try
        {
            var provKey = ProductConstants.WfpProviderKey;
            var provRc = WfpNative.FwpmProviderGetByKey0(engine, ref provKey, out var provPtr);
            if (provPtr != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref provPtr);
            if (provRc != 0 && provRc != WfpNative.FwpEProviderNotFound)
            {
                var denied = provRc == WfpNative.ErrorAccessDenied;
                return new WfpAuditSnapshot(
                    false, denied,
                    denied ? "无权查询 WFP Provider（0x00000005，需管理员权限）" : $"FwpmProviderGetByKey0 失败（0x{provRc:X8}）",
                    false, false, -1, -1, -1, -1, []);
            }
            var providerPresent = provRc == 0;

            var subKey = ProductConstants.WfpSubLayerKey;
            var subRc = WfpNative.FwpmSubLayerGetByKey0(engine, ref subKey, out var subPtr);
            if (subPtr != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref subPtr);
            if (subRc != 0 && subRc != WfpNative.FwpESubLayerNotFound)
            {
                var denied = subRc == WfpNative.ErrorAccessDenied;
                return new WfpAuditSnapshot(
                    false, denied,
                    denied ? "无权查询 WFP SubLayer（0x00000005，需管理员权限）" : $"FwpmSubLayerGetByKey0 失败（0x{subRc:X8}）",
                    providerPresent, false, -1, -1, -1, -1, []);
            }
            var subLayerPresent = subRc == 0;

            List<WfpFilterSummary> filters;
            try
            {
                filters = EnumerateClaudeZoneFilters(engine);
            }
            catch (Win32Exception ex) when (unchecked((uint)ex.NativeErrorCode) == WfpNative.ErrorAccessDenied)
            {
                return new WfpAuditSnapshot(false, true, "无权枚举 WFP 过滤器（0x00000005，需管理员权限）", providerPresent, subLayerPresent, -1, -1, -1, -1, []);
            }
            catch (Win32Exception ex)
            {
                return new WfpAuditSnapshot(false, false, ex.Message, providerPresent, subLayerPresent, -1, -1, -1, -1, []);
            }

            var persistent = filters.Count(f => f.IsPersistent);
            var disabled = filters.Count(f => f.IsDisabled);
            return new WfpAuditSnapshot(
                QuerySucceeded: true,
                AccessDenied: false,
                QueryError: null,
                ProviderPresent: providerPresent,
                SubLayerPresent: subLayerPresent,
                TotalClaudeZoneFilters: filters.Count,
                PersistentFilters: persistent,
                DynamicFilters: filters.Count - persistent,
                DisabledFilters: disabled,
                Filters: [.. filters]);
        }
        catch (Win32Exception ex) when (unchecked((uint)ex.NativeErrorCode) == WfpNative.ErrorAccessDenied)
        {
            return new WfpAuditSnapshot(false, true, "无权枚举 WFP 过滤器（0x00000005，需管理员权限）", false, false, -1, -1, -1, -1, []);
        }
        catch (Win32Exception ex)
        {
            return new WfpAuditSnapshot(false, false, ex.Message, false, false, -1, -1, -1, -1, []);
        }
        finally
        {
            CloseEngineStrict(engine);
        }
    }

    /// <summary>
    /// Strict zero-residue cleanup (CZ-15): does NOT silently ignore FwpEInUse; returns post-audit proof!
    /// </summary>
    public static WfpCleanupResult CleanupAllClaudeZoneWfpObjects()
    {
        using var scope = new NativeAllocScope();
        var engine = OpenEngine(dynamicSession: false, "ClaudeZone Cleanup Session", scope);
        int deleted;
        bool subOk, provOk;
        string? warning = null;

        try
        {
            Check(WfpNative.FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0(Cleanup)");
            try
            {
                deleted = 0;
                foreach (var f in EnumerateClaudeZoneFilters(engine))
                {
                    var rc = WfpNative.FwpmFilterDeleteById0(engine, f.FilterId);
                    if (rc == 0) deleted++;
                    else if (rc != WfpNative.FwpEFilterNotFound) Check(rc, $"FwpmFilterDeleteById0({f.FilterId})");
                }

                var subKey = ProductConstants.WfpSubLayerKey;
                var subRc = WfpNative.FwpmSubLayerDeleteByKey0(engine, ref subKey);
                subOk = subRc == 0 || subRc == WfpNative.FwpESubLayerNotFound;
                if (!subOk)
                {
                    warning = subRc == WfpNative.FwpEInUse
                        ? "子层仍被活跃动态会话占用（FWP_E_IN_USE），请先关闭全部运行中的 ClaudeZone 服务与网关进程。"
                        : $"FwpmSubLayerDeleteByKey0 失败（0x{subRc:X8}）";
                }

                var provKey = ProductConstants.WfpProviderKey;
                var provRc = WfpNative.FwpmProviderDeleteByKey0(engine, ref provKey);
                provOk = provRc == 0 || provRc == WfpNative.FwpEProviderNotFound;
                if (!provOk)
                {
                    var pMsg = provRc == WfpNative.FwpEInUse
                        ? "Provider 仍被活跃动态会话占用（FWP_E_IN_USE）"
                        : $"FwpmProviderDeleteByKey0 失败（0x{provRc:X8}）";
                    warning = warning is null ? pMsg : warning + "；" + pMsg;
                }

                Check(WfpNative.FwpmTransactionCommit0(engine), "FwpmTransactionCommit0(Cleanup)");
            }
            catch
            {
                WfpNative.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            CloseEngineStrict(engine);
        }

        var post = InspectClaudeZoneFilters();
        return new WfpCleanupResult(deleted, subOk, provOk, post, warning);
    }

    public void Dispose() => RevokeDynamicGrants();

    private static IntPtr OpenEngine(bool dynamicSession, string sessionName, NativeAllocScope scope)
    {
        var session = new WfpNative.FwpmSession0
        {
            DisplayData = new WfpNative.FwpmDisplayData0
            {
                Name = scope.AllocUnicode(sessionName),
                Description = scope.AllocUnicode(ProductConstants.WfpProviderDescription)
            },
            Flags = dynamicSession ? WfpNative.FwpmSessionFlagDynamic : 0
        };
        Check(WfpNative.FwpmEngineOpen0(null, WfpNative.RpcCAuthnDefault, IntPtr.Zero, ref session, out var handle), "FwpmEngineOpen0");
        return handle;
    }

    private static void CloseEngineStrict(IntPtr engineHandle)
    {
        if (engineHandle == IntPtr.Zero) return;
        var rc = WfpNative.FwpmEngineClose0(engineHandle);
        if (rc != 0)
            throw new Win32Exception(unchecked((int)rc), $"FwpmEngineClose0 失败（0x{rc:X8}）。");
    }

    private static void EnsureProviderAndSubLayer(IntPtr engine, NativeAllocScope scope)
    {
        // CZ-05: Keep ServiceName = IntPtr.Zero so BFE enforces persistent WorkSID block filters from BFE startup
        // without requiring a separate auto-start SCM service to be running first!
        var provider = new WfpNative.FwpmProvider0
        {
            ProviderKey = ProductConstants.WfpProviderKey,
            DisplayData = new WfpNative.FwpmDisplayData0
            {
                Name = scope.AllocUnicode(ProductConstants.WfpProviderName),
                Description = scope.AllocUnicode(ProductConstants.WfpProviderDescription)
            },
            Flags = WfpNative.FwpmProviderFlagPersistent,
            ServiceName = IntPtr.Zero
        };
        var pRc = WfpNative.FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
        if (pRc != 0 && pRc != WfpNative.FwpEAlreadyExists) Check(pRc, "FwpmProviderAdd0");

        var subLayer = new WfpNative.FwpmSubLayer0
        {
            SubLayerKey = ProductConstants.WfpSubLayerKey,
            DisplayData = new WfpNative.FwpmDisplayData0
            {
                Name = scope.AllocUnicode(ProductConstants.WfpSubLayerName),
                Description = scope.AllocUnicode(ProductConstants.WfpSubLayerDescription)
            },
            Flags = WfpNative.FwpmSubLayerFlagPersistent,
            ProviderKey = scope.AllocGuid(ProductConstants.WfpProviderKey),
            Weight = ProductConstants.WfpSubLayerWeight
        };
        var sRc = WfpNative.FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero);
        if (sRc != 0 && sRc != WfpNative.FwpEAlreadyExists) Check(sRc, "FwpmSubLayerAdd0");
    }

    /// <summary>
    /// Adds a WFP filter using explicit FWP_UINT64 weight (CZ-09 compliant — valid for any ulong weight!).
    /// </summary>
    private static ulong AddFilterUint64Weight(
        IntPtr engine,
        NativeAllocScope scope,
        string name,
        string description,
        Guid layerKey,
        ulong weight,
        uint actionType,
        bool persistent,
        WfpNative.FwpmFilterCondition0[] conditions)
    {
        var condArrayPtr = scope.AllocStructArray(conditions);
        var weightPtr = scope.AllocUint64(weight);

        var filter = new WfpNative.FwpmFilter0
        {
            DisplayData = new WfpNative.FwpmDisplayData0
            {
                Name = scope.AllocUnicode(name),
                Description = scope.AllocUnicode(description)
            },
            Flags = persistent ? WfpNative.FwpmFilterFlagPersistent : 0,
            ProviderKey = scope.AllocGuid(ProductConstants.WfpProviderKey),
            LayerKey = layerKey,
            SubLayerKey = ProductConstants.WfpSubLayerKey,
            Weight = new WfpNative.FwpValue0
            {
                Type = WfpNative.FwpDataType.Uint64,
                Value = new WfpNative.FwpValueUnion { Ptr = weightPtr }
            },
            NumFilterConditions = (uint)conditions.Length,
            FilterCondition = condArrayPtr,
            Action = new WfpNative.FwpmAction0 { Type = actionType }
        };

        Check(WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out var id), $"FwpmFilterAdd0({name})");
        return id;
    }

    public static bool MatchesClaudeZoneFilterOwnership(Guid? providerKey, Guid subLayerKey) =>
        providerKey == ProductConstants.WfpProviderKey || subLayerKey == ProductConstants.WfpSubLayerKey;

    private static List<WfpFilterSummary> EnumerateClaudeZoneFilters(IntPtr engine)
    {
        var results = new List<WfpFilterSummary>();
        // R6 (Phase 1A P1A-01a real-machine fix):
        // Passing a non-NULL FWPM_FILTER_ENUM_TEMPLATE0 with LayerKey=GUID_NULL fails on real Windows BFE
        // with 0x80320004 (FWP_E_LAYER_NOT_FOUND). Pass NULL (IntPtr.Zero) to enumerate across all layers
        // cleanly (even when ClaudeZone.WfpProvider does not exist yet!) and filter by ProviderKey / SubLayerKey.
        Check(WfpNative.FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out var enumHandle), "FwpmFilterCreateEnumHandle0");
        try
        {
            while (true)
            {
                Check(WfpNative.FwpmFilterEnum0(engine, enumHandle, 128, out var entriesPtr, out var count), "FwpmFilterEnum0");
                if (count == 0 || entriesPtr == IntPtr.Zero) break;
                try
                {
                    for (var i = 0; i < count; i++)
                    {
                        var itemPtr = Marshal.ReadIntPtr(entriesPtr, i * IntPtr.Size);
                        var filter = Marshal.PtrToStructure<WfpNative.FwpmFilter0>(itemPtr);
                        Guid? filterProvKey = filter.ProviderKey != IntPtr.Zero
                            ? Marshal.PtrToStructure<Guid>(filter.ProviderKey)
                            : null;
                        if (!MatchesClaudeZoneFilterOwnership(filterProvKey, filter.SubLayerKey))
                            continue;

                        var name = filter.DisplayData.Name != IntPtr.Zero
                            ? Marshal.PtrToStringUni(filter.DisplayData.Name) ?? ""
                            : "";
                        var layerName = filter.LayerKey == WfpNative.LayerAleAuthConnectV4 ? "ALE_AUTH_CONNECT_V4"
                            : filter.LayerKey == WfpNative.LayerAleAuthConnectV6 ? "ALE_AUTH_CONNECT_V6"
                            : filter.LayerKey.ToString();
                        var actionName = filter.Action.Type == WfpNative.FwpActionBlock ? "BLOCK"
                            : filter.Action.Type == WfpNative.FwpActionPermit ? "PERMIT"
                            : $"0x{filter.Action.Type:X8}";

                        ulong effWeight = 0;
                        if (filter.EffectiveWeight.Type == WfpNative.FwpDataType.Uint64 && filter.EffectiveWeight.Value.Ptr != IntPtr.Zero)
                            effWeight = unchecked((ulong)Marshal.ReadInt64(filter.EffectiveWeight.Value.Ptr));
                        else if (filter.EffectiveWeight.Type == WfpNative.FwpDataType.Uint8)
                            effWeight = filter.EffectiveWeight.Value.Uint8;

                        results.Add(new WfpFilterSummary(
                            filter.FilterId,
                            filter.FilterKey,
                            name,
                            layerName,
                            actionName,
                            IsPersistent: (filter.Flags & WfpNative.FwpmFilterFlagPersistent) != 0,
                            IsDisabled: (filter.Flags & WfpNative.FwpmFilterFlagDisabled) != 0,
                            EffectiveWeight: effWeight,
                            ConditionCount: filter.NumFilterConditions,
                            ConditionSummaries: DecodeFilterConditions(filter.FilterCondition, filter.NumFilterConditions)));
                    }
                }
                finally
                {
                    WfpNative.FwpmFreeMemory0(ref entriesPtr);
                }
            }
        }
        finally
        {
            WfpNative.FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }
        return results;
    }

    private static string[] DecodeFilterConditions(IntPtr condArrayPtr, uint count)
    {
        if (condArrayPtr == IntPtr.Zero || count == 0) return [];
        var list = new List<string>((int)Math.Min(count, 32));
        var condSize = Marshal.SizeOf<WfpNative.FwpmFilterCondition0>();
        for (var i = 0; i < count && i < 32; i++)
        {
            var c = Marshal.PtrToStructure<WfpNative.FwpmFilterCondition0>(IntPtr.Add(condArrayPtr, i * condSize));
            if (c.FieldKey == WfpNative.ConditionIpRemoteAddress && c.ConditionValue.Type == WfpNative.FwpDataType.Uint32)
            {
                var v = c.ConditionValue.Value.Uint32;
                var ip = new IPAddress([(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v]);
                list.Add($"IP_REMOTE_ADDRESS={ip}");
            }
            else if (c.FieldKey == WfpNative.ConditionIpRemotePort && c.ConditionValue.Type == WfpNative.FwpDataType.Uint16)
            {
                list.Add($"IP_REMOTE_PORT={c.ConditionValue.Value.Uint16}");
            }
            else if (c.FieldKey == WfpNative.ConditionIpProtocol && c.ConditionValue.Type == WfpNative.FwpDataType.Uint8)
            {
                list.Add($"IP_PROTOCOL={c.ConditionValue.Value.Uint8}");
            }
            else if (c.FieldKey == WfpNative.ConditionAleUserId)
            {
                var sidText = TryExtractSidFromSecurityDescriptorBlob(c.ConditionValue.Value.Ptr);
                list.Add(sidText is not null ? $"ALE_USER_ID={sidText}" : "ALE_USER_ID=SD(present)");
            }
            else if (c.FieldKey == WfpNative.ConditionAleAppId && c.ConditionValue.Type == WfpNative.FwpDataType.ByteBlob)
            {
                var appText = TryExtractUnicodeBlob(c.ConditionValue.Value.Ptr);
                list.Add($"ALE_APP_ID={appText ?? "(blob)"}");
            }
            else
            {
                list.Add($"FIELD_{c.FieldKey}={c.ConditionValue.Type}");
            }
        }
        return [.. list];
    }

    private static string? TryExtractSidFromSecurityDescriptorBlob(IntPtr blobPtr)
    {
        if (blobPtr == IntPtr.Zero) return null;
        try
        {
            var blob = Marshal.PtrToStructure<WfpNative.FwpByteBlob>(blobPtr);
            if (blob.Size == 0 || blob.Size > 8192 || blob.Data == IntPtr.Zero) return null;
            var raw = new byte[blob.Size];
            Marshal.Copy(blob.Data, raw, 0, raw.Length);
            var sd = new CommonSecurityDescriptor(false, false, raw, 0);
            if (sd.DiscretionaryAcl is null) return null;
            var sids = new List<string>();
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                if (ace is CommonAce common && common.SecurityIdentifier is not null)
                    sids.Add(common.SecurityIdentifier.Value);
            }
            return sids.Count > 0 ? string.Join(",", sids.Distinct(StringComparer.OrdinalIgnoreCase)) : null;
        }
        catch { return null; }
    }

    private static string? TryExtractUnicodeBlob(IntPtr blobPtr)
    {
        if (blobPtr == IntPtr.Zero) return null;
        try
        {
            var blob = Marshal.PtrToStructure<WfpNative.FwpByteBlob>(blobPtr);
            if (blob.Size < 2 || blob.Size > 65536 || blob.Size % 2 != 0 || blob.Data == IntPtr.Zero) return null;
            var raw = new byte[blob.Size];
            Marshal.Copy(blob.Data, raw, 0, raw.Length);
            var value = new System.Text.UnicodeEncoding(false, false, true).GetString(raw);
             if (value.EndsWith('\0')) value = value[..^1];
             return value.Contains('\0') ? null : value;
        }
        catch { return null; }
    }

    private static WfpNative.FwpmFilterCondition0 MakeUserCondition(IntPtr sdBlobPtr) => new()
    {
        FieldKey = WfpNative.ConditionAleUserId,
        MatchType = WfpNative.FwpMatchType.Equal,
        ConditionValue = new WfpNative.FwpValue0
        {
            Type = WfpNative.FwpDataType.SecurityDescriptor,
            Value = new WfpNative.FwpValueUnion { Ptr = sdBlobPtr }
        }
    };

    private static WfpNative.FwpmFilterCondition0 MakeAppIdCondition(IntPtr appIdBlobPtr) => new()
    {
        FieldKey = WfpNative.ConditionAleAppId,
        MatchType = WfpNative.FwpMatchType.Equal,
        ConditionValue = new WfpNative.FwpValue0
        {
            Type = WfpNative.FwpDataType.ByteBlob,
            Value = new WfpNative.FwpValueUnion { Ptr = appIdBlobPtr }
        }
    };

    private static WfpNative.FwpmFilterCondition0 MakeRemoteIpv4Condition(uint hostOrderIp) => new()
    {
        FieldKey = WfpNative.ConditionIpRemoteAddress,
        MatchType = WfpNative.FwpMatchType.Equal,
        ConditionValue = new WfpNative.FwpValue0
        {
            Type = WfpNative.FwpDataType.Uint32,
            Value = new WfpNative.FwpValueUnion { Uint32 = hostOrderIp }
        }
    };

    private static WfpNative.FwpmFilterCondition0 MakeRemotePortCondition(ushort hostOrderPort) => new()
    {
        FieldKey = WfpNative.ConditionIpRemotePort,
        MatchType = WfpNative.FwpMatchType.Equal,
        ConditionValue = new WfpNative.FwpValue0
        {
            Type = WfpNative.FwpDataType.Uint16,
            Value = new WfpNative.FwpValueUnion { Uint16 = hostOrderPort }
        }
    };

    private static WfpNative.FwpmFilterCondition0 MakeProtocolCondition(byte ipProtocol) => new()
    {
        FieldKey = WfpNative.ConditionIpProtocol,
        MatchType = WfpNative.FwpMatchType.Equal,
        ConditionValue = new WfpNative.FwpValue0
        {
            Type = WfpNative.FwpDataType.Uint8,
            Value = new WfpNative.FwpValueUnion { Uint8 = ipProtocol }
        }
    };

    private static void Check(uint rc, string api)
    {
        if (rc != 0)
            throw new Win32Exception(unchecked((int)rc), $"WFP API {api} 失败（0x{rc:X8}）。请确认已以管理员身份运行且 Base Filtering Engine (BFE) 服务正常。");
    }

    private sealed class NativeAllocScope : IDisposable
    {
        private readonly List<IntPtr> _ptrs = [];

        public IntPtr AllocUnicode(string value) { var p = Marshal.StringToHGlobalUni(value); _ptrs.Add(p); return p; }

        public IntPtr AllocGuid(Guid guid)
        {
            var p = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
            Marshal.StructureToPtr(guid, p, false);
            _ptrs.Add(p);
            return p;
        }

        public IntPtr AllocUint64(ulong value)
        {
            var p = Marshal.AllocHGlobal(sizeof(ulong));
            Marshal.WriteInt64(p, unchecked((long)value));
            _ptrs.Add(p);
            return p;
        }

        public IntPtr AllocByteBlob(byte[] bytes)
        {
            var dataPtr = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, dataPtr, bytes.Length);
            _ptrs.Add(dataPtr);

            var blob = new WfpNative.FwpByteBlob { Size = (uint)bytes.Length, Data = dataPtr };
            var blobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FwpByteBlob>());
            Marshal.StructureToPtr(blob, blobPtr, false);
            _ptrs.Add(blobPtr);
            return blobPtr;
        }

        public IntPtr AllocStructArray<T>(T[] items) where T : struct
        {
            if (items.Length == 0) return IntPtr.Zero;
            var size = Marshal.SizeOf<T>();
            var basePtr = Marshal.AllocHGlobal(size * items.Length);
            for (var i = 0; i < items.Length; i++)
                Marshal.StructureToPtr(items[i], IntPtr.Add(basePtr, i * size), false);
            _ptrs.Add(basePtr);
            return basePtr;
        }

        public void Dispose()
        {
            for (var i = _ptrs.Count - 1; i >= 0; i--) Marshal.FreeHGlobal(_ptrs[i]);
            _ptrs.Clear();
        }
    }
}
