using System.Security.Principal;
using Microsoft.Win32;

namespace ClaudeZone.Core.Wfp;

public sealed partial class WfpPolicyEngine
{
    private static string CoworkPrefix(string sid) => $"ClaudeZone.Cowork.Block.{sid}.";
    private static readonly SecurityIdentifier CoworkSystem = new(WellKnownSidType.LocalSystemSid,null);

    internal static string[] CoworkImages()
    {
        var images=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in new[]{"CoworkVMService","CoworkVMServiceStore"})
        {
            using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+name);
            if (key==null) continue;
            var path=(key.GetValue("ImagePath") as string)?.Trim().Trim('"');
            if (path==null || !AppImageLease.CoworkImage(path,name=="CoworkVMServiceStore") ||
                !string.Equals(key.GetValue("ObjectName") as string,"LocalSystem",StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("无法核对 Cowork 后台服务的路径、签名或运行账户。");
            images.Add(path);
        }
        return images.ToArray();
    }

    private static bool CoworkBlocked(WfpFilterSummary f,string sid,string path,bool v6) =>
        f.Name.StartsWith(CoworkPrefix(sid),StringComparison.Ordinal) && f.IsPersistent && !f.IsDisabled && f.Action=="BLOCK" &&
        f.LayerName==(v6?"ALE_AUTH_CONNECT_V6":"ALE_AUTH_CONNECT_V4") && f.EffectiveWeight==60 && f.ConditionCount==2 &&
        ConditionSummariesMatchExactUserSid(f.ConditionSummaries,CoworkSystem.Value) && ConditionSummariesMatchGatewayAppId(f.ConditionSummaries,path);

    private static bool CoworkPermit(WfpFilterSummary f,string path,ushort port) =>
        f.Name=="ClaudeZone.Cowork.Gateway" && !f.IsDisabled && !f.IsPersistent &&
        f.LayerName=="ALE_AUTH_CONNECT_V4" && f.Action=="PERMIT" && f.ConditionCount==5 && f.EffectiveWeight==WeightWorkGatewayPortPermit &&
        ConditionSummariesMatchExactUserSid(f.ConditionSummaries,CoworkSystem.Value) && ConditionSummariesMatchGatewayAppId(f.ConditionSummaries,path) &&
        f.ConditionSummaries!.Contains("IP_REMOTE_ADDRESS=127.0.0.1") && f.ConditionSummaries!.Contains($"IP_REMOTE_PORT={port}") &&
        f.ConditionSummaries!.Contains("IP_PROTOCOL=6");

    // A changed service path gets a block before the route is revoked. Reconnect to grant the new image.
    internal static int? VerifiedCoworkCount(WfpAuditSnapshot audit,string sid,ushort port,bool protectChanges=false)
    {
        try
        {
            if (port==0 || !audit.HasActivePersistentDualStackBlockForSid(sid)) return null;
            var paths=CoworkImages();
            if (paths.Any(p=>!audit.Filters.Any(f=>CoworkBlocked(f,sid,p,false)) || !audit.Filters.Any(f=>CoworkBlocked(f,sid,p,true))))
            {
                if (protectChanges) EnsureCoworkBlocks(sid,paths);
                return null;
            }
            var permits=audit.Filters.Where(f=>f.Name=="ClaudeZone.Cowork.Gateway").ToArray();
            return permits.Length==paths.Length && paths.All(p=>permits.Any(f=>CoworkPermit(f,p,port))) ? paths.Length : null;
        }
        catch { return null; }
    }

    // Persist only the blocks. Removing the workspace removes its own copies, even after a package upgrade.
    private static void EnsureCoworkBlocks(string sid,string[] paths)
    {
        if (paths.Length==0) return;
        using var scope=new NativeAllocScope();
        var engine=OpenEngine(false,"ClaudeZone Cowork protection",scope);
        try
        {
            Check(WfpNative.FwpmTransactionBegin0(engine,0),"Begin Cowork block");
            try
            {
                var filters=EnumerateClaudeZoneFilters(engine);
                var system=MakeUserCondition(scope.AllocByteBlob(BuildUserSidSecurityDescriptorBytes(CoworkSystem)));
                foreach (var path in paths)
                {
                    Check(WfpNative.FwpmGetAppIdFromFileName0(path,out var app),"Cowork image");
                    try
                    {
                        foreach (var v6 in new[]{false,true})
                        {
                            if (filters.Any(f=>CoworkBlocked(f,sid,path,v6))) continue;
                            AddFilterUint64Weight(engine,scope,CoworkPrefix(sid)+(v6?"V6":"V4"),"Deny direct Cowork service egress",
                                v6?WfpNative.LayerAleAuthConnectV6:WfpNative.LayerAleAuthConnectV4,60,WfpNative.FwpActionBlock,true,[system,MakeAppIdCondition(app)]);
                        }
                    }
                    finally { WfpNative.FwpmFreeMemory0(ref app); }
                }
                Check(WfpNative.FwpmTransactionCommit0(engine),"Commit Cowork block");
            }
            catch { WfpNative.FwpmTransactionAbort0(engine); throw; }
            var current=EnumerateClaudeZoneFilters(engine);
            foreach (var path in paths)
                foreach (var v6 in new[]{false,true})
                    if (!current.Any(f=>CoworkBlocked(f,sid,path,v6))) throw new InvalidOperationException("Cowork 阻断规则核验失败。");
        }
        finally { CloseEngineStrict(engine); }
    }
}
