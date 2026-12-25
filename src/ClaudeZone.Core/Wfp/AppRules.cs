using System.Runtime.InteropServices;
using System.Security.Principal;
using ClaudeZone.Core.Apps;

namespace ClaudeZone.Core.Wfp;

public enum AppMode { Zone, Block, Direct, UuDirect, ClientDirect }
public static class AppModeExtensions
{
    public static bool AllowsDirect(this AppMode mode) => mode is AppMode.Direct or AppMode.UuDirect or AppMode.ClientDirect;
}
public sealed record AppRule(string Image, AppMode Mode);

public sealed partial class WfpPolicyEngine
{
    public static bool DirectCandidate(string image,AppMode mode) => AppImageLease.Candidate(image,mode);

    private readonly Dictionary<string, (AppMode Mode, ulong[] Ids, AppImageLease? Lease)> _appFilters = new(StringComparer.OrdinalIgnoreCase);
    public AppRule[] Rules { get { lock (_lock) return _appFilters.Select(p => new AppRule(p.Key,p.Value.Mode)).ToArray(); } }

    public static bool LocalImage(string? image)
    {
        if (image is not { Length: > 6 and < 512 } || !char.IsAsciiLetter(image[0]) || image[1..3] != ":\\" ||
            image.AsSpan(2).Contains(':') || !image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFullPath(image), image, StringComparison.OrdinalIgnoreCase) ||
            new DriveInfo(image[..3]).DriveType != DriveType.Fixed) return false;
        for (FileSystemInfo? f = new FileInfo(image); f != null; f = f is FileInfo file ? file.Directory : ((DirectoryInfo)f).Parent)
            if (!f.Exists || (f.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        return true;
    }

    internal void SetRule(string sid, PreparedRule prepared)
    {
        var rule = prepared.Entry.Rule;
        lock (_lock)
        {
            if (_dynamicEngine == IntPtr.Zero || _activeWorkSid != sid || !Enum.IsDefined(rule.Mode)) throw new InvalidOperationException();
            var image = rule.Image;
            var replace = _appFilters.TryGetValue(image, out var old);
            if (!replace && rule.Mode == AppMode.Zone) return; // Forget a saved rule that was not restored.
            if (!replace && _appFilters.Count >= 32) throw new InvalidOperationException();
            using var scope = new NativeAllocScope();
            var user = MakeUserCondition(scope.AllocByteBlob(BuildUserSidSecurityDescriptorBytes(new SecurityIdentifier(sid))));
            var block = rule.Mode == AppMode.Block;
            ulong weight = block ? 120UL : 20UL;
            List<(ulong Id, bool V6, byte Protocol, ushort Port)> added = [];
            (byte Protocol,ushort Port)[] specs = rule.Mode switch
            {
                AppMode.Block => [(0,0)], AppMode.Direct => [(6,80),(6,443)],
                AppMode.UuDirect or AppMode.ClientDirect => [(6,0),(17,0)], AppMode.Zone => [], _ => throw new InvalidOperationException()
            };
            IntPtr app = IntPtr.Zero;
            Check(WfpNative.FwpmTransactionBegin0(_dynamicEngine, 0), "Begin app policy");
            var committed = false;
            AppImageLease? lease = null;
            try
            {
                if (rule.Mode.AllowsDirect()) lease = prepared.TakeLease();
                if (replace) foreach (var id in old.Ids) Check(WfpNative.FwpmFilterDeleteById0(_dynamicEngine,id), "Remove app policy");
                if (rule.Mode != AppMode.Zone)
                {
                    Check(WfpNative.FwpmGetAppIdFromFileName0(image, out app), "Read app ID");
                    foreach (bool v6 in new[]{false,true})
                    foreach (var (protocol,port) in specs)
                    {
                        var conditions = new List<WfpNative.FwpmFilterCondition0> { user,MakeAppIdCondition(app) };
                        if (protocol!=0) conditions.Add(MakeProtocolCondition(protocol));
                        if (port!=0) conditions.Add(MakeRemotePortCondition(port));
                        var id = AddFilterUint64Weight(_dynamicEngine,scope,$"ClaudeZone.App.{rule.Mode}","Session application rule",
                            v6 ? WfpNative.LayerAleAuthConnectV6 : WfpNative.LayerAleAuthConnectV4,weight,
                            block ? WfpNative.FwpActionBlock : WfpNative.FwpActionPermit,false,
                            conditions.ToArray());
                        added.Add((id,v6,protocol,port));
                    }
                }
                Check(WfpNative.FwpmTransactionCommit0(_dynamicEngine),"Commit app policy");
                committed = true;
                var audit = InspectClaudeZoneFilters();
                if (!audit.HasActivePersistentDualStackBlockForSid(sid) || (replace && audit.Filters.Any(f => old.Ids.Contains(f.FilterId))) ||
                    added.Any(a => !audit.Filters.Any(f => f.FilterId == a.Id && !f.IsDisabled && !f.IsPersistent && f.EffectiveWeight == weight &&
                        f.LayerName == (a.V6 ? "ALE_AUTH_CONNECT_V6" : "ALE_AUTH_CONNECT_V4") && f.Action == (block ? "BLOCK" : "PERMIT") &&
                        f.ConditionCount == (block ? 2 : a.Port==0 ? 3 : 4) && ConditionSummariesMatchExactUserSid(f.ConditionSummaries,sid) &&
                        ConditionSummariesMatchGatewayAppId(f.ConditionSummaries,image) &&
                        (block || f.ConditionSummaries!.Contains($"IP_PROTOCOL={a.Protocol}")) &&
                        (a.Port==0 || f.ConditionSummaries!.Contains($"IP_REMOTE_PORT={a.Port}"))))) throw new InvalidOperationException("Application filter readback failed");
                if (added.Count == 0) _appFilters.Remove(image);
                else _appFilters[image] = (rule.Mode,added.Select(a => a.Id).ToArray(),lease);
                lease = null;
                old.Lease?.Dispose();
            }
            catch
            {
                if (!committed) WfpNative.FwpmTransactionAbort0(_dynamicEngine);
                else RevokeDynamicGrantsLocked();
                throw;
            }
            finally { lease?.Dispose(); if (app != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref app); }
        }
    }
}
