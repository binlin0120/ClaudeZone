using System.Runtime.InteropServices;
using System.Security.Principal;
using ClaudeZone.Core;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Tests;

/// <summary>
/// R6 Phase-1A Real-Machine WFP Regression Suite (P1A-01a: 0x80320004 FWP_E_LAYER_NOT_FOUND fix).
/// 100% read-only: NEVER writes any WFP provider, sublayer, or filter!
/// </summary>
internal static class R6RealMachineWfpTests
{
    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    public static void TestWfpNullTemplateEnumOwnershipAndLiveReadOnlyAudit()
    {
        // 1) Verify error constants and exact x64 WFP ABI struct sizes
        Assert(WfpNative.FwpELayerNotFound == 0x80320004u, "FwpELayerNotFound 必须为 0x80320004");
        Assert(WfpNative.FwpEProviderNotFound == 0x80320005u, "FwpEProviderNotFound 必须为 0x80320005");
        Assert(WfpNative.FwpESubLayerNotFound == 0x80320007u, "FwpESubLayerNotFound 必须为 0x80320007");
        Assert(Marshal.SizeOf<WfpNative.FwpmSession0>() == 72, "FwpmSession0 x64 size must be 72");
        Assert(Marshal.SizeOf<WfpNative.FwpmProvider0>() == 64, "FwpmProvider0 x64 size must be 64");
        Assert(Marshal.SizeOf<WfpNative.FwpmSubLayer0>() == 72, "FwpmSubLayer0 x64 size must be 72");
        Assert(Marshal.SizeOf<WfpNative.FwpmFilter0>() == 200, "FwpmFilter0 x64 size must be 200");

        // 2) Verify NULL-template P/Invoke overload exists on WfpNative
        var nullOverload = typeof(WfpNative).GetMethod(
            nameof(WfpNative.FwpmFilterCreateEnumHandle0),
            [typeof(IntPtr), typeof(IntPtr), typeof(IntPtr).MakeByRefType()]);
        Assert(nullOverload is not null,
            "WfpNative 必须提供 FwpmFilterCreateEnumHandle0(IntPtr, IntPtr, out IntPtr) 以支持 NULL 跨层模板枚举");

        // 3) Verify client-side ownership matcher covers ProviderKey OR SubLayerKey and rejects unrelated filters
        Assert(WfpPolicyEngine.MatchesClaudeZoneFilterOwnership(ProductConstants.WfpProviderKey, Guid.NewGuid()),
            "匹配 WfpProviderKey 的过滤器必须纳入审计/清理");
        Assert(WfpPolicyEngine.MatchesClaudeZoneFilterOwnership(Guid.NewGuid(), ProductConstants.WfpSubLayerKey),
            "匹配 WfpSubLayerKey 的过滤器必须纳入审计/清理");
        Assert(WfpPolicyEngine.MatchesClaudeZoneFilterOwnership(null, ProductConstants.WfpSubLayerKey),
            "ProviderKey 为空但命中 WfpSubLayerKey 的过滤器必须纳入审计/清理");
        Assert(!WfpPolicyEngine.MatchesClaudeZoneFilterOwnership(Guid.NewGuid(), Guid.NewGuid()),
            "无关第三方/系统 WFP 过滤器不得误判为 ClaudeZone 对象");
        Assert(!WfpPolicyEngine.MatchesClaudeZoneFilterOwnership(null, Guid.Empty),
            "空 ProviderKey + 空 SubLayerKey 不得误判为 ClaudeZone 对象");

        // 4) Live 100% read-only audit against real Windows BFE:
        //    MUST NEVER throw Win32Exception (especially 0x80320004 FWP_E_LAYER_NOT_FOUND)!
        var audit = WfpPolicyEngine.InspectClaudeZoneFilters();
        Assert(audit.QueryError is null || !audit.QueryError.Contains("80320004", StringComparison.OrdinalIgnoreCase),
            $"实机只读 WFP 审计绝不可再返回 0x80320004 (FWP_E_LAYER_NOT_FOUND)：{audit.QueryError}");

        var isElevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        if (isElevated)
        {
            Assert(audit.QuerySucceeded && !audit.AccessDenied && audit.TotalClaudeZoneFilters >= 0,
                $"管理员态实机只读 WFP 审计必须成功：Succeeded={audit.QuerySucceeded}, Denied={audit.AccessDenied}, Err={audit.QueryError}");
        }
        else
        {
            // Non-elevated user must fail-closed with AccessDenied=true & QuerySucceeded=false (NEVER pretend 0 rules!)
            Assert(!audit.QuerySucceeded && audit.AccessDenied && audit.TotalClaudeZoneFilters == -1,
                $"标准用户态实机只读 WFP 审计必须返回 AccessDenied=true 且 QuerySucceeded=false：Succeeded={audit.QuerySucceeded}, Denied={audit.AccessDenied}, Total={audit.TotalClaudeZoneFilters}, Err={audit.QueryError}");
        }
    }
}
