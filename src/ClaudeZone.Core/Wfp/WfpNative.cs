using System.Runtime.InteropServices;

namespace ClaudeZone.Core.Wfp;

/// <summary>
/// Verified Windows Filtering Platform (WFP) x64 native ABI definitions (fwptypes.h / fwpmtypes.h / fwpmu.h).
/// Uses FWP_UINT64 for explicit filter weights (CZ-09: UINT8 is limited to 0..15; UINT64 carries full weights)
/// and includes FwpmProviderGetByKey0 / FwpmSubLayerGetByKey0 for true independent object readback (CZ-15).
/// </summary>
public static class WfpNative
{
    public const uint RpcCAuthnDefault = 0xFFFFFFFF;

    public const uint FwpmSessionFlagDynamic = 0x00000001;
    public const uint FwpmProviderFlagPersistent = 0x00000001;
    public const uint FwpmSubLayerFlagPersistent = 0x00000001;
    public const uint FwpmFilterFlagPersistent = 0x00000001;
    public const uint FwpmFilterFlagDisabled = 0x00000010;

    public const uint FwpActionBlock = 0x00001001;
    public const uint FwpActionPermit = 0x00001002;
    public const int FwpActrlMatchFilter = 0x00000001;

    public const uint ErrorAccessDenied = 0x00000005;
    public const uint FwpEAlreadyExists = 0x80320009;
    public const uint FwpELayerNotFound = 0x80320004;
    public const uint FwpEProviderNotFound = 0x80320005;
    public const uint FwpESubLayerNotFound = 0x80320007;
    public const uint FwpEFilterNotFound = 0x80320003;
    public const uint FwpEInUse = 0x8032000A;

    public static readonly Guid LayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid LayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    public static readonly Guid ConditionAleUserId = new("af043a0a-b34d-4f86-979c-c90371af6e66");
    public static readonly Guid ConditionAleAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid ConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid ConditionIpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");

    public enum FwpDataType : uint
    {
        Empty = 0,
        Uint8 = 1,
        Uint16 = 2,
        Uint32 = 3,
        Uint64 = 4,
        Int8 = 5,
        Int16 = 6,
        Int32 = 7,
        Int64 = 8,
        Float = 9,
        Double = 10,
        ByteArray16 = 11,
        ByteBlob = 12,
        Sid = 13,
        SecurityDescriptor = 14,
        TokenInformation = 15,
        TokenAccessInformation = 16,
        UnicodeString = 17,
        ByteArray6 = 18,
        SingleDataTypeMax = 0xFF,
        V4AddrMask = 0x100,
        V6AddrMask = 0x101,
        Range = 0x102
    }

    public enum FwpMatchType : uint
    {
        Equal = 0,
        Greater = 1,
        Less = 2,
        GreaterOrEqual = 3,
        LessOrEqual = 4,
        Range = 5,
        FlagsAllSet = 6,
        FlagsAnySet = 7,
        FlagsNoneSet = 8,
        EqualCaseInsensitive = 9,
        NotEqual = 10
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmDisplayData0
    {
        public IntPtr Name;
        public IntPtr Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpByteBlob
    {
        public uint Size;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmSession0
    {
        public Guid SessionKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public IntPtr Sid;
        public IntPtr Username;
        public int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmProvider0
    {
        public Guid ProviderKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public FwpByteBlob ProviderData;
        public IntPtr ServiceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmSubLayer0
    {
        public Guid SubLayerKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct FwpValueUnion
    {
        [FieldOffset(0)] public byte Uint8;
        [FieldOffset(0)] public ushort Uint16;
        [FieldOffset(0)] public uint Uint32;
        [FieldOffset(0)] public IntPtr Ptr; // Uint64*, FwpByteBlob*, etc.
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpValue0
    {
        public FwpDataType Type;
        public FwpValueUnion Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmFilterCondition0
    {
        public Guid FieldKey;
        public FwpMatchType MatchType;
        public FwpValue0 ConditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmAction0
    {
        public uint Type;
        public Guid FilterType;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct FwpmFilterContextUnion
    {
        [FieldOffset(0)] public ulong RawContext;
        [FieldOffset(0)] public Guid ProviderContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmFilter0
    {
        public Guid FilterKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public Guid LayerKey;
        public Guid SubLayerKey;
        public FwpValue0 Weight;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public FwpmAction0 Action;
        public FwpmFilterContextUnion Context;
        public IntPtr Reserved;
        public ulong FilterId;
        public FwpValue0 EffectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwpmFilterEnumTemplate0
    {
        public IntPtr ProviderKey;
        public Guid LayerKey;
        public uint EnumType;
        public uint Flags;
        public IntPtr ProviderContextTemplate;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public uint ActionMask;
        public IntPtr CalloutKey;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    public static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, ref FwpmSession0 session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FwpmProvider0 provider, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr provider);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSubLayer0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr subLayer);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, ref FwpmFilterEnumTemplate0 enumTemplate, out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    public static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    public static extern void FwpmFreeMemory0(ref IntPtr p);
}
