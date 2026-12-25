using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace ClaudeZone.Core.Security;

public sealed record PipeCallerIdentity(
    uint ProcessId,
    string UserSid,
    uint SessionId,
    bool IsElevatedAdmin);

/// <summary>
/// Enforces Named Pipe DACL restriction and verifies true kernel caller identity
/// via GetNamedPipeClientProcessId + OpenProcessToken + GetTokenInformation.
/// </summary>
public static class PipeSecurityHelper
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private const int TokenUser = 1;
    private const int TokenSessionId = 12;
    private const int TokenElevation = 20;
    private const int TokenGroups = 2;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    public static PipeSecurity CreateRestrictedPipeSecurity(SecurityIdentifier? authorizedWorkSid)
    {
        var ps = new PipeSecurity();
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        ps.AddAccessRule(new PipeAccessRule(systemSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(adminsSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));

        // Only the host identity needs FILE_CREATE_PIPE_INSTANCE for overlapping listeners.
        // Do not extend that right to all administrators or to the workspace client.
        using var host = WindowsIdentity.GetCurrent();
        var hostSid = host.User ?? throw new InvalidOperationException("无法获取策略服务运行身份。");
        if (!hostSid.Equals(systemSid))
            ps.AddAccessRule(new PipeAccessRule(hostSid,
                PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance, AccessControlType.Allow));

        if (authorizedWorkSid is not null)
            ps.AddAccessRule(new PipeAccessRule(authorizedWorkSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));

        return ps;
    }

    public static NamedPipeServerStream CreatePolicyListener(string pipeName, PipeSecurity security) =>
        NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, inBufferSize: 16384, outBufferSize: 16384, security);

    public static PipeCallerIdentity InspectClientIdentity(NamedPipeServerStream serverStream)
    {
        if (!GetNamedPipeClientProcessId(serverStream.SafePipeHandle, out var pid))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "无法读取命名管道调用方进程 ID。");

        var procHandle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (procHandle == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"无法打开调用方进程（PID={pid}）进行权限核验。");

        try
        {
            if (!OpenProcessToken(procHandle, TokenQuery, out var tokenHandle))
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"无法读取调用方进程令牌（PID={pid}）。");

            try
            {
                var sid = ReadTokenUserSid(tokenHandle);
                var sessionId = ReadTokenUInt32(tokenHandle, TokenSessionId);
                var elevated = ReadTokenUInt32(tokenHandle, TokenElevation) != 0;
                var inAdmins = IsTokenInBuiltinAdministrators(tokenHandle);
                return new PipeCallerIdentity(pid, sid.Value, sessionId, elevated && inAdmins);
            }
            finally
            {
                CloseHandle(tokenHandle);
            }
        }
        finally
        {
            CloseHandle(procHandle);
        }
    }

    private static SecurityIdentifier ReadTokenUserSid(IntPtr tokenHandle)
    {
        GetTokenInformation(tokenHandle, TokenUser, IntPtr.Zero, 0, out var len);
        var buf = Marshal.AllocHGlobal((int)len);
        try
        {
            if (!GetTokenInformation(tokenHandle, TokenUser, buf, len, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "读取 TokenUser 失败。");
            var saa = Marshal.PtrToStructure<SidAndAttributes>(buf);
            return new SecurityIdentifier(saa.Sid);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static uint ReadTokenUInt32(IntPtr tokenHandle, int infoClass)
    {
        var buf = Marshal.AllocHGlobal(4);
        try
        {
            if (!GetTokenInformation(tokenHandle, infoClass, buf, 4, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"读取 Token 信息（{infoClass}）失败。");
            return unchecked((uint)Marshal.ReadInt32(buf));
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static bool IsTokenInBuiltinAdministrators(IntPtr tokenHandle)
    {
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        GetTokenInformation(tokenHandle, TokenGroups, IntPtr.Zero, 0, out var len);
        var buf = Marshal.AllocHGlobal((int)len);
        try
        {
            if (!GetTokenInformation(tokenHandle, TokenGroups, buf, len, out _))
                return false;
            var count = Marshal.ReadInt32(buf);
            // TOKEN_GROUPS starts with DWORD GroupCount followed by alignment padding to 8 bytes on x64
            var offset = IntPtr.Size;
            var stride = Marshal.SizeOf<SidAndAttributes>();
            for (var i = 0; i < count; i++)
            {
                var saa = Marshal.PtrToStructure<SidAndAttributes>(IntPtr.Add(buf, offset + i * stride));
                const uint seGroupEnabled = 0x00000004;
                if ((saa.Attributes & seGroupEnabled) != 0)
                {
                    var groupSid = new SecurityIdentifier(saa.Sid);
                    if (groupSid.Equals(adminSid)) return true;
                }
            }
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }
}
