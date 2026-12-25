using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace ClaudeZone.Core.Security;

public sealed record RestrictedProcessHandle(
    int ProcessId,
    SafeProcessHandle ProcessHandle,
    StreamWriter StandardInput,
    StreamReader StandardOutput,
    StreamReader StandardError) : IDisposable
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle process, uint code);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle process, out uint exitCode);

    public uint? ExitCodeAfterWait(uint milliseconds)
    {
        try
        {
            return WaitForSingleObject(ProcessHandle, milliseconds) == 0 && GetExitCodeProcess(ProcessHandle, out var code)
                ? code : null;
        }
        catch (ObjectDisposedException) { return null; }
    }

    // Use the handle returned by CreateProcessAsUser, never reopen a recycled PID.
    public bool HasExited
    {
        get
        {
            try { return WaitForSingleObject(ProcessHandle, 0) == 0; }
            catch (ObjectDisposedException) { return false; }
        }
    }

    public void KillImmediate()
    {
        if (HasExited) return;
        if (!TerminateProcess(ProcessHandle, 1) && !HasExited)
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (WaitForSingleObject(ProcessHandle, 250) != 0)
            throw new InvalidOperationException("未确认网关进程已退出。");
    }

    public void Dispose()
    {
        try { StandardInput.Dispose(); } catch { }
        try { StandardOutput.Dispose(); } catch { }
        try { StandardError.Dispose(); } catch { }
        try { ProcessHandle.Dispose(); } catch { }
    }
}

/// <summary>
/// Spawns ClaudeZone.Gateway.exe under a genuinely de-privileged Restricted Windows Token (CZ-10):
/// - Disables BuiltinAdministrators SID (deny-only!) and strips all elevated privileges via CreateRestrictedToken(DISABLE_MAX_PRIVILEGE);
/// - Lowers TokenIntegrityLevel to Medium (or Low), guaranteeing the gateway process NEVER runs with admin privileges
///   even when launched by an elevated policy service!
/// </summary>
public static class LowPrivilegeProcessLauncher
{
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenAdjustDefault = 0x0080;
    private const int TokenDefaultDacl = 6, TokenIntegrityLevel = 25;
    private const uint GroupIntegrity = 0x20;
    private const uint DisableMaxPrivilege = 0x00000001;
    private const uint CreateNoWindow = 0x08000000;
    private const uint StartfUseStdHandles = 0x00000100;
    private const uint HandleFlagInherit = 0x00000001;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoW
    {
        public int cb;
        public IntPtr lpReserved;
        public IntPtr lpDesktop;
        public IntPtr lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
        public uint dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateRestrictedToken(
        IntPtr existingTokenHandle,
        uint flags,
        uint disableSidCount,
        ref SidAndAttributes sidsToDisable,
        uint deletePrivilegeCount,
        IntPtr privilegesToDelete,
        uint restrictedSidCount,
        IntPtr sidsToRestrict,
        out IntPtr newTokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(SafeAccessTokenHandle token, int type, IntPtr data, int length);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int type, IntPtr data, int length, out int needed);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUserW(
        IntPtr hToken,
        string? lpApplicationName,
        string? lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CreatePipe(out SafeFileHandle hReadPipe, out SafeFileHandle hWritePipe, ref SecurityAttributes lpPipeAttributes, uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetHandleInformation(SafeFileHandle hObject, uint dwMask, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    /// <summary>
    /// Creates a restricted primary token from current process token with BuiltinAdministrators disabled
    /// and all privileges stripped. Can be tested offline on any Windows user!
    /// </summary>
    public static SafeAccessTokenHandle CreateDeprivilegedToken()
    {
        using var current = Process.GetCurrentProcess();
        if (!OpenProcessToken(current.Handle, TokenDuplicate | TokenQuery | TokenAssignPrimary | TokenAdjustDefault, out var curToken))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken 失败。");

        try
        {
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var sidBytes = new byte[adminSid.BinaryLength];
            adminSid.GetBinaryForm(sidBytes, 0);
            var sidHandle = GCHandle.Alloc(sidBytes, GCHandleType.Pinned);
            try
            {
                var disableSid = new SidAndAttributes { Sid = sidHandle.AddrOfPinnedObject(), Attributes = 0 };
                if (!CreateRestrictedToken(curToken, DisableMaxPrivilege, 1, ref disableSid, 0, IntPtr.Zero, 0, IntPtr.Zero, out var restricted))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateRestrictedToken 失败。");
                var token = new SafeAccessTokenHandle(restricted);
                try
                {
                    ConfigureChildToken(token);
                    return token;
                }
                catch { token.Dispose(); throw; }
            }
            finally
            {
                if (sidHandle.IsAllocated) sidHandle.Free();
            }
        }
        finally
        {
            CloseHandle(curToken);
        }
    }

    // An elevated parent's default ACL may only grant Administrators and SYSTEM access.
    // Once Administrators is deny-only, the child can fail during DLL initialization
    // (0xC0000142). Scope the new defaults to this token, never the parent or desktop.
    private static unsafe void ConfigureChildToken(SafeAccessTokenHandle token)
    {
        using var identity = new WindowsIdentity(token.DangerousGetHandle());
        var user = identity.User ?? throw new InvalidOperationException("无法确认网关运行账户。");
        var acl = new RawSecurityDescriptor($"D:(A;;GA;;;SY)(A;;GA;;;{user.Value})").DiscretionaryAcl!;
        var bytes = new byte[acl.BinaryLength];
        acl.GetBinaryForm(bytes, 0);
        fixed (byte* data = bytes)
        {
            var dacl = (IntPtr)data;
            if (!SetTokenInformation(token, TokenDefaultDacl, (IntPtr)(&dacl), IntPtr.Size))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "无法设置网关对象权限。");
        }

        // TOKEN_MANDATORY_LABEL followed by its SID. Never raise a lower integrity level.
        const int capacity = 128;
        byte* buffer = stackalloc byte[capacity];
        if (!GetTokenInformation(token, TokenIntegrityLevel, (IntPtr)buffer, capacity, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "无法读取网关完整性级别。");
        var label = (SidAndAttributes*)buffer;
        var current = new SecurityIdentifier(label->Sid);
        var medium = new SecurityIdentifier("S-1-16-8192");
        if (current.CompareTo(medium) <= 0) return;
        var sid = new byte[medium.BinaryLength];
        medium.GetBinaryForm(sid, 0);
        label->Sid = (IntPtr)(buffer + sizeof(SidAndAttributes));
        label->Attributes = GroupIntegrity;
        Marshal.Copy(sid, 0, label->Sid, sid.Length);
        if (!SetTokenInformation(token, TokenIntegrityLevel, (IntPtr)buffer, sizeof(SidAndAttributes) + sid.Length))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "无法降低网关完整性级别。");
    }

    public static RestrictedProcessHandle StartWithRestrictedToken(string exePath, string arguments, string? workingDir = null)
    {
        if (!File.Exists(exePath))
            throw new FileNotFoundException($"找不到要以低权限启动的可执行文件：{exePath}");

        using var restrictedToken = CreateDeprivilegedToken();

        var sa = new SecurityAttributes { nLength = Marshal.SizeOf<SecurityAttributes>(), bInheritHandle = 1 };
        if (!CreatePipe(out var inRead, out var inWrite, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!CreatePipe(out var outRead, out var outWrite, ref sa, 0)) { inRead.Dispose(); inWrite.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error()); }
        if (!CreatePipe(out var errRead, out var errWrite, ref sa, 0)) { inRead.Dispose(); inWrite.Dispose(); outRead.Dispose(); outWrite.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error()); }

        try
        {
            // Parent ends must NOT be inherited by child
            if (!SetHandleInformation(inWrite, HandleFlagInherit, 0) ||
                !SetHandleInformation(outRead, HandleFlagInherit, 0) ||
                !SetHandleInformation(errRead, HandleFlagInherit, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "无法隔离网关通信管道。");

            var si = new StartupInfoW
            {
                cb = Marshal.SizeOf<StartupInfoW>(),
                dwFlags = StartfUseStdHandles,
                hStdInput = inRead.DangerousGetHandle(),
                hStdOutput = outWrite.DangerousGetHandle(),
                hStdError = errWrite.DangerousGetHandle()
            };

            var cmdLine = string.IsNullOrWhiteSpace(arguments) ? $"\"{exePath}\"" : $"\"{exePath}\" {arguments}";
            var workDir = workingDir ?? Path.GetDirectoryName(exePath);

            if (!CreateProcessAsUserW(
                restrictedToken.DangerousGetHandle(),
                exePath,
                cmdLine,
                IntPtr.Zero,
                IntPtr.Zero,
                bInheritHandles: true,
                CreateNoWindow,
                IntPtr.Zero,
                workDir,
                ref si,
                out var pi))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "以低权限受限令牌启动进程失败（CreateProcessAsUserW）。");
            }

            CloseHandle(pi.hThread);
            // Close child ends in parent so EOF propagates cleanly on exit
            inRead.Dispose();
            outWrite.Dispose();
            errWrite.Dispose();

            var stdIn = new StreamWriter(new FileStream(inWrite, FileAccess.Write, 4096, false), new System.Text.UTF8Encoding(false)) { AutoFlush = true };
            var stdOut = new StreamReader(new FileStream(outRead, FileAccess.Read, 4096, false), System.Text.Encoding.UTF8);
            var stdErr = new StreamReader(new FileStream(errRead, FileAccess.Read, 4096, false), System.Text.Encoding.UTF8);

            return new RestrictedProcessHandle(unchecked((int)pi.dwProcessId), new SafeProcessHandle(pi.hProcess, ownsHandle: true), stdIn, stdOut, stdErr);
        }
        catch
        {
            inRead.Dispose(); inWrite.Dispose();
            outRead.Dispose(); outWrite.Dispose();
            errRead.Dispose(); errWrite.Dispose();
            throw;
        }
    }
}
