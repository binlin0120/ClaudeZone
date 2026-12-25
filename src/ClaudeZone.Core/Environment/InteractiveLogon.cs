using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ClaudeZone.Core.Environment;

public sealed record InteractiveLogon(string Sid, uint SessionId, long LogonFileTime)
{
    // WTSINFOW, wtsapi32.h. Only a local, active interactive desktop is eligible.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SessionInfo
    {
        public int State;
        public uint SessionId, IncomingBytes, OutgoingBytes, IncomingFrames, OutgoingFrames,
            IncomingCompressedBytes, OutgoingCompressedBytes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Station;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string Domain;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string User;
        public long Connect, Disconnect, LastInput, Logon, Current;
    }

    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, uint id, int kind, out IntPtr data, out uint bytes);
    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr data);

    public static InteractiveLogon? Read(uint sessionId)
    {
        const int WtsSessionInfo = 24;
        if (sessionId == 0 || !WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WtsSessionInfo, out var data, out var bytes))
            return null;
        try
        {
            if (data == IntPtr.Zero || bytes < Marshal.SizeOf<SessionInfo>()) return null;
            var info = Marshal.PtrToStructure<SessionInfo>(data);
            if (info.State != 0 || info.SessionId != sessionId || info.Logon <= 0 ||
                info.Logon > info.Current || string.IsNullOrWhiteSpace(info.User)) return null;
            var sid = new NTAccount(info.Domain, info.User).Translate(typeof(SecurityIdentifier)).Value;
            return new(sid, sessionId, info.Logon);
        }
        catch (SystemException)
        {
            return null;
        }
        finally { WTSFreeMemory(data); }
    }

    // Read-only reconciliation may follow a real sign-out, even if Windows changed the WTS ID.
    public bool AllowsRecheck(PendingSessionTask task, string currentSid) =>
        task.TargetSessionId is > 0 && task.CreatedUtc != default &&
        (Allows(task, currentSid, false) || (SessionId != 0 && !task.Completed &&
         task.State == PendingSessionTaskState.Pending && !string.IsNullOrWhiteSpace(currentSid) &&
         Sid == currentSid && Sid == task.TargetAccountSid && LogonFileTime > task.CreatedUtc.ToFileTime()));

    public bool Allows(PendingSessionTask task, string currentSid, bool verifyRelogin)
    {
        if (SessionId == 0 || LogonFileTime <= 0 || task.Completed || string.IsNullOrEmpty(currentSid) ||
            !string.Equals(currentSid, Sid, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(task.TargetAccountSid, Sid, StringComparison.OrdinalIgnoreCase)) return false;

        if (!verifyRelogin)
            return task.State == PendingSessionTaskState.Pending && task.TargetSessionId == SessionId;

        // A reconnect is not a logon. Windows can also reuse the same numeric WTS ID.
        return task.State == PendingSessionTaskState.AwaitingReloginVerification &&
            task.AppliedLogonFileTime is > 0 && LogonFileTime > task.AppliedLogonFileTime &&
            task.AwaitingSinceUtc is { } since && LogonFileTime > since.ToFileTime();
    }
}
