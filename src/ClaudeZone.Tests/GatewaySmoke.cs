using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using ClaudeZone.Core;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Security;

namespace ClaudeZone.Tests;

// Run against the freshly built production executable. Empty requests must fail
// before DNS, opening a listener, or issuing a lease. No real node data is used.
internal static class GatewaySmoke
{
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, int access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int type, IntPtr data, int size, out int used);

    private static void VerifyChild(SafeProcessHandle process)
    {
        if (!OpenProcessToken(process, 0xA, out var token)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Cannot inspect child token.");
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("Gateway has administrator rights.");
            var data = Marshal.AllocHGlobal(128);
            try
            {
                if (!GetTokenInformation(token, 25, data, 128, out _)) throw new System.ComponentModel.Win32Exception();
                var integrity = new SecurityIdentifier(Marshal.ReadIntPtr(data));
                if (integrity.CompareTo(new SecurityIdentifier("S-1-16-8192")) > 0)
                    throw new InvalidOperationException("Gateway integrity exceeds medium.");
                Console.WriteLine($"Child non-admin, integrity: {integrity.Value}");
            }
            finally { Marshal.FreeHGlobal(data); }
        }
    }

    public static async Task RunAsync(string exe)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        using var current = WindowsIdentity.GetCurrent();
        Console.WriteLine($"Parent elevated: {new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator)}");
        using (var child = LowPrivilegeProcessLauncher.StartWithRestrictedToken(exe, "--version"))
        {
            try
            {
                var banner = await child.StandardOutput.ReadLineAsync().WaitAsync(ct);
                if (child.ExitCodeAfterWait(2000) != 0 || banner != BuildInfo.Banner("Gateway"))
                    throw new InvalidOperationException("Restricted version check failed.");
            }
            finally { if (!child.HasExited) child.KillImmediate(); }
        }
        foreach (var measure in new[] { true, false })
        {
            using IGatewayProcessSession session = measure
                ? RealRestrictedGatewayLauncher.LaunchMeasurement(exe)
                : new RealRestrictedGatewayLauncher().Launch(exe);
            try
            {
                await session.WaitForStartupAsync(ct);
                VerifyChild(((RealRestrictedGatewaySession)session).ProcessHandle);
                await session.WriteLineAsync("{}", ct);
                var reply = await session.ReadLineAsync(3000, ct).WaitAsync(ct);
                if (measure ? reply != """{"error":"invalid_policy"}""" : reply != null)
                    throw new InvalidOperationException("Unexpected response to invalid input.");
                if (!SpinWait.SpinUntil(() => session.HasExited, 2000))
                    throw new InvalidOperationException("Gateway did not exit after rejecting input.");
            }
            finally { if (!session.HasExited) session.KillImmediate(); }
        }
        using var early = new RealRestrictedGatewaySession(LowPrivilegeProcessLauncher.StartWithRestrictedToken(exe, "--measure-exit"));
        try
        {
            await early.WriteLineAsync("{}", ct);
            _ = await early.ReadLineAsync(3000, ct).WaitAsync(ct);
            try { await early.WaitForStartupAsync(ct); }
            catch (GatewayStartupException error) when (error.Message.Contains("0x00000002")) { return; }
            throw new InvalidOperationException("Missing startup failure code.");
        }
        finally { if (!early.HasExited) early.KillImmediate(); }
    }
}
