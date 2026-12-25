using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Security;

namespace ClaudeZone.Tests;

internal static class R7PipeTests
{
    public static void CheckAccessRules()
    {
        using var host = WindowsIdentity.GetCurrent();
        var workSid = new SecurityIdentifier("S-1-5-21-101-202-303-4000");
        var security = PipeSecurityHelper.CreateRestrictedPipeSecurity(workSid);
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToArray();
        PipeAccessRights Granted(SecurityIdentifier sid) => rules
            .Where(r => r.AccessControlType == AccessControlType.Allow && r.IdentityReference.Equals(sid))
            .Aggregate((PipeAccessRights)0, (mask, rule) => mask | rule.PipeAccessRights);

        if (!Granted(host.User!).HasFlag(PipeAccessRights.CreateNewInstance))
            throw new InvalidOperationException("Service identity missing instance creation permission.");
        if (!Granted(workSid).HasFlag(PipeAccessRights.ReadWrite) ||
            Granted(workSid).HasFlag(PipeAccessRights.CreateNewInstance) ||
            Granted(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null))
                .HasFlag(PipeAccessRights.CreateNewInstance))
            throw new InvalidOperationException("Unexpected client or group access rights.");
    }

    public static void CheckOverlappingConnections() => RunAsync().GetAwaiter().GetResult();

    private static async Task RunAsync()
    {
        var name = "ClaudeZone.PipeTest." + Guid.NewGuid().ToString("N");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        var security = PipeSecurityHelper.CreateRestrictedPipeSecurity(null);
        await using var first = PipeSecurityHelper.CreatePolicyListener(name, security);
        await using var held = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(first.WaitForConnectionAsync(ct), held.ConnectAsync(ct));

        // Keep the first connection alive for the entire test. R6 fails at the next Create.
        async Task RoundTrip(PolicyOperation op)
        {
            await using var listener = PipeSecurityHelper.CreatePolicyListener(name, security);
            var waiting = listener.WaitForConnectionAsync(ct);
            var client = PolicyPipeClient.SendAsync(new PolicyPipeRequest(op), name, 5000, ct);
            await waiting;
            using var reader = new StreamReader(listener, Encoding.UTF8, false, leaveOpen: true);
            var line = await reader.ReadLineAsync(ct) ?? throw new EndOfStreamException();
            var request = JsonSerializer.Deserialize<PolicyPipeRequest>(line, PolicyPipeClient.JsonOpts)!;
            var response = new PolicyPipeResponse(true, request.Operation.ToString(), "test");
            var bytes = JsonSerializer.SerializeToUtf8Bytes(response, PolicyPipeClient.JsonOpts);
            await listener.WriteAsync(bytes, ct);
            await listener.WriteAsync(new byte[] { 10 }, ct);
            await listener.FlushAsync(ct);
            var result = await client;
            if (!result.Ok || result.Code != op.ToString() || !first.IsConnected)
                throw new InvalidOperationException("Pipe round trip failed.");
        }

        await RoundTrip(PolicyOperation.GetStatus);
        await RoundTrip(PolicyOperation.ProbeAdminRbac);
        await RoundTrip(PolicyOperation.GetStatus);
        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => RoundTrip(PolicyOperation.GetStatus)));
    }
}
