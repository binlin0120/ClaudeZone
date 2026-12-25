using Microsoft.Win32;
using System.Security.Principal;

namespace ClaudeZone.Core.Apps;

// Only the service may set the bound account's Claude-specific proxy. No OS-wide proxy changes.
internal static class DesktopProxy
{
    private const string Policy = @"SOFTWARE\Policies\Claude";
    private const string Owner = @"SOFTWARE\Policies\ClaudeZone";
    private const string Marker = "DesktopProxy";
    private const string Proxy = "egressProxyUrl";
    private const string Pac = "egressProxyPacUrl";

    internal static bool Managed(string? value, string? marker) => value == marker &&
        value?.StartsWith("http://127.0.0.1:", StringComparison.Ordinal) == true &&
        ushort.TryParse(value.AsSpan(17), out var port) && port > 0 && value == $"http://127.0.0.1:{port}";

    internal static bool Configure(RegistryKey root, ushort port)
    {
        if (port == 0) return false;
        using var existing = root.OpenSubKey(Policy);
        using var previous = root.OpenSubKey(Owner);
        var target = $"http://127.0.0.1:{port}";
        if (existing?.GetValue(Pac) != null || (existing?.GetValue(Proxy) is { } prior &&
            !Managed(prior as string, previous?.GetValue(Marker) as string))) return false;
        using var key = root.CreateSubKey(Policy);
        using var owner = root.CreateSubKey(Owner);
        var applied = false;
        try
        {
            owner.SetValue(Marker, target, RegistryValueKind.String);
            key.SetValue(Proxy, target, RegistryValueKind.String);
            applied = Equals(key.GetValue(Proxy), target) && key.GetValue(Pac) == null;
            return applied;
        }
        finally
        {
            if (!applied && Equals(owner.GetValue(Marker), target)) Restore(root);
        }
    }

    internal static void Restore(RegistryKey root)
    {
        using var owner = root.OpenSubKey(Owner, true);
        if (owner?.GetValue(Marker) is not string marker) return;
        using var key = root.OpenSubKey(Policy, true);
        if (Managed(key?.GetValue(Proxy) as string, marker)) key!.DeleteValue(Proxy, false);
        owner.DeleteValue(Marker, false);
    }

    internal static bool Apply(string sid, ushort port)
    {
        try
        {
            using var machine = Registry.LocalMachine.OpenSubKey(Policy);
            if (machine is { ValueCount: > 0 } || machine is { SubKeyCount: > 0 }) return false;
            using var user = Registry.Users.OpenSubKey(new SecurityIdentifier(sid).Value, true);
            return user != null && Configure(user, port);
        }
        catch (SystemException) { return false; }
    }

    internal static void Release(string sid)
    {
        try
        {
            using var user = Registry.Users.OpenSubKey(new SecurityIdentifier(sid).Value, true);
            if (user != null) Restore(user);
        }
        catch (SystemException) { /* A signed-out user's hive may already be unloaded. */ }
    }
}
