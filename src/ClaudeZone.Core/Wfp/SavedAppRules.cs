using System.Security.Cryptography;
using System.Text.Json;
using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Security;

namespace ClaudeZone.Core.Wfp;

internal sealed record SavedAppRule(AppRule Rule, string? Identity);

// The picker list is user-editable and is never an authorization source. Keep preferences
// separate from the signed lifecycle journal so reconnects cannot invalidate its binding.
internal sealed class SavedAppRules(string directory, WorkspaceManifest workspace)
{
    private sealed record Document(int Schema, string Workspace, string Main, string Work, DateTimeOffset Created, SavedAppRule[] Items);
    internal static string FilePath(string directory,string id) =>
        Path.Combine(directory, $"applications-{WorkspaceManifestStore.ValidateId(id)}.dpapi");
    private readonly string _path = FilePath(directory,workspace.WorkspaceId);
    private Document Bind(SavedAppRule[] items) => new(1,workspace.WorkspaceId,workspace.MainSid,workspace.WorkSid,workspace.CreatedUtc,items);

    internal SavedAppRule[] Read()
    {
        byte[] bytes;
        try
        {
            using var stream = File.OpenRead(_path);
            if (stream.Length is <= 0 or > 524288) throw new InvalidDataException();
            bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
        }
        catch (FileNotFoundException) { return []; }
        var doc = JsonSerializer.Deserialize<Document>(DpapiSecretStore.UnprotectBytes(bytes));
        if (doc?.Items == null || doc != Bind(doc.Items)) throw new InvalidDataException("应用规则与工作区不匹配。");
        Validate(doc.Items);
        return doc.Items;
    }

    private static void Validate(SavedAppRule[] items)
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (items.Length > 32) throw new InvalidDataException();
        foreach (var item in items)
        {
            if (item?.Rule is not { Image: { Length: > 6 and < 512 } path } rule || !paths.Add(path) ||
                !Path.IsPathFullyQualified(path) || !path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) ||
                !Enum.IsDefined(rule.Mode) || rule.Mode == AppMode.Zone ||
                (rule.Mode.AllowsDirect() ? item.Identity?.Length != 64 : item.Identity != null)) throw new InvalidDataException();
        }
    }

    // Stage first. A failed WFP transaction leaves the old preferences intact.
    internal void Change(SavedAppRule entry, Action apply)
    {
        var items = Read().Where(x=>!x.Rule.Image.Equals(entry.Rule.Image,StringComparison.OrdinalIgnoreCase)).ToList();
        if (entry.Rule.Mode != AppMode.Zone) items.Add(entry);
        if (items.Count > 32) throw new InvalidOperationException("最多保存 32 条应用规则。");
        var next = items.ToArray();
        Validate(next);
        var tmp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var file = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(DpapiSecretStore.ProtectBytes(JsonSerializer.SerializeToUtf8Bytes(Bind(next))));
                file.Flush(true);
            }
            apply();
            File.Move(tmp,_path,true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }
}

// Validate potentially slow signatures outside the route lock. Hold the verified image
// until the dynamic filter takes ownership, or dispose it on cancellation/failure.
internal sealed class PreparedRule : IDisposable
{
    internal SavedAppRule Entry { get; }
    private AppImageLease? _lease;
    internal PreparedRule(AppRule rule, string? expected = null)
    {
        if (rule.Mode != AppMode.Zone && !WfpPolicyEngine.LocalImage(rule.Image)) throw new InvalidDataException();
        if (rule.Mode.AllowsDirect()) _lease = AppImageLease.Open(rule.Image,rule.Mode);
        if (expected != null && _lease?.Identity != expected)
        {
            Dispose();
            throw new InvalidDataException("应用身份已变更。");
        }
        Entry = new(rule,_lease?.Identity);
    }
    internal AppImageLease TakeLease() => Interlocked.Exchange(ref _lease,null) ?? throw new InvalidOperationException();
    public void Dispose() => Interlocked.Exchange(ref _lease,null)?.Dispose();
}

internal sealed class RuleRestore : IDisposable
{
    internal List<PreparedRule> Ready { get; } = [];
    internal List<AppRule> Skipped { get; } = [];
    internal void Prepare(IEnumerable<SavedAppRule> items, CancellationToken token)
    {
        foreach (var item in items)
        {
            token.ThrowIfCancellationRequested();
            try { Ready.Add(new PreparedRule(item.Rule,item.Identity)); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or
                CryptographicException or System.ComponentModel.Win32Exception or ArgumentException)
            {
                // A missing or changed image never receives permission. A block on an
                // existing file cannot silently become a proxy grant.
                if (item.Rule.Mode == AppMode.Block && File.Exists(item.Rule.Image)) throw;
                Skipped.Add(item.Rule);
            }
        }
    }
    public void Dispose() { foreach (var rule in Ready) rule.Dispose(); }
}
