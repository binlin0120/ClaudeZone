using ClaudeZone.Core.Accounts;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Security;

namespace ClaudeZone.Tests;

// Deliberately no filesystem, Windows ACLs, or DPAPI. Real signing is tested separately.
internal sealed class MemoryJournal(string root) : IWorkspaceJournal
{
    private readonly Dictionary<string, WorkspaceManifest> rows = new(StringComparer.OrdinalIgnoreCase);
    public string GetManifestPath(string id) => Path.Combine(root, $"workspace-{WorkspaceManifestStore.ValidateId(id)}.json");
    public WorkspaceManifest ReserveNewWorkspace(WorkspaceManifest manifest)
    {
        if (!rows.TryAdd(GetManifestPath(manifest.WorkspaceId), manifest)) throw new InvalidOperationException("duplicate");
        return manifest;
    }
    public WorkspaceManifest UpdateExistingSigned(WorkspaceManifest updated)
    {
        var key = GetManifestPath(updated.WorkspaceId);
        if (!rows.ContainsKey(key)) throw new InvalidOperationException("missing");
        return rows[key] = updated;
    }
    public bool DeleteManifest(string id) => rows.Remove(GetManifestPath(id));
    public WorkspaceManifest LoadAndVerify(string path) => rows[path];
    public IReadOnlyList<WorkspaceManifest> ListVerifiedManifests() => rows.Values.ToArray();
}

internal static class R74Tests
{
    private static void Check(bool condition, string name)
    {
        if (!condition) throw new InvalidOperationException(name);
    }
    public static void CloseRetry()
    {
        int calls = 0;
        using var engine = new Core.Wfp.WfpPolicyEngine((IntPtr)42, handle => {
            Check(handle == (IntPtr)42, "wrong handle");
            if (++calls == 1) throw new IOException("close failed");
        });
        try { engine.RevokeDynamicGrants(); throw new InvalidOperationException("ignored close error"); }
        catch (IOException) { }
        Check(engine.HasActiveDynamicSession, "lost handle");
        engine.RevokeDynamicGrants();
        engine.RevokeDynamicGrants();
        Check(!engine.HasActiveDynamicSession && calls == 2, "duplicate close");
    }

    public static void ExplicitTargets()
    {
        var admin = new PipeCallerIdentity(1, "test", 2, true);
        var bound = new PipeServerAuthContext("test", 2, "ws-a");
        var empty = new PipeServerAuthContext(null, null, null);
        foreach (var op in Enum.GetValues<PolicyOperation>())
        {
            int calls = 0;
            PolicyPipeResponse Dispatch(string id) => PolicyRbacAuthorizer.DispatchAsync(admin, new PolicyPipeRequest(op, id), bound,
                accepted => {
                    calls++;
                    Check(accepted.WorkspaceId == "ws-a", "wrong target");
                    return Task.FromResult((new PolicyPipeResponse(true,"OK","fixture"), false));
                }).GetAwaiter().GetResult().Response;
            Check(!Dispatch("ws-b").Ok && calls == 0, "misdirected operation executed");
            Check(Dispatch("ws-a").Ok && calls == (op == PolicyOperation.ProbeAdminRbac ? 0 : 1), "dispatch count");
            foreach (var id in new[] {"ws-b", "", " ", "ws-a "})
                Check(!PolicyRbacAuthorizer.Authorize(admin, new PolicyPipeRequest(op, id), bound).Allowed, op.ToString());
            Check(!PolicyRbacAuthorizer.Authorize(admin, new PolicyPipeRequest(op, "ws-a"), empty).Allowed, "unbound");
            Check(PolicyRbacAuthorizer.Authorize(admin, new PolicyPipeRequest(op, "WS-A"), bound).Allowed, "matched");
        }
        Check(PolicyRbacAuthorizer.Authorize(admin, PolicyOperation.TripKillSwitch, bound).Allowed, "current service trip");
        Check(!PolicyRbacAuthorizer.Authorize(admin with { IsElevatedAdmin = false },
            new PolicyPipeRequest(PolicyOperation.StopManagedRoute,"ws-a"), bound).Allowed, "standard user");
    }

    public static void RuntimeMatrix()
    {
        var root = Directory.CreateTempSubdirectory("cz74-runtime-").FullName;
        var sdk = System.Environment.GetEnvironmentVariable("DOTNET_ROOT") ?? throw new InvalidOperationException("DOTNET_ROOT");
        try
        {
            string[] files = ["dotnet.exe", "shared/Microsoft.NETCore.App/10.0.15/coreclr.dll",
                "host/fxr/10.0.15/hostfxr.dll", "shared/Microsoft.NETCore.App/10.0.15/System.Private.CoreLib.dll",
                "shared/Microsoft.WindowsDesktop.App/10.0.15/PresentationFramework.dll",
                "shared/Microsoft.WindowsDesktop.App/10.0.15/Microsoft.WindowsDesktop.App.deps.json"];
            bool Accepts() => DesktopRuntime.Select([("fixture",root)]) is not null;
            foreach (var item in files)
            {
                var file = Path.Combine(root,item);
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                File.Copy(Path.Combine(sdk,item),file);
            }
            Check(Accepts(), "positive x64 fixture");
            foreach (var item in files)
            {
                var file = Path.Combine(root,item);
                File.Move(file,file+".hold");
                Check(!Accepts(), "missing "+item);
                File.Move(file+".hold",file);
                Check(Accepts(), "restore "+item);
            }
            foreach (var item in files.Take(3))
            {
                var file = Path.Combine(root,item);
                // Change only the PE COFF Machine field in a disposable, never-executed fixture.
                var bytes = File.ReadAllBytes(file);
                var offset = BitConverter.ToInt32(bytes,0x3c)+4;
                bytes[offset]=0x4c; bytes[offset+1]=1;
                File.WriteAllBytes(file,bytes);
                Check(!Accepts(), "non-x64 "+item);
                File.Copy(Path.Combine(sdk,item),file,true);
                Check(Accepts(), "restore arch");
            }
            var desktop = Path.Combine(root,"shared/Microsoft.WindowsDesktop.App/10.0.15");
            foreach (var version in new[] {"8.0.15", "10.0.16"})
            {
                var other=Path.Combine(Path.GetDirectoryName(desktop)!,version);
                Directory.Move(desktop,other);
                Check(!Accepts(), "version "+version);
                Directory.Move(other,desktop);
                Check(Accepts(), "restore version");
            }
            var second = Path.Combine(root,"second");
            var moved=Path.Combine(second,"shared/Microsoft.WindowsDesktop.App/10.0.15");
            Directory.CreateDirectory(Path.GetDirectoryName(moved)!);
            Directory.Move(desktop,moved);
            Check(DesktopRuntime.Select([("first",root),("second",second)]) is null, "mixed roots");
            Directory.Move(moved,desktop);
            Check(Accepts(), "restore root");
        }
        finally { Directory.Delete(root,true); }
    }
}
