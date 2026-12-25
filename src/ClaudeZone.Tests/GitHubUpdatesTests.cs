using ClaudeZone.Core;

namespace ClaudeZone.Tests;

internal static class GitHubUpdatesTests
{
    private static void Check(bool value,string reason) { if(!value) throw new InvalidOperationException(reason); }
    public static void Run()
    {
        Check(GitHubUpdates.ValidRepository("claude-zone/desktop_app"),"repository");
        Check(!GitHubUpdates.ValidRepository("../bad"),"path traversal repository");
        Check(!GitHubUpdates.ValidRepository("owner/repo?token=secret"),"query in repository");
        const string sha="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var json="""{"tag_name":"v0.5.4","draft":false,"prerelease":false,"body":"Release notes","assets":[{"name":"ClaudeZone-Setup-0.5.4-win-x64.exe","state":"uploaded","size":12345,"digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","browser_download_url":"https://github.com/claude-zone/desktop_app/releases/download/v0.5.4/ClaudeZone-Setup-0.5.4-win-x64.exe"}]}""";
        var release=GitHubUpdates.Parse("claude-zone/desktop_app",json,"0.5.3-r7.5");
        Check(GitHubUpdates.ResolveRepository(" ")=="binlin0120/ClaudeZone" && GitHubUpdates.ResolveRepository(" user/fork ")=="user/fork","update source migration");
        var official=json.Replace("claude-zone/desktop_app",GitHubUpdates.OfficialRepository).Replace("0.5.4","0.1.2");
        Check(GitHubUpdates.ParsePublishedManifest("v0.1.2",official,"0.1.1")?.Digest==sha,"fallback update");
        Check(GitHubUpdates.ParsePublishedManifest("v0.1.2",official,"0.1.2")==null,"no self update");
        foreach(var bad in new[]{official.Replace("0.1.2","0.1.3"),official.Replace("sha256:","other:"),official.Replace("github.com/","bad.example/")})
        {
            try { GitHubUpdates.ParsePublishedManifest("v0.1.2",bad,"0.1.1");throw new InvalidOperationException("unbound manifest"); }
            catch(InvalidDataException) { }
        }
        Check(release is { FileName:"ClaudeZone-Setup-0.5.4-win-x64.exe", Size:12345, Digest:sha,Tag:"v0.5.4" },"release asset binding");
        Check(release!.Download=="https://github.com/claude-zone/desktop_app/releases/download/v0.5.4/ClaudeZone-Setup-0.5.4-win-x64.exe","release URL");
        Check(GitHubUpdates.Parse("claude-zone/desktop_app",json,"0.5.5-r7.5") is null,"older release");
        Check(GitHubUpdates.Parse("claude-zone/desktop_app",json,"0.5.4") is null,"stable version equal");
        Check(GitHubUpdates.Parse("claude-zone/desktop_app",json,"0.5.4-r7.5") != null,"stable replaces candidate");
        Check(GitHubUpdates.Parse("claude-zone/desktop_app",json.Replace("0.5.4","0.5.10"),"0.5.9") != null,"numeric version");
        Check(GitHubUpdates.Parse("claude-zone/desktop_app",json.Replace("github.com/","example.com/"),"0.5.3")?.FileName == null,"unexpected asset source");
        Check(GitHubUpdates.Parse("claude-zone/desktop_app",json.Replace("sha256:","unknown:"),"0.5.3")?.FileName == null,"unverified asset");
        try { GitHubUpdates.Parse("claude-zone/desktop_app",json.Replace("0.5.4","latest"),"0.5.3"); throw new InvalidOperationException("invalid tag accepted"); }
        catch(InvalidDataException) { }
        var content=System.Text.Encoding.UTF8.GetBytes("safe installer fixture");
        using var input=new MemoryStream(content); using var output=new MemoryStream();
        GitHubUpdates.VerifyCopyAsync(input,output,content.Length,Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(content)),default).GetAwaiter().GetResult();
        Check(input.Position==content.Length && output.ToArray().SequenceEqual(content),"download digest verify");
        using var truncated = new MemoryStream(content);
        try { GitHubUpdates.VerifyCopyAsync(truncated,Stream.Null,content.Length+1,sha,default).GetAwaiter().GetResult(); throw new InvalidOperationException("incomplete response"); }
        catch(InvalidDataException) { }
        using var cancelled = new MemoryStream(content);
        try { GitHubUpdates.VerifyCopyAsync(cancelled,Stream.Null,content.Length,sha,new CancellationToken(true)).GetAwaiter().GetResult(); throw new InvalidOperationException("ignored cancellation"); }
        catch(OperationCanceledException) { }
        using var invalid=new MemoryStream(content); using var rejected=new MemoryStream();
        try { GitHubUpdates.VerifyCopyAsync(invalid,rejected,content.Length,sha,default).GetAwaiter().GetResult(); throw new InvalidOperationException("bad digest accepted"); }
        catch(InvalidDataException) { }
    }
}
