using System.Net;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace ClaudeZone.Core;

public static class LanguageDiscovery
{
    public static async Task<LanguageSource?> FindAsync(HttpClient client, string language, int build, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64) return null;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(12));
        var ct = budget.Token;
        try
        {
            var urls = await Task.Run(() => ApplicableUrls(ct),ct).WaitAsync(ct).ConfigureAwait(false);
            foreach (var url in urls.Where(u => Matches(u,language)).Distinct().Take(4))
            {
                try
                {
                    using var head = new HttpRequestMessage(HttpMethod.Head,url);
                    using var reply = await client.SendAsync(head,HttpCompletionOption.ResponseHeadersRead,ct).ConfigureAwait(false);
                    var spec = FromMetadata(reply,url,language,build);
                    if (spec != null) return spec;
                }
                catch (HttpRequestException) { }
            }
        }
        catch (Exception e) when (e is COMException or OperationCanceledException or InvalidCastException or UnauthorizedAccessException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException) { }
        token.ThrowIfCancellationRequested();
        return null;
    }

    // Only Windows Update determines applicability. Search metadata, never submit a download job here.
    private static List<string> ApplicableUrls(CancellationToken ct)
    {
        var urls = new List<string>();
        var type = Type.GetTypeFromProgID("Microsoft.Update.Session");
        if (type == null) return urls;
        dynamic session = Activator.CreateInstance(type)!;
        dynamic searcher = session.CreateUpdateSearcher();
        searcher.Online = true;
        searcher.CanAutomaticallyUpgradeService = false;
        dynamic result = searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'");
        void Visit(dynamic updates, int depth)
        {
            if (depth>3 || updates==null) return;
            foreach (dynamic update in updates!)
            {
                ct.ThrowIfCancellationRequested();
                foreach (dynamic content in update.DownloadContents)
                    if (!content.IsDeltaCompressedContent) urls.Add((string)content.DownloadUrl);
                Visit(update.BundledUpdates,depth+1);
            }
        }
        Visit(result.Updates,0);
        return urls;
    }

    internal static bool Matches(string url,string language)
    {
        if (!LanguageSource.Trusted(url,out var uri)) return false;
        var name = Uri.UnescapeDataString(uri!.Segments.Last());
        return Regex.IsMatch(name,@"^Microsoft-Windows-Client-LanguagePack-Package[~_-]+(?:31bf3856ad364e35~)?(?:amd64|x64)[~_-]+" +
            Regex.Escape(language)+@"(?:[~_.-][0-9a-f._~-]*)?\.cab$",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    }

    internal static LanguageSource? FromMetadata(HttpResponseMessage reply,string url,string language,int build)
    {
        if (reply.StatusCode!=HttpStatusCode.OK || !Matches(url,language) || reply.Content.Headers.ContentLength is not long size) return null;
        foreach (var field in new[]{"Repr-Digest","Content-Digest","Digest"})
        {
            if (!reply.Headers.TryGetValues(field,out var values) && !reply.Content.Headers.TryGetValues(field,out values)) continue;
            foreach (var item in values.SelectMany(x=>x.Split(',')))
            {
                var pair = item.Trim().Split('=',2);
                if (pair.Length!=2 || !pair[0].Equals("sha-256",StringComparison.OrdinalIgnoreCase)) continue;
                var hash = new byte[32];
                if (!Convert.TryFromBase64String(pair[1].Trim().Trim(':'),hash,out var n) || n!=32) continue;
                var source = new LanguageSource(language,build,url,size,Convert.ToHexString(hash));
                if (source.Valid(language,build)) return source;
            }
        }
        return null;
    }
}
