using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ClaudeZone.Core;

public sealed record ZoneRelease(string Repository, string Tag, string Notes, string? FileName, long Size, string? Digest)
{
    public string Page => $"https://github.com/{Repository}/releases/tag/{Tag}";
    public string Download => $"https://github.com/{Repository}/releases/download/{Tag}/{FileName}";
}

public static class GitHubUpdates
{
    public const string OfficialRepository = "binlin0120/ClaudeZone";
    public static string ResolveRepository(string? value) => string.IsNullOrWhiteSpace(value) ? OfficialRepository : value.Trim();
    public static bool ValidRepository(string value) => Regex.IsMatch(value,
        @"\A[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\z");
    private static Version Numeric(string tag, bool local)
    {
        var text = local ? tag.Split('-')[0] : tag;
        if (!Regex.IsMatch(text, @"\Av?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z") ||
            !Version.TryParse(text.TrimStart('v'), out var version)) throw new InvalidDataException("版本号无法识别。");
        return version;
    }
    public static ZoneRelease? Parse(string repo, string json, string current)
    {
        if (!ValidRepository(repo)) throw new InvalidDataException("请填写 GitHub 用户名/仓库名。");
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var tag = root.GetProperty("tag_name").GetString() ?? "";
        if (root.GetProperty("draft").GetBoolean() || root.GetProperty("prerelease").GetBoolean())
            throw new InvalidDataException("暂无正式版。");
        var version = Numeric(tag, false);
        var local = Numeric(current, true);
        if (version < local || version == local && !current.Contains('-')) return null;
        var notes = root.TryGetProperty("body", out var b) ? b.GetString()?.Trim() ?? "" : "";
        var result = new ZoneRelease(repo, tag, notes[..Math.Min(360,notes.Length)],null,0,null);
        foreach (var asset in root.GetProperty("assets").EnumerateArray())
        {
            var name = asset.GetProperty("name").GetString();
            if (name != $"ClaudeZone-Setup-{version}-win-x64.exe" || asset.GetProperty("state").GetString() != "uploaded") continue;
            var size = asset.GetProperty("size").GetInt64();
            if (size is <= 0 or > 1073741824 || !asset.TryGetProperty("digest",out var d) ||
                d.GetString() is not string digest || !Regex.IsMatch(digest,@"\Asha256:[a-fA-F0-9]{64}\z")) continue;
            var verified = result with { FileName = name, Size = size, Digest = digest[7..] };
            if (asset.GetProperty("browser_download_url").GetString() == verified.Download) return verified;
        }
        return result;
    }

    private static readonly HttpClient Client = new(new HttpClientHandler { AllowAutoRedirect = false })
    { Timeout = TimeSpan.FromSeconds(18), MaxResponseContentBufferSize = 2_000_000,
      DefaultRequestHeaders = { { "User-Agent", "ClaudeZone/" + BuildInfo.CandidateVersion } } };

    public static async Task<ZoneRelease?> CheckAsync(string repo, CancellationToken ct)
    {
        if (!ValidRepository(repo)) throw new InvalidDataException("请填写 GitHub 用户名/仓库名。");
        using var response = await Client.GetAsync($"https://api.github.com/repos/{repo}/releases/latest",ct);
        if (response.StatusCode == HttpStatusCode.NotFound) throw new InvalidDataException("找不到公开仓库或尚未发布正式版。");
        if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
        {
            if (repo == OfficialRepository) return await CheckPublishedManifestAsync(ct);
            throw new InvalidDataException("GitHub 暂时限制访问，请稍后再试。");
        }
        response.EnsureSuccessStatusCode();
        return Parse(repo, await response.Content.ReadAsStringAsync(ct), BuildInfo.CandidateVersion);
    }

    // Use the versioned release asset only when GitHub limits anonymous API requests.
    private static async Task<ZoneRelease?> CheckPublishedManifestAsync(CancellationToken ct)
    {
        const string prefix = "https://github.com/" + OfficialRepository + "/releases/";
        const string name = "ClaudeZone-update.json";
        using var latest = await Client.GetAsync(prefix + "latest/download/" + name, ct);
        var url = latest.Headers.Location?.OriginalString ?? "";
        if (latest.StatusCode != HttpStatusCode.Found || !url.StartsWith(prefix + "download/",StringComparison.Ordinal) ||
            !url.EndsWith("/" + name,StringComparison.Ordinal)) throw new InvalidDataException("GitHub 暂时限制访问，请稍后再试。");
        if (url.Length <= (prefix + "download/" + name + "/").Length) throw new InvalidDataException("更新地址缺少版本号。");
        var tag = url[(prefix + "download/").Length..^(name.Length + 1)];
        _ = Numeric(tag,false);
        using var link = await Client.GetAsync(url,HttpCompletionOption.ResponseHeadersRead,ct);
        using var manifest = await Client.GetAsync(AssetUri(link),ct);
        manifest.EnsureSuccessStatusCode();
        return ParsePublishedManifest(tag,await manifest.Content.ReadAsStringAsync(ct),BuildInfo.CandidateVersion);
    }

    internal static ZoneRelease? ParsePublishedManifest(string tag,string json,string current)
    {
        var release = Parse(OfficialRepository,json,current);
        if (release != null && (release.Tag != tag || release.FileName == null))
            throw new InvalidDataException("更新清单和发布版本不一致，请稍后重试。");
        return release;
    }

    private static Uri AssetUri(HttpResponseMessage redirect)
    {
        if (redirect.StatusCode != HttpStatusCode.Found || redirect.Headers.Location is not { IsAbsoluteUri:true, Scheme:"https", IsDefaultPort:true, UserInfo:"" } uri ||
            uri.Host is not ("release-assets.githubusercontent.com" or "objects.githubusercontent.com"))
            throw new InvalidDataException("无法确认安装包来源，请查看发布页。");
        return uri;
    }

    internal static async Task VerifyCopyAsync(Stream input, Stream output, long size, string digest, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920]; long count = 0;
        while (await input.ReadAsync(buffer,ct) is int length && length > 0)
        {
            if ((count += length) > size) throw new InvalidDataException("下载大小不符。");
            sha.AppendData(buffer,0,length);
            await output.WriteAsync(buffer.AsMemory(0,length),ct);
        }
        if (count != size || !Convert.ToHexString(sha.GetHashAndReset()).Equals(digest,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("安装包校验未通过，请重新下载。");
    }

    public static async Task<string> DownloadAsync(ZoneRelease release, string destination, CancellationToken token, IProgress<TransferStatus>? progress = null, DownloadControl? control = null)
    {
        var ct = token;
        using var redirect = await Client.GetAsync(release.Download,HttpCompletionOption.ResponseHeadersRead,ct);
        var uri=AssetUri(redirect);
        if (!string.Equals(Path.GetFileName(destination),release.FileName,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("文件名与发布清单不一致。");
        return await SegmentedDownload.FetchAsync(Client,uri,destination,release.Size,release.Digest!,progress,ct,control);
    }
}
