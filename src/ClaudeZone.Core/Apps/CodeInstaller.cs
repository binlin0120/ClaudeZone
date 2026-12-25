using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace ClaudeZone.Core.Apps;

public static class CodeInstaller
{
    private const string Root = "https://downloads.claude.ai/claude-code-releases/";
    public static string LocalPath => Path.Combine(System.Environment.GetFolderPath(
        System.Environment.SpecialFolder.LocalApplicationData), ProductConstants.InternalId, "Code", "claude.exe");

    internal static (Uri Uri, long Size, string Digest) Parse(string version, string json)
    {
        if (!Version.TryParse(version, out var v) || v.ToString() != version || v.Build < 0 || v.Revision >= 0)
            throw new InvalidDataException("官网返回的 Claude Code 版本无效。");
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var win = root.GetProperty("platforms").GetProperty("win32-x64");
        if (root.GetProperty("version").GetString() != version || win.GetProperty("binary").GetString() != "claude.exe" ||
            win.GetProperty("size").GetInt64() is not (> 0 and <= 1073741824) ||
            win.GetProperty("checksum").GetString() is not { Length: 64 } digest || !digest.All(Uri.IsHexDigit))
            throw new InvalidDataException("官网 Windows 版本或校验信息不符。");
        return (new Uri($"{Root}{version}/win32-x64/claude.exe"), win.GetProperty("size").GetInt64(), digest);
    }

    public static void Verify(string path)
    {
        using var locked = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!DesktopInstaller.Trusted(path)) throw new InvalidDataException("无法验证 Claude Code 的 Windows 签名。");
#pragma warning disable SYSLIB0057 // Authenticode extraction from a signed PE.
        using var signer = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
        if (!DesktopInstaller.OfficialPublisher(signer.Subject)) throw new InvalidDataException("Claude Code 发布者不符。");
    }

    public static async Task DownloadAsync(ushort port, IProgress<TransferStatus> progress, CancellationToken token)
    {
        using var client = new HttpClient(DesktopInstaller.Handler(port)) { Timeout = TimeSpan.FromSeconds(60), MaxResponseContentBufferSize = 1048576 };
        var version = (await client.GetStringAsync(Root + "latest", token).ConfigureAwait(false)).Trim();
        if (!Version.TryParse(version, out var number) || number.ToString() != version) throw new InvalidDataException("无法确认官网版本。");
        var release = Parse(version, await client.GetStringAsync(Root + version + "/manifest.json", token).ConfigureAwait(false));
        var path = LocalPath;
        var pending = Path.Combine(Path.GetDirectoryName(path)!, Guid.NewGuid().ToString("N") + ".exe");
        try
        {
            await SegmentedDownload.FetchAsync(client, release.Uri, pending, release.Size, release.Digest, progress, token).ConfigureAwait(false);
            Verify(pending);
            token.ThrowIfCancellationRequested();
            File.Move(pending, path);
        }
        finally { if (File.Exists(pending)) File.Delete(pending); }
    }
}
