using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Xml;
using System.Xml.Linq;

namespace ClaudeZone.Core.Apps;

public static class DesktopInstaller
{
    private static readonly Uri Latest = new("https://claude.ai/api/desktop/win32/x64/msix/latest/redirect");

    internal static bool IsRelease(Uri? uri) => uri is { IsAbsoluteUri: true, Scheme: "https", IsDefaultPort: true,
        Host: "downloads.claude.ai", UserInfo: "", Fragment: "" } &&
        uri.AbsolutePath.StartsWith("/releases/win32/x64/", StringComparison.Ordinal) &&
        uri.AbsolutePath.EndsWith(".msix", StringComparison.OrdinalIgnoreCase);

    internal static HttpClientHandler Handler(ushort port)
    {
        if (port == 0) throw new ArgumentOutOfRangeException(nameof(port));
        return new() { Proxy = new WebProxy("127.0.0.1", port), UseProxy = true, AllowAutoRedirect = false, UseCookies = false };
    }

    public static async Task<string> PrepareAsync(ushort port, string directory, IProgress<TransferStatus> progress, CancellationToken token)
    {
        using var client = new HttpClient(Handler(port)) { Timeout = TimeSpan.FromSeconds(45) };
        using var reply = await client.GetAsync(Latest, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        var uri = reply.Headers.Location;
        if ((int)reply.StatusCode is not (301 or 302 or 303 or 307 or 308) || !IsRelease(uri))
            throw new InvalidDataException("官网未提供可核实的 Windows 完整包，请稍后再试。");
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.Range = new(0, 0);
        using var probe = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        var size = probe.StatusCode switch
        {
            HttpStatusCode.PartialContent when probe.Content.Headers.ContentRange is { Unit: "bytes", From: 0, To: 0 } range => range.Length,
            HttpStatusCode.OK => probe.Content.Headers.ContentLength,
            _ => null
        };
        if (size is null or <= 0 or > 1073741824) throw new InvalidDataException("无法确认官网安装包大小，请稍后再试。");
        probe.Dispose();
        var path = Path.Combine(directory, "Claude.msix");
        if (File.Exists(path))
        {
            if (new FileInfo(path).Length == size && File.Exists(path + ".source") &&
                File.ReadAllText(path + ".source") == uri!.AbsolutePath)
            {
                progress.Report(new(size.Value, size.Value, 0, 0, Checking: true));
                try { Verify(path); return path; }
                catch (InvalidDataException) { /* Replace only our invalid cached package. */ }
            }
            File.Delete(path);
        }
        await SegmentedDownload.FetchDesktopAsync(client, uri!, path, size.Value, progress, token).ConfigureAwait(false);
        File.WriteAllText(path + ".source", uri!.AbsolutePath);
        return path;
    }

    // Windows validates the signed package, including the manifest. Match the publisher-derived
    // family against the same per-user identity used when activating the direct edition.
    public static Version Verify(string path)
    {
        using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!Trusted(path)) throw new InvalidDataException("Windows 无法确认安装包签名，已停止安装。");
        using var zip = new ZipArchive(file, ZipArchiveMode.Read);
        if (zip.GetEntry("AppxManifest.xml") is not { Length: > 0 and <= 4194304 } manifest)
            throw new InvalidDataException("找不到有效的安装清单。");
        using var content = manifest.Open();
        using var reader = XmlReader.Create(content, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, MaxCharactersInDocument = 4194304 });
        var root = XElement.Load(reader);
        var id = root.Element(root.Name.Namespace + "Identity");
        if ((string?)id?.Attribute("Name") != "Claude" || (string?)id.Attribute("ProcessorArchitecture") != "x64" ||
            !OfficialPublisher((string?)id.Attribute("Publisher")) || !Version.TryParse((string?)id.Attribute("Version"), out var version))
            throw new InvalidDataException("安装包与 Claude 官网版不符，已停止安装。");
        return version;
    }

    internal static bool OfficialPublisher(string? publisher)
    {
        if (string.IsNullOrEmpty(publisher)) return false;
        var bytes = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.Unicode.GetBytes(publisher));
        const string alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
        var value = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bytes);
        Span<char> suffix = stackalloc char[13];
        for (int i = 0; i < suffix.Length; i++, value <<= 5) suffix[i] = alphabet[(int)(value >> 59)];
        return "Claude_" + suffix.ToString() == DesktopPackage.DirectFamily;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile { public uint Size; public IntPtr Path, Handle, Subject; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr Policy, Sip;
        public uint UiChoice, Revocation, Choice;
        public IntPtr File;
        public uint Action;
        public IntPtr State, Url;
        public uint Flags, Context;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

    internal static unsafe bool Trusted(string path)
    {
        var action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        fixed (char* name = path)
        {
            var file = new TrustFile { Size = (uint)sizeof(TrustFile), Path = (IntPtr)name };
            // WTD_UI_NONE, WTD_CHOICE_FILE, WTD_CACHE_ONLY_URL_RETRIEVAL: no outbound verification calls.
            var data = new TrustData { Size = (uint)sizeof(TrustData), UiChoice = 2, Choice = 1, File = (IntPtr)(&file), Flags = 0x1000 };
            return WinVerifyTrust(new IntPtr(-1), ref action, ref data) == 0;
        }
    }
}
