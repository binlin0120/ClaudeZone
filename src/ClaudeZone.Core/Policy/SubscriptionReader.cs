using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ClaudeZone.Core.Policy;

public static class SubscriptionReader
{
    public const int Limit = 8 * 1024 * 1024;
    private static string NormalizeAddress(string source)
    {
        var text = source.Trim();
        if (text.Length > 16384 || text.IndexOfAny(['\r','\n',' ','\t']) >= 0) return text;
        static string Unescape(string value) => value.Replace(@"\&", "&").Replace("&amp;", "&");
        if (text.StartsWith('[') && text.EndsWith(')') && text.IndexOf("](", StringComparison.Ordinal) is > 1 and var split)
        {
            var target = Unescape(text[(split+2)..^1]);
            // Never follow a hidden Markdown destination that differs from the displayed URL.
            if (Unescape(text[1..split]) == target) return target;
        }
        return Unescape(text);
    }

    public static bool IsSubscription(string text)
    {
        var address = NormalizeAddress(text);
        return address.IndexOfAny(['\r','\n',' ','\t']) < 0 && Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
            uri.Scheme == "https" && uri.UserInfo.Length == 0 && (uri.Query.Length > 0 || uri.AbsolutePath != "/");
    }

    public static async Task<string> ReadAsync(Stream input, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16384];
        while (true)
        {
            var n = await input.ReadAsync(chunk, ct);
            if (n == 0) break;
            if (buffer.Length + n > Limit) throw new InvalidDataException("文件超过 8 MB，请分批导入。");
            buffer.Write(chunk, 0, n);
        }
        return new UTF8Encoding(false, true).GetString(buffer.GetBuffer(), 0, (int)buffer.Length).TrimStart('\uFEFF');
    }

    // Validate the address actually dialled, not a separate DNS lookup. No cookies or Windows credentials.
    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var endpoint = context.DnsEndPoint;
        foreach (var ip in await Dns.GetHostAddressesAsync(endpoint.Host, AddressFamily.InterNetwork, ct))
        {
            if (!IsolationPolicy.IsPublicIPv4(ip)) continue;
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(ip, endpoint.Port), ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException) { socket.Dispose(); }
            catch { socket.Dispose(); throw; }
        }
        throw new IOException("没有可用的公网地址。");
    }

    public static async Task<string> FetchAsync(string address, CancellationToken ct, HttpMessageHandler? testHandler = null)
    {
        if (!Uri.TryCreate(NormalizeAddress(address), UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.UserInfo.Length > 0 ||
            uri.IsLoopback || uri.Port == 0 || (IPAddress.TryParse(uri.Host, out var ip) && !IsolationPolicy.IsPublicIPv4(ip)))
            throw new InvalidDataException("请填写服务商提供的 HTTPS 订阅链接。");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        using var client = new HttpClient(testHandler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = false, ConnectCallback = ConnectAsync,
            AutomaticDecompression = DecompressionMethods.All, ConnectTimeout = TimeSpan.FromSeconds(10)
        });
        client.DefaultRequestHeaders.UserAgent.ParseAdd("clash-verge/v2.5.10");
        for (int n = 0; n < 4; n++)
        {
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                if (response.Headers.Location is not { } location || !Uri.TryCreate(uri, location, out var next) ||
                    next.Scheme != "https" || next.UserInfo.Length != 0 || next.IdnHost != uri.IdnHost || next.Port != uri.Port)
                    throw new InvalidDataException("订阅跳转到了其他地址。请复制服务商提供的最终 HTTPS 地址。");
                uri = next;
                continue;
            }
            if (!response.IsSuccessStatusCode) throw new InvalidDataException((int)response.StatusCode switch
            {
                401 or 403 or 410 => "订阅被拒绝或已过期，请更新链接。",
                429 => "读取太频繁，请稍后再试。",
                _ => $"订阅服务返回 {(int)response.StatusCode}，请检查链接。"
            });
            if (response.Content.Headers.ContentLength > Limit) throw new InvalidDataException("订阅超过 8 MB，请分批导入。");
            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            var text = await ReadAsync(stream, timeout.Token);
            if (text.TrimStart().StartsWith('<')) throw new InvalidDataException("收到的是网页，请复制订阅链接，而不是登录页地址。");
            return text;
        }
        throw new InvalidDataException("订阅跳转次数过多，请更换链接。");
    }
}
