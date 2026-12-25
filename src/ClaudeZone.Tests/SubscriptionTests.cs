using System.Net;
using System.Text;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.Tests;

internal sealed class SubscriptionTests : HttpMessageHandler
{
    private int _calls;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        _calls++;
        if (request.RequestUri!.Host != "provider.example" || !request.Headers.UserAgent.ToString().Contains("clash-verge")) throw new Exception("provider request");
        if (request.RequestUri.AbsolutePath == "/sabusuku" && request.RequestUri.Query == "?token=sample")
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Yaml) });
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Redirect) { Headers = { Location = new Uri("https://other.example/") } });
    }
    private const string Yaml = """
        proxies:
          - {name: First, server: one.example, type: http, port: 8443, tls: true, username: test, password: 'a:b'}
          - name: Tokyo
            server: two.example
            port: 443
            type: vless
            uuid: 00000000-0000-4000-a000-000000000001
            tls: true
            network: ws
            ws-opts: {path: /path, headers: {Host: ws.example}}
            dialer-proxy: First
          - {name: bad, type: socks5, server: 127.0.0.1, port: 80}
          - {name: three, type: http, server: three.example, port: 8000, dialer-proxy: Tokyo}
        """;
    internal static async Task Run()
    {
        static void Check(bool ok, string step) { if (!ok) throw new Exception(step); }
        const string url = "https://provider.example/sabusuku?token=sample";
        Check(SubscriptionReader.IsSubscription(url) && !SubscriptionReader.IsSubscription("https://proxy.example:443#JP"), "url detection");
        var pasted = $"[{url}&s=test]({url}\\&s=test)";
        Check(SubscriptionReader.IsSubscription(pasted) && !SubscriptionReader.IsSubscription($"[{url}](https://other.example/sub)"), "visible subscription destination");
        var plain = NodeUriParser.ParseBatch("HTTP/HTTPS：exit.example:3128:user:p:a#ss").ParsedEndpoints.Single();
        Check(plain.Protocol == ProxyProtocol.Http && plain.Username == "user" && plain.Password == "p:a#ss" && !plain.RedactedSummary().Contains("p:a"), "four part proxy");
        const string key = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const string vless = "vless://00000000-0000-4000-a000-000000000001@node.example:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=site.example&fp=chrome&pbk=" + key + "&sid=0001#front";
        var shared = NodeUriParser.ParseBatch(vless).ParsedEndpoints.Single();
        Check(shared.Password!.Contains("\"shortId\":\"0001\"") && !shared.RedactedSummary().Contains(key), "preserve leading zeroes, hide options");
        foreach (var bad in new[]{vless.Replace("0001#", "00b#"),vless.Replace(key,"abc"),vless.Replace("type=tcp","type=grpc"),vless.Replace("security=reality","security=none")})
            Check(NodeUriParser.ParseBatch(bad).ParsedEndpoints.Length == 0, "reject incomplete or unsupported reality");
        const string chain = """
            proxies:
              - {name: front, type: vless, server: node.example, port: 443, uuid: 00000000-0000-4000-a000-000000000001, tls: true, servername: site.example, flow: xtls-rprx-vision, reality-opts: {public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: '0001'}}
              - {name: Exit, type: http, server: exit.example, port: 3128, dialer-proxy: front}
            """;
        var linked = NodeUriParser.ParseBatch(chain);
        Check(linked.Upstream[1] == shared, "VLESS and Clash front must match");
        var firstLine = chain.Split('\n')[1];
        Check(NodeUriParser.ParseBatch(chain+"\n"+firstLine).Upstream.Count == 1, "exact duplicates must not break a chain");
        Check(NodeUriParser.ParseBatch(chain+"\n"+firstLine.Replace("node.example","other.example")).ParsedEndpoints.All(n=>n.Name!="Exit"), "ambiguous front");
        Check(NodeUriParser.ParseBatch(chain.Replace("dialer-proxy: front","dialer-proxy: [front]")).ParsedEndpoints.Length == 1, "malformed references never become direct routes");
        var json = NodeUriParser.ParseBatch("""{"outbounds":[{"type":"vless","tag":"front","server":"node.example","server_port":443,"uuid":"00000000-0000-4000-a000-000000000001","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"site.example","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"0001"}}},{"type":"http","tag":"exit","server":"exit.example","server_port":3128,"detour":"front"}]}""");
        Check(json.Upstream[1] == shared, "sing-box detour and reality");
        var handler = new SubscriptionTests();
        var yaml = await SubscriptionReader.FetchAsync(url,default,handler);
        var parsed = NodeUriParser.ParseBatch(yaml);
        Check(handler._calls==1 && parsed.ParsedEndpoints.Length==2 && parsed.RejectedLines.Length==2,"mixed YAML");
        Check(parsed.Upstream[1].Protocol==ProxyProtocol.Https && parsed.Upstream[1].Password=="a:b" && parsed.ParsedEndpoints[1].Password!.Contains("ws.example"),"chain");
        foreach (var invalid in new[]{"https://127.0.0.1/path", "http://provider.example/", "https://provider.example/other"})
        {
            try { await SubscriptionReader.FetchAsync(invalid,default,new SubscriptionTests());throw new Exception("unsafe address"); }
            catch(InvalidDataException) { }
        }
        string Encode(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+','-').Replace('/','_');
        var vm = Encode("""{"v":"2","ps":"test","add":"vm.example","port":"443","net":"ws","tls":"tls","id":"00000000-0000-4000-a000-000000000001"}""");
        var ss = Encode("aes-256-gcm:sample");
        var body = Encode($"ss://{ss}@ss.example:1200#ss\nvmess://{vm}\ntrojan://sample@t.example:443?sni=t.example#trojan\nsocks5://user:sample@p.example:1080#p\nhy2://sample@h.example:443\n{url}");
        parsed=NodeUriParser.ParseBatch(body.Insert(28,"\r\n"));
        Check(parsed.ParsedEndpoints.Length==4 && parsed.RejectedLines.Length==2 && !string.Join("",parsed.RejectedLines).Contains("sample"),"encoded mixed subscription");
        parsed=NodeUriParser.ParseBatch("""{"outbounds":[{"type":"socks","tag":"sg","server":"sg.example","server_port":1080}]}""");
        Check(parsed.ParsedEndpoints.Single().Name=="sg","JSON outbounds");
        Check(NodeUriParser.ParseBatch("proxies: [&a {name: x}, *a]").ParsedEndpoints.Length==0,"alias");
        Check(NodeUriParser.ParseBatch(string.Join('\n', Enumerable.Repeat("https://example.com:443#demo",1001))).ParsedEndpoints.Length==0,"size");
    }
}
