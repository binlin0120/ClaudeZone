using System.Net;
using System.Text;
using System.Text.Json;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

namespace ClaudeZone.Core.Policy;

public static partial class NodeUriParser
{
    private static string Decode(string text)
    {
        var value = string.Concat(text.Where(c => !char.IsWhiteSpace(c))).Replace('-', '+').Replace('_', '/');
        return new UTF8Encoding(false, true).GetString(Convert.FromBase64String(value.PadRight((value.Length + 3) / 4 * 4, '=')));
    }

    private sealed record RealitySettings(string publicKey, string shortId, string fingerprint);

    private static RealitySettings? ReadReality(Dictionary<string,string> m, ProxyProtocol protocol, string sni)
    {
        string Get(string key, string fallback = "") => m.GetValueOrDefault(key, fallback);
        bool enabled = m.ContainsKey("tls.reality") && Get("tls.reality.enabled", Get("tls.reality")).ToLowerInvariant() is not ("false" or "0");
        bool configured = m.ContainsKey("reality-opts") || m.ContainsKey("pbk") || m.ContainsKey("sid") ||
            m.ContainsKey("tls.reality.public_key") || m.ContainsKey("tls.reality.short_id") || Get("tls") == "reality";
        if (!configured && !enabled) return null;
        if (protocol != ProxyProtocol.Vless || Get("network") is not ("" or "raw" or "tcp"))
            throw new InvalidDataException("REALITY 目前只支持 VLESS 的 TCP 节点。");
        if (Get("tls") is "false" or "0" or "none" || m.ContainsKey("tls.reality") && !enabled || Get("tls.utls.enabled") == "false")
            throw new InvalidDataException("REALITY 和 TLS 设置冲突，请检查订阅。");
        if (Uri.CheckHostName(sni) != UriHostNameType.Dns || sni.Contains(':'))
            throw new InvalidDataException("REALITY 节点缺少有效的服务器域名（SNI）。");
        var key = Get("pbk", Get("reality-opts.public-key", Get("tls.reality.public_key"))).Trim();
        var sid = Get("sid", Get("reality-opts.short-id", Get("tls.reality.short_id"))).Trim().ToLowerInvariant();
        var fp = Get("fp", Get("client-fingerprint", Get("tls.utls.fingerprint"))).Trim().ToLowerInvariant();
        if (fp == "") fp = "chrome";
        if (key.Length == 44 && key.EndsWith('=')) key = key[..^1];
        Span<byte> decoded = stackalloc byte[32];
        if (key.Length != 43 || key.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')) ||
            !Convert.TryFromBase64String(key.Replace('-', '+').Replace('_', '/') + "=", decoded, out var size) || size != decoded.Length ||
            System.Buffers.Text.Base64Url.EncodeToString(decoded) != key || !decoded.ContainsAnyExcept((byte)0))
            throw new InvalidDataException("REALITY 节点公钥缺失或格式错误。");
        if (sid.Length > 16 || sid.Length % 2 != 0 || !sid.All(char.IsAsciiHexDigit))
            throw new InvalidDataException("REALITY 节点的短 ID 格式错误。");
        if (fp is not ("chrome" or "firefox" or "safari" or "ios" or "edge" or "random" or "chrome120" or "firefox120" or "safari16"))
            throw new InvalidDataException("暂不支持此 REALITY 客户端指纹。");
        return new(key, sid, fp);
    }

    // Extended protocol options travel only in the secret vault, never in the displayed URI or route file.
    private static ProxyEndpoint FromMap(Dictionary<string, string> m, string fallback)
    {
        string Get(string key, string other = "") => m.GetValueOrDefault(key, other);
        var host = Get("server").Trim();
        var type = Get("type").ToLowerInvariant();
        var name = Get("name", fallback).Trim();
        if (name.Length == 0) name = fallback;
        if (name.Length > 150 || name.Any(char.IsControl) || name.Contains("://") || name.Contains("token=", StringComparison.OrdinalIgnoreCase)) name = fallback;
        if (type is "hy2" or "hysteria2" or "tuic" or "hysteria" or "ssr" or "wireguard") throw Unsupported(type);
        if (!int.TryParse(Get("port", Get("server_port")), out var port) || Uri.CheckHostName(host) is not (UriHostNameType.IPv4 or UriHostNameType.Dns)) throw new FormatException();
        var tls = Get("tls").ToLowerInvariant() is "true" or "1" or "tls" || type is "https" or "trojan";
        var proto = type switch
        {
            "http" or "https" => tls ? ProxyProtocol.Https : ProxyProtocol.Http,
            "socks" or "socks5" or "socks5h" when !tls => ProxyProtocol.Socks5,
            "ss" or "shadowsocks" => ProxyProtocol.Ss,
            "vmess" => ProxyProtocol.Vmess, "vless" => ProxyProtocol.Vless, "trojan" => ProxyProtocol.Trojan,
            _ => throw Unsupported(type)
        };
        var reality = ReadReality(m, proto, Get("sni", Get("servername", host)));
        tls |= reality != null;
        if (m.ContainsKey("plugin") || Get("network", "tcp") is not ("tcp" or "ws" or "") && !(proto == ProxyProtocol.Vless && Get("network") == "raw"))
            throw new InvalidDataException("暂不支持该传输方式、插件或转发设置");
        string? user = m.GetValueOrDefault("username"), pass = m.GetValueOrDefault("password");
        var sni = Get("sni", Get("servername", host));
        if (string.IsNullOrEmpty(sni)) sni = host;
        if (proto is ProxyProtocol.Http or ProxyProtocol.Https or ProxyProtocol.Socks5)
        {
            if (Get("network") == "ws" || (tls && !sni.Equals(host, StringComparison.OrdinalIgnoreCase))) throw new InvalidDataException("该代理要求独立传输配置");
        }
        else
        {
            var secret = proto is ProxyProtocol.Vmess or ProxyProtocol.Vless ? Get("uuid") : pass;
            if (string.IsNullOrEmpty(secret) || (proto is ProxyProtocol.Vmess or ProxyProtocol.Vless && !Guid.TryParse(secret, out _))) throw new FormatException();
            var cipher = Get("cipher", Get("method", "auto")).ToLowerInvariant();
            if (proto == ProxyProtocol.Ss && (cipher is not ("aes-128-gcm" or "aes-256-gcm" or "chacha20-ietf-poly1305") || tls || Get("network") == "ws"))
                throw new InvalidDataException("不支持该 SS 加密方式或插件");
            if (proto == ProxyProtocol.Vmess && cipher is not ("auto" or "aes-128-gcm" or "chacha20-poly1305")) throw new InvalidDataException("不支持该 VMess 加密方式");
            var flow = Get("flow");
            if (flow != "" && (proto != ProxyProtocol.Vless || !tls || flow != "xtls-rprx-vision" || Get("network") == "ws")) throw new InvalidDataException("暂不支持该流控方式");
            if (!int.TryParse(Get("alterId", Get("alter_id", "0")), out var aid) || aid is < 0 or > 256) throw new FormatException();
            var wsHost = Get("wsHost", host); var path = Get("path", "/");
            if (Uri.CheckHostName(sni) == UriHostNameType.Unknown || (wsHost + path).Any(char.IsControl)) throw new FormatException();
            user = null;
            pass = JsonSerializer.Serialize(new { secret, cipher, tls, sni, ws = Get("network") == "ws", wsHost, path, flow, aid, reality });
            if (pass.Length > 4096) throw new FormatException();
        }
        var endpoint = new ProxyEndpoint(name, proto, host, port, user, pass);
        endpoint.Validate();
        return endpoint;
    }

    private static InvalidDataException Unsupported(string type) => new(type.ToLowerInvariant() switch
    {
        "vmess" or "ss" or "trojan" or "vless" => $"{type} 链接不完整或格式有误",
        "hysteria2" or "hy2" or "tuic" or "ssr" or "wireguard" or "hysteria" or "ssh" => $"暂不支持 {type} 协议",
        _ => "节点类型暂不支持或格式有误"
    });

    private static ProxyEndpoint ParseShare(string raw, string? fallback)
    {
        string DecodePart(string v) => Uri.UnescapeDataString(v);
        var type = raw.Split("://", 2)[0].ToLowerInvariant();
        var payload = raw[(type.Length + 3)..].Split('#', 2);
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["type"] = type };
        if (payload.Length > 1) map["name"] = DecodePart(payload[1]);
        if (type == "vmess")
        {
            using var doc = JsonDocument.Parse(Decode(payload[0]));
            foreach (var item in doc.RootElement.EnumerateObject())
            {
                var key = item.Name switch { "add" => "server", "id" => "uuid", "ps" => "name", "net" => "network", "aid" => "alterId", "scy" => "cipher", "host" => "wsHost", "port" or "path" or "tls" or "sni" => item.Name, _ => "" };
                if (key != "" && item.Value.ToString() != "") map[key] = item.Value.ToString();
            }
        }
        else
        {
            var parts = payload[0].Split('?', 2);
            var body = parts[0].Contains('@') ? parts[0].TrimEnd('/') : parts[0];
            if (type == "ss" && !body.Contains('@')) body = Decode(body);
            var at = body.LastIndexOf('@');
            if (at < 1 || !Uri.TryCreate("http://" + body[(at+1)..], UriKind.Absolute, out var address) || !body[(at+1)..].Contains(':') || address.AbsolutePath != "/") throw new FormatException();
            map["server"] = address.Host; map["port"] = address.Port.ToString();
            var auth = DecodePart(body[..at]);
            if (type == "ss")
            {
                var pair = (auth.Contains(':') ? auth : Decode(auth)).Split(':', 2);
                map["cipher"] = pair[0]; map["password"] = pair[1];
            }
            else map[type == "trojan" ? "password" : "uuid"] = auth;
            if (parts.Length > 1) foreach (var pair in parts[1].Split('&'))
            {
                var kv = pair.Split('=', 2); if (kv.Length != 2) continue;
                var value = DecodePart(kv[1]);
                switch (kv[0])
                {
                    case "pbk": case "sid": case "fp": case "servername": map[kv[0]] = value; break;
                    case "reality": map["reality-opts"] = "true"; break;
                    case "security" when value is not ("none" or "tls" or "reality" or ""): throw new InvalidDataException("暂不支持该安全传输方式");
                    case "security": map["tls"] = value; break;
                    case "type": map["network"] = value; break;
                    case "peer": map.TryAdd("sni", value); break;
                    case "host": map["wsHost"] = value; break;
                    case "plugin": case "path": case "sni": case "flow": map[kv[0]] = value; break;
                }
            }
        }
        return FromMap(map, fallback ?? map.GetValueOrDefault("server", "节点"));
    }

    private static IEnumerable<Dictionary<string,string>> ConfigEntries(string text)
    {
        // Bound nesting before building a document. Do not expand aliases, load types, or follow providers.
        var parser = new Parser(new StringReader(text)); int depth = 0, count = 0;
        while (parser.MoveNext())
        {
            if (++count > 200000 || parser.Current is AnchorAlias) throw new InvalidDataException("配置过于复杂或使用了引用，请导出普通节点列表。");
            if (parser.Current is MappingStart or SequenceStart && ++depth > 24) throw new FormatException();
            if (parser.Current is MappingEnd or SequenceEnd) depth--;
        }
        var yaml = new YamlStream(); yaml.Load(new StringReader(text));
        if (yaml.Documents.Count != 1) throw new FormatException();
        var root = yaml.Documents[0].RootNode;
        if (root is YamlMappingNode m)
        {
            if (!m.Children.TryGetValue("proxies", out root) && !m.Children.TryGetValue("outbounds", out root))
                throw new InvalidDataException("配置中没有节点列表，请导出包含 proxies 或 outbounds 的文件。");
        }
        if (root is not YamlSequenceNode list) throw new FormatException();
        foreach (var node in list)
        {
            var map = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            void Visit(YamlMappingNode obj, string prefix)
            {
                foreach (var (key, value) in obj.Children)
                {
                    if (key is not YamlScalarNode k || k.Value == null) continue;
                    string name = prefix + k.Value;
                    if (name is "reality-opts" or "plugin" or "tls.reality") map[name] = "true";
                    if (name is "dialer-proxy" or "detour" && value is not YamlScalarNode) map["invalid-chain"] = "true";
                    if (value is YamlScalarNode scalar) map[name] = scalar.Value ?? "";
                    else if (value is YamlMappingNode sub && name is "ws-opts" or "ws-opts.headers" or "transport" or "transport.headers" or "tls" or "reality-opts" or "tls.reality" or "tls.utls") Visit(sub, name + ".");
                }
            }
            if (node is YamlMappingNode proxy) Visit(proxy, "");
            foreach (var (from,to) in new[]{("tag","name"),("ws-opts.headers.host","wsHost"),("ws-opts.path","path"),("transport.type","network"),("transport.path","path"),("transport.headers.host","wsHost"),("tls.enabled","tls"),("tls.server_name","sni"),("security","cipher")})
                if (map.TryGetValue(from, out var v)) map[to] = v;
            yield return map;
        }
    }

    public static BatchNodeParseResult ParseBatch(string rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText)) return new([], ["请先粘贴节点或选择文件。"]);
        if (Encoding.UTF8.GetByteCount(rawText) > SubscriptionReader.Limit) return new([], ["节点列表超过 8 MB。"]);
        var text = rawText.Trim().TrimStart('\uFEFF');
        if (text.StartsWith("```") && text.EndsWith("```") && text.IndexOf('\n') is > 0 and < 16) text = text[(text.IndexOf('\n') + 1)..^3].Trim();
        if (!text.Contains(':') && !text.StartsWith('['))
        {
            try { text = Decode(text).Trim().TrimStart('\uFEFF'); }
            catch (Exception) { return new([], ["无法识别内容，请复制完整的节点列表。"]); }
        }
        var entries = new List<(ProxyEndpoint Node,string Via,int Index)>();
        var errors = new List<string>(); int index = 0;
        void Add(string type, string via, Func<ProxyEndpoint> parse)
        {
            if (++index > 1000) throw new InvalidDataException("一次最多读取 1000 个节点，请分批导入。");
            try { entries.Add((parse(), via, index)); }
            catch (InvalidDataException e) { errors.Add($"第 {index} 项：{e.Message}"); }
            catch (Exception) { errors.Add($"第 {index} 项：{Unsupported(type).Message}"); }
        }
        try
        {
            if (text.StartsWith('{') || text.StartsWith('[') || text.Contains("proxies:") || text.Contains("outbounds:"))
            {
                foreach (var map in ConfigEntries(text))
                {
                    var via = map.GetValueOrDefault("dialer-proxy", map.GetValueOrDefault("detour", "")).Trim();
                    Add(map.GetValueOrDefault("type", ""), via, () =>
                    {
                        if (map.ContainsKey("invalid-chain") || map.TryGetValue("detour", out var detour) && detour.Trim() != via)
                            throw new InvalidDataException("前置节点设置冲突。");
                        return FromMap(map, $"节点-{index}");
                    });
                }
            }
            else
            {
                using var lines = new StringReader(text);
                while (lines.ReadLine() is { } line)
                {
                    line = line.Trim(); if (line.Length == 0 || line.StartsWith('#')) continue;
                    Add(line.Split("://", 2)[0].ToLowerInvariant(), "", () => Parse(line, $"节点-{index}"));
                }
            }
        }
        catch (InvalidDataException e) { return new([], [e.Message]); }
        catch (Exception) { return new([], ["配置格式不正确，请检查缩进、引号或重复字段。"]); }
        var nodes = new List<ProxyEndpoint>(); var upstream = new Dictionary<int,ProxyEndpoint>();
        var unique = entries.DistinctBy(x => (x.Node,x.Via)).ToArray();
        var byName = unique.ToLookup(x => x.Node.Name, StringComparer.Ordinal);
        foreach (var entry in unique)
        {
            if (entry.Via != "")
            {
                var match = byName[entry.Via].ToArray();
                if (match.Length != 1 || match[0].Via != "") { errors.Add($"第 {entry.Index} 项：前置节点缺失、重名或超过两跳。"); continue; }
                if (match[0].Node.SameConnection(entry.Node)) { errors.Add($"第 {entry.Index} 项：前置和出口不能是同一个节点。"); continue; }
                upstream[nodes.Count] = match[0].Node;
            }
            nodes.Add(entry.Node);
        }
        var result = new BatchNodeParseResult([.. nodes], [.. errors]);
        foreach (var pair in upstream) result.Upstream.Add(pair.Key, pair.Value);
        return result;
    }
}
