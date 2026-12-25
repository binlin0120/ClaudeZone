using System.IO;
using System.Net;
using System.Text.Json;
using System.Windows;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.SystemCheck;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private async void MeasureExit_Click(object sender, RoutedEventArgs e) => await MeasureExitAsync();

    private bool _measuringExit;
    private async Task<bool> EnsureExitAsync()
    {
        if (_measuringExit) return false;
        if (!string.IsNullOrWhiteSpace(ExpectedExitBox.Text)) return true;
        return await MeasureExitAsync();
    }

    private async Task<bool> MeasureExitAsync()
    {
        if (_measuringExit) return false;
        _measuringExit = true;
        var revision = _routeRevision;
        var before = RouteInputs();
        bool Current() => revision == _routeRevision && before == RouteInputs() && IsLoaded;
        MeasureExitButton.IsEnabled = false;
        try
        {
            if (_serviceGatewayRunning) { ExitHint.Text = "请先停止正在使用的线路，再检测新出口。"; return false; }
            if (string.IsNullOrWhiteSpace(FirstHopBox.Text)) { ExitHint.Text = "请先选择节点。"; return false; }
            var first = SelectedEndpoint(); var last = SelectedFinal();
            var storedId = _pickedNode == null ? _activeLoadedSecretId : null;
            var credentials = storedId == null ? null : _secretVault.LoadRouteSecret(storedId);
            if (storedId != null && credentials == null) { ExitHint.Text = "未能读取这个节点的登录信息，请重新导入。"; return false; }
            var net = HostNetworkInspector.InspectCurrentHost();
            var nic = net.PhysicalAdapters.FirstOrDefault(x => x.IfIndex == net.RecommendedPhysicalIfIndex && x.GatewayIPv4s.Length > 0);
            if (nic == null) { ExitHint.Text = "未找到联网的物理网卡，请检查网络。"; return false; }
            static object Hop(ProxyEndpoint ep, string? user, string? password) => new
            {
                protocol = ep.Protocol.ToString().ToLowerInvariant(), host = ep.Host, port = ep.Port,
                username = ep.Username ?? user ?? "", password = ep.Password ?? password ?? ""
            };
            var request = JsonSerializer.Serialize(new
            {
                physicalIfIndex = nic.IfIndex,
                bootstrapDnsServers = nic.DnsIPv4s.Where(x => IPAddress.TryParse(x, out var ip) && !IsolationPolicy.IsFakeIpRange(ip)),
                firstHop = Hop(first,credentials?.FirstHopUsername,credentials?.FirstHopPassword),
                finalHop = last == null ? null : Hop(last,credentials?.FinalHopUsername,credentials?.FinalHopPassword)
            });
            ExitHint.Text = "正在启动网络组件…";
            var exe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","ClaudeZone.Gateway.exe"));
            using var session = RealRestrictedGatewayLauncher.LaunchMeasurement(exe);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_monitorLifetime.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(24));
            string? reply;
            try
            {
                await session.WaitForStartupAsync(deadline.Token);
                if (!Current()) return false;
                ExitHint.Text = "正在通过所选节点核对出口和延迟…";
                await session.WriteLineAsync(request,deadline.Token);
                reply = await session.ReadLineAsync(18000,deadline.Token).WaitAsync(TimeSpan.FromSeconds(18), deadline.Token);
            }
            finally
            {
                // A newline is visible before the one-shot gateway has finished exiting.
                if (!session.HasExited && !deadline.IsCancellationRequested) await Task.Delay(120);
                if (!session.HasExited) session.KillImmediate();
            }
            if (!Current()) return false;
            if (string.IsNullOrWhiteSpace(reply)) throw new EndOfStreamException();
            using var doc = JsonDocument.Parse(reply);
            var root = doc.RootElement;
            if (root.TryGetProperty("error", out var failure))
            {
                ExitHint.Text = failure.GetString() switch
                {
                    "invalid_policy" => "节点配置不完整或暂不支持，请重新导入或换一个节点。",
                    "resolve_node" => "无法解析节点地址，请检查网络或换一个节点。",
                    "first_auth_failed" when last != null => "前置代理拒绝了登录，请核对前置账号、密码或 IP 白名单。",
                    "first_auth_failed" => "代理拒绝了登录，请核对账号、密码或 IP 白名单。",
                    "final_auth_failed" => "出口代理拒绝了登录，请核对出口账号、密码或 IP 白名单。",
                    "first_hop_failed" when last != null => "前置代理连接失败，请更换前置节点后重试。",
                    "first_hop_failed" => "节点连接失败，请稍后重试或换一个节点。",
                    "final_hop_failed" => "前置代理已连接，但出口节点连不上，请更换出口节点。",
                    "inconsistent_exit" => "检测到了不同的出口 IP，请换一条出口稳定的线路。",
                    "no_consensus" => "能核对出口的检测服务不足两个，稍后再试。",
                    "timeout" => "检测超时，请重试或换一个节点。",
                    _ => "出口检测中断，请重试。"
                };
                return false;
            }
            var exit = root.GetProperty("ip").GetString();
            if (!IsolationPolicy.TryParsePublicIPv4(exit, out _)) throw new InvalidDataException();
            var country = root.GetProperty("country").GetString();
            var millis = root.GetProperty("millis").GetInt64();
            if (millis <= 0) throw new InvalidDataException();
            var region = country is { Length: 2 } && country.All(char.IsAsciiLetter) ? country.ToUpperInvariant() : null;
            var match = LocaleTemplateCatalog.MatchStrict(null, region, null);
            var label = region == null ? "" : $" · {region}";
            if (match.Matched != null) label += $" · 建议模板：{match.Matched.DisplayName}";
            if (ExpectedExitBox.Text.Trim() is { Length: > 0 } expected && expected != exit)
            { ExitHint.Text = $"实测为 {exit}，和填写的出口不同，已保留原值。"; return false; }
            ExpectedExitBox.Text = exit;
            SuggestExitRegion(region);
            ExitHint.Text = $"出口一致{label} · 平均 {millis} ms。连接时将再次验证。";
            return true;
        }
        catch (Exception ex)
        {
            if (Current()) ExitHint.Text = ex switch
            {
                GatewayStartupException => ex.Message,
                OperationCanceledException or TimeoutException => "检测超时，请重试或换一个节点。",
                JsonException or InvalidDataException or KeyNotFoundException => "网络组件返回的信息不完整，请重试。",
                IOException => "网络组件中断，请重新检测。",
                UnauthorizedAccessException => "无法读取节点信息，请在主账户中授权后重试。",
                ArgumentException or FormatException => "节点地址或端口有误，请检查后重试。",
                _ => "检测未完成，请重试。"
            };
            return false;
        }
        finally { _measuringExit = false; MeasureExitButton.IsEnabled = !_serviceGatewayRunning && (_activeLoadedSecretId == null || Elevated()); }
    }
}
