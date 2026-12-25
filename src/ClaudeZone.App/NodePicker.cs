using System.IO;
using System.Windows;
using System.Windows.Controls;
using ClaudeZone.Core.Policy;
using Microsoft.Win32;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private ProxyEndpoint[] _nodes = [], _upstreams = [];
    private Dictionary<int,ProxyEndpoint> _links = [];
    private bool _selectingNode, _readingNodes, _externalUpstream, _manualApplied;
    private ProxyEndpoint? _pickedNode, _pickedFinal;
    private int _routeRevision;
    private const string ImportTip = "复制订阅或节点链接后，点“粘贴并导入”。";
    private const string ExitTip = "连接或保存时自动检测出口。";

    private void Source_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (SubscriptionFields == null) return;
        var mode = NodeSource.SelectedIndex;
        SubscriptionFields.Visibility = mode == 0 ? Visibility.Visible : Visibility.Collapsed;
        ConfigFields.Visibility = mode == 1 ? Visibility.Visible : Visibility.Collapsed;
        ImportActions.Visibility = mode is 0 or 1 ? Visibility.Visible : Visibility.Collapsed;
        ManualFields.Visibility = mode == 2 ? Visibility.Visible : Visibility.Collapsed;
        if (mode != 0) SubscriptionBox.Clear();
        if (mode != 1) ConfigInput.Clear();
        if (mode is 2 or 3 || _manualApplied)
        {
            ResetImportedNodes(); SavedRoutesList.SelectedIndex = -1;
            FirstHopBox.Clear(); FinalHopBox.Clear(); ExpectedExitBox.Clear(); RouteNameBox.Clear(); _activeLoadedSecretId = null;
        }
        if (mode != 2) ManualPassword.Clear();
        ImportNote.Text = mode switch { 0 => ImportTip, 1 => "支持粘贴文本或直接选取文件。", 2 => "只用一个代理，点“使用这个出口”。需要两跳，点“添加前置代理”。", _ => "可以稍后再选节点。连接前无法打开专用应用。" };
    }

    private async void PasteNodes_Click(object sender, RoutedEventArgs e) => await PasteAsync(false);
    private void UpstreamInput_Changed(object sender, RoutedEventArgs e)
    {
        if (UpstreamInput.Password.Length == 0 || _nodes.Length == 0) return;
        UpstreamNodes.SelectedIndex = -1;
        ImportNote.Text = "填好链接后，请点“读取前置节点”。";
    }

    private async void ReadUpstream_Click(object sender, RoutedEventArgs e)
    {
        var raw = UpstreamInput.Password.Trim();
        if (raw.Length == 0) { ImportNote.Text = "请先填写前置订阅或节点链接。"; return; }
        UpstreamInput.Clear();
        await ReadSourceAsync(raw, SubscriptionReader.IsSubscription(raw), true);
    }

    private async void PickUpstream_Click(object sender, RoutedEventArgs e) => await PickConfigAsync(true);
    private async void PasteUpstream_Click(object sender, RoutedEventArgs e) => await PasteAsync(true);
    private async Task PasteAsync(bool upstream)
    {
        try
        {
            var raw = Clipboard.GetText().Trim();
            var remote = SubscriptionReader.IsSubscription(raw);
            if (!upstream)
            {
                NodeSource.SelectedIndex = remote ? 0 : 1;
                SubscriptionBox.Clear(); ConfigInput.Clear();
            }
            await ReadSourceAsync(raw, remote, upstream);
        }
        catch (Exception) { ImportNote.Text = "剪贴板读取失败，请重新复制。"; }
    }

    private async void ReadNodes_Click(object sender, RoutedEventArgs e)
    {
        var raw = NodeSource.SelectedIndex == 0 ? SubscriptionBox.Password.Trim() : ConfigInput.Text.Trim();
        var remote = SubscriptionReader.IsSubscription(raw) || (NodeSource.SelectedIndex == 0 && raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
            Uri.TryCreate(raw, UriKind.Absolute, out var uri) && uri.IsDefaultPort && uri.UserInfo.Length == 0 && uri.Fragment.Length == 0);
        SubscriptionBox.Clear(); ConfigInput.Clear();
        await ReadSourceAsync(raw, remote, false);
    }

    private async void PickNodes_Click(object sender, RoutedEventArgs e) => await PickConfigAsync(false);
    private async Task PickConfigAsync(bool upstream)
    {
        var file = new OpenFileDialog { Title = "选择节点配置", Filter = "节点配置|*.yaml;*.yml;*.json;*.txt;*.list;*.conf|所有文件|*.*" };
        if (file.ShowDialog(this) != true) return;
        if (!upstream) NodeSource.SelectedIndex = 1;
        await ReadSourceAsync("", false, upstream, file.FileName);
    }

    private async Task ReadSourceAsync(string raw, bool remote, bool upstream, string? file = null)
    {
        if (_readingNodes || _connecting) return;
        if (upstream) UpstreamInput.Clear();
        if (upstream && ImportedNodes.SelectedIndex <= 0) { ImportNote.Text = "请先选择最终出口，再添加前置节点。"; return; }
        _readingNodes = true; SourceFields.IsEnabled = NodeOptions.IsEnabled = false;
        ImportErrors.Visibility = Visibility.Collapsed;
        ImportNote.Text = remote ? "正在读取订阅…" : "正在识别节点…";
        var version = _routeRevision;
        var ct = _monitorLifetime.Token;
        try
        {
            if (file != null)
            {
                await using var input = File.OpenRead(file);
                raw = await SubscriptionReader.ReadAsync(input, ct);
            }
            else if (remote) raw = await SubscriptionReader.FetchAsync(raw, ct);
            var list = await Task.Run(() => NodeUriParser.ParseBatch(raw), ct);
            if (ct.IsCancellationRequested) return;
            if (version != _routeRevision) { ImportNote.Text = "选择已变化，未替换当前线路。"; return; }
            ApplyImport(list, upstream);
        }
        catch (InvalidDataException ex) { ImportNote.Text = ex.Message; }
        catch (OperationCanceledException) { ImportNote.Text = "读取超时，请检查网络后重试。"; }
        catch (Exception) { ImportNote.Text = remote ? "无法连接订阅服务，请检查链接、网络和证书。" : "无法读取，请使用 UTF-8 节点配置。"; }
        finally { _readingNodes = false; SourceFields.IsEnabled = NodeOptions.IsEnabled = true; }
    }

    private void ManualEdited(object sender, RoutedEventArgs e)
    {
        if (!_manualApplied) return;
        _manualApplied = false;
        ResetImportedNodes();
        FirstHopBox.Clear(); FinalHopBox.Clear(); ExpectedExitBox.Clear(); RouteNameBox.Clear();
        ImportNote.Text = "出口资料已修改，请重新采用。";
    }

    private void Manual_Click(object sender, RoutedEventArgs e)
    {
        bool chain = sender == UseManualChain;
        if (_manualApplied && chain) { BeginManualChain(); return; }
        if (_manualApplied && _pickedFinal != null)
        {
            ImportNote.Text = "已采用此出口。如需单跳，请在前置节点列表里选“不使用前置代理”。";
            return;
        }
        var host = ManualHost.Text.Trim(); var username = ManualUser.Text.Trim();
        if (Uri.CheckHostName(host) is not (UriHostNameType.Dns or UriHostNameType.IPv4) || !int.TryParse(ManualPort.Text, out var port) || port is < 1 or > 65535)
        { ImportNote.Text = "请分别填写服务器域名或公网 IPv4 和端口（1–65535）。"; return; }
        var proto = ManualProtocol.SelectedIndex switch { 1 => ProxyProtocol.Http, 2 => ProxyProtocol.Https, _ => ProxyProtocol.Socks5 };
        var endpoint = new ProxyEndpoint(host, proto, host, port, username, ManualPassword.Password);
        try { endpoint.Validate(); }
        catch (ArgumentException) { ImportNote.Text = "请输入有效的公网服务器地址。"; return; }
        ApplyImport(new([endpoint], []), false);
        ExitNodeTitle.Visibility = ImportedNodes.Visibility = Visibility.Collapsed;
        _manualApplied = true;
        if (chain) BeginManualChain();
    }

    private void BeginManualChain()
    {
        ChainOptions.IsExpanded = true;
        if (_pickedFinal == null) UpstreamNodes.SelectedIndex = -1;
        ImportNote.Text = "已采用手动出口，请在下方填写前置订阅链接。";
        UpstreamInput.Focus();
        UpstreamInput.BringIntoView();
    }

    internal void ImportNodes(string raw, bool upstream = false) => ApplyImport(NodeUriParser.ParseBatch(raw), upstream);
    private static string Label(ProxyEndpoint n) => $"{n.Name}  ·  {n.Protocol.ToString().ToUpperInvariant()}";
    private static string Address(ProxyEndpoint n) => $"{n.Protocol.ToString().ToLowerInvariant()}://{n.Host}:{n.Port}";
    private void ApplyImport(BatchNodeParseResult list, bool upstream)
    {
        var issues = list.RejectedLines.ToList();
        var candidates = list.ParsedEndpoints;
        if (upstream)
        {
            if (ImportedNodes.SelectedIndex <= 0) { ImportNote.Text = "请先选择最终出口，再添加前置节点。"; return; }
            var exit = _nodes[ImportedNodes.SelectedIndex - 1];
            candidates = candidates.Where((node, i) =>
            {
                if (list.Upstream.ContainsKey(i)) issues.Add($"第 {i+1} 个节点已含前置，不能再串联。");
                else if (node.SameConnection(exit)) issues.Add($"第 {i+1} 个节点与出口相同。");
                else return true;
                return false;
            }).ToArray();
        }
        IssuesList.ItemsSource = issues;
        ImportErrors.Visibility = issues.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        ImportErrors.IsExpanded = false;
        if (candidates.Length == 0)
        {
            ImportNote.Text = "没有可导入的节点。" + (issues.FirstOrDefault() ?? "请复制完整配置。") + " 原选择未变。";
            return;
        }
        if (!upstream)
        {
            ResetImportedNodes();
            SavedRoutesList.SelectedIndex = -1;
            FirstHopBox.Clear(); FinalHopBox.Clear(); ExpectedExitBox.Clear();
            RouteNameBox.Clear(); RouteIsBackupCheck.IsChecked = false; _activeLoadedSecretId = null;
            _nodes = candidates; _links = list.Upstream;
            ImportedNodes.ItemsSource = new[] { "请选择一个节点" }.Concat(_nodes.Select((n,i) =>
                $"{i+1}. {Label(n)}" + (_links.TryGetValue(i, out var first) ? $"  ·  经 {first.Name}" : ""))).ToArray();
            ExitNodeTitle.Visibility = ImportedNodes.Visibility = NodeOptions.Visibility = ChainOptions.Visibility = Visibility.Visible;
            SavedNodeCaption.Visibility = Visibility.Collapsed;
            BatchButton.Visibility = _nodes.Length > 1 && _links.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            MeasureExitButton.IsEnabled = true;
        }
        var previous = _pickedFinal != null ? _pickedNode : null;
        _externalUpstream = upstream;
        _upstreams = upstream ? candidates : candidates.Where((_,i) => !_links.ContainsKey(i)).ToArray();
        _selectingNode = true;
        try
        {
            UpstreamNodes.ItemsSource = new[]{"不使用前置代理"}.Concat(_upstreams.Select((n,i) => $"{i+1}. {Label(n)}")).ToArray();
            var keep = previous == null ? -1 : Array.IndexOf(_upstreams, previous);
            UpstreamNodes.SelectedIndex = !upstream ? 0 : keep >= 0 ? keep + 1 : _upstreams.Length == 1 ? 1 : -1;
        }
        finally { _selectingNode = false; }
        if (!upstream) ImportedNodes.SelectedIndex = _nodes.Length == 1 ? 1 : 0;
        else { ChainOptions.IsExpanded = true; UpdateChain(false); }
        ImportErrors.Visibility = issues.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        ImportNote.Text = $"已读取 {candidates.Length} 个" + (upstream ? "前置节点" : "节点") +
            (issues.Count > 0 ? $"，跳过 {issues.Count} 项" : "") + "。";
        if (upstream && UpstreamNodes.SelectedIndex < 0) ImportNote.Text += "请在下方选择一个前置节点。";
    }

    private void ResetImportedNodes()
    {
        _routeRevision++;
        if (_manualApplied) { _manualApplied = false; ManualPassword.Clear(); }
        _externalUpstream = false;
        UpstreamInput.Clear();
        _nodes = []; _links = []; _upstreams = []; _pickedNode = _pickedFinal = null;
        ImportedNodes.ItemsSource = UpstreamNodes.ItemsSource = null;
        NodeOptions.Visibility = ImportedNodes.Visibility = ImportErrors.Visibility = Visibility.Collapsed;
        ImportNote.Text = ImportTip;
    }

    private void ImportedNode_Changed(object sender, SelectionChangedEventArgs e) => UpdateChain(true);
    private void Upstream_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_selectingNode && UpstreamNodes.SelectedIndex >= 0) UpstreamInput.Clear();
        UpdateChain(false);
    }
    private void UpdateChain(bool reset)
    {
        if (_selectingNode || _nodes.Length == 0 || ImportedNodes.SelectedIndex < 0) return;
        var index = ImportedNodes.SelectedIndex - 1;
        _selectingNode = true;
        try
        {
            _routeRevision++;
            _activeLoadedSecretId = null;
            _pickedNode = _pickedFinal = null;
            FirstHopBox.Clear(); FinalHopBox.Clear(); ExpectedExitBox.Clear(); RouteIsBackupCheck.IsChecked = false;
            ExitHint.Text = ExitTip;
            RouteValidationOutput.Text = "";
            RouteNameBox.Clear();
            ChainPath.Text = "先经过前置，再从最终出口访问网络。";
            bool linked = _links.TryGetValue(index, out var via);
            if (UpstreamInput.Password.Length > 0) UpstreamNodes.SelectedIndex = -1;
            else if (reset && !_externalUpstream)
                UpstreamNodes.SelectedIndex = linked ? Array.IndexOf(_upstreams,via!) + 1 : 0;
            if (linked && UpstreamNodes.SelectedIndex == 0)
            {
                // An imported chain cannot silently become a single hop.
                var mapped = Array.IndexOf(_upstreams, via!);
                UpstreamNodes.SelectedIndex = mapped < 0 ? -1 : mapped + 1;
            }
            if (reset) ChainOptions.IsExpanded = UpstreamNodes.SelectedIndex != 0 || linked;
            BatchButton.IsEnabled = UpstreamNodes.SelectedIndex == 0;
            if (index < 0) return;
            if (UpstreamNodes.SelectedIndex < 0)
            {
                ChainPath.Text = ExitHint.Text = "请选择前置节点，选择后才能保存或连接。";
                return;
            }
            var n = _nodes[index];
            if (UpstreamNodes.SelectedIndex > 0)
            {
                var first = _upstreams[UpstreamNodes.SelectedIndex-1];
                if (first.SameConnection(n)) { ChainPath.Text = ExitHint.Text = "前置和出口不能是同一个节点，请重新选择。"; return; }
                ChainPath.Text = $"本机 → {first.Name}（前置） → {n.Name}（出口）";
                _pickedNode = first; _pickedFinal = n;
                FinalHopBox.Text = Address(n);
            }
            else _pickedNode = n;
            FirstHopBox.Text = Address(_pickedNode);
            var name = new string(n.Name.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_').Take(36).ToArray());
            if (name.Length == 0) name = $"节点-{index+1}";
            var candidate = name;
            for (int i = 2; _displayedRoutes.Any(r => string.Equals(r.RouteId, candidate, StringComparison.OrdinalIgnoreCase)); i++)
                candidate = $"{name}-{i}";
            RouteNameBox.Text = candidate;
            if (_externalUpstream) ImportNote.Text = UpstreamNodes.SelectedIndex > 0 ? "已选择前置节点，连接时会核对最终出口。" : "只使用最终出口。";
            RouteValidationOutput.Text = "";
        }
        finally { _selectingNode = false; }
    }

    private void ShowSavedNode()
    {
        _routeRevision++;
        ExitNodeTitle.Visibility = NodeOptions.Visibility = SavedNodeCaption.Visibility = Visibility.Visible;
        ChainOptions.Visibility = BatchButton.Visibility = Visibility.Collapsed;
        SavedNodeCaption.Text = RouteNameBox.Text + (FinalHopBox.Text.Length > 0 ? "  ·  两跳" : "");
        ExitHint.Text = "已载入保存的出口，连接时会重新验证。";
        MeasureExitButton.IsEnabled = string.IsNullOrEmpty(_activeLoadedSecretId) || Elevated();
    }

    private ProxyEndpoint SavedEndpoint(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) throw new ArgumentException("请先导入并选择节点。");
        if (_activeLoadedSecretId != null && Uri.TryCreate(text, UriKind.Absolute, out var uri) &&
            Enum.TryParse<ProxyProtocol>(uri.Scheme,true,out var protocol) && protocol is ProxyProtocol.Ss or ProxyProtocol.Trojan or ProxyProtocol.Vmess or ProxyProtocol.Vless)
            return new(RouteNameBox.Text,protocol,uri.Host,uri.Port);
        return NodeUriParser.Parse(text, "节点");
    }
    private ProxyEndpoint SelectedEndpoint() => _pickedNode ?? SavedEndpoint(FirstHopBox.Text.Trim());
    private ProxyEndpoint? SelectedFinal() => _pickedFinal ?? (string.IsNullOrWhiteSpace(FinalHopBox.Text) ? null : SavedEndpoint(FinalHopBox.Text.Trim()));
}
