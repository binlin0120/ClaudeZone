using System.IO;
using System.Reflection;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ClaudeZone.App;
using ClaudeZone.Core;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Ipc;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Media;

internal static class Program
{
    static void Require(bool condition, string cause)
    {
        if (!condition) throw new InvalidOperationException(cause);
    }

    static IEnumerable<T> Visuals<T>(DependencyObject node) where T : FrameworkElement
    {
        for (var i=0; i<VisualTreeHelper.GetChildrenCount(node); i++)
        {
            var child=VisualTreeHelper.GetChild(node, i);
            if (child is UIElement element && element.Visibility!=Visibility.Visible) continue;
            if (child is T match) yield return match;
            foreach (var sub in Visuals<T>(child)) yield return sub;
        }
    }

    static double Luminance(Color c)
    {
        static double Linear(byte n) => n <= 10 ? n / 3294.6 : Math.Pow((n/255d+.055)/1.055,2.4);
        return .2126*Linear(c.R)+.7152*Linear(c.G)+.0722*Linear(c.B);
    }

    [STAThread]
    static int Main(string[] args)
    {
        try
        {
            if (args is ["--network-readonly"])
            {
                var info = Task.Run(MainWindow.ReadNetwork).GetAwaiter().GetResult();
                Console.WriteLine($"Windows network profile read: {info.Name is not ("未知" or "已连接")}, assessment: {info.Internet}");
                return info.Internet == "未确认" ? 1 : 0;
            }
            CheckHandoff().GetAwaiter().GetResult();
            CheckSuggestionsAndNetwork();
            Require(args.Length==1 && !Directory.Exists(args[0]), "Provide a new output directory");
            Render(args[0]);
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 2;
        }
    }

    static async Task CheckHandoff()
    {
        using var original = new SetupHandoff();
        using var replacement = SetupHandoff.Open(original.Id);
        var visible = 1;
        var take = Task.Run(() => replacement.TakeOver(() =>
            Require(Interlocked.Increment(ref visible) == 1, "second visible desktop")));
        Require(await original.TransferAsync(take, () => Interlocked.Decrement(ref visible),
            () => Interlocked.Increment(ref visible), TimeSpan.FromSeconds(5)) && await take && visible == 1, "handoff");
        using var cancelled = new SetupHandoff();
        Require(!await cancelled.TransferAsync(Task.CompletedTask, () => visible--, () => visible++, TimeSpan.FromSeconds(1))
            && visible == 1, "failed launcher must leave original visible");
        using var stalled = new SetupHandoff();
        using var peer = SetupHandoff.Open(stalled.Id);
        using var release = new ManualResetEventSlim();
        var late = Task.Run(() => peer.TakeOver(() => release.Wait(TimeSpan.FromSeconds(3))));
        var recovered = !await stalled.TransferAsync(late, () => visible--, () => visible++, TimeSpan.FromMilliseconds(350));
        release.Set();
        Require(recovered && visible == 1 && !await late, "late startup after restore");
    }

    static void CheckSuggestionsAndNetwork()
    {
        var now = DateTimeOffset.UtcNow;
        const string address = "192.0.2.1";
        var route = new LiveRouteSnapshot(true,true,true,"example",1000,1,address,address,null,2,2,
            [new("","a",true,address,null,null,32), new("","b",true,address,null,null,54),
             new("","c",false,address,null,null,5), new("","d",true,"192.0.2.2",null,null,200)],
            now.AddSeconds(-5),now.AddSeconds(15),null);
        Require(MainWindow.IsCurrent(route,now,now.AddSeconds(-6)),"valid lease");
        Require(!MainWindow.IsCurrent(route,now.AddSeconds(15),now.AddSeconds(-6)),"expired lease");
        Require(!MainWindow.IsCurrent(route,now,now.AddSeconds(-4)),"stale network");
        Require(MainWindow.ProbeDuration(route)==43 && MainWindow.ProbeDuration(route with { ProbeSources=[] })==null,"matching probe latency only");
        var jpeg = new ImageScanReport("a","JPEG",true,100,false,true,[new("Comment","EXIF/UserComment","sample")],"",6);
        var png = new ImageScanReport("b","PNG",true,100,false,false,[new("PNG Metadata","tEXt","sample")],"");
        Require(MainWindow.SuggestCleanup([jpeg,png])==new ImageCleanOptions(true,true,false,false,true,true),"mixed image selection");
        Require(MainWindow.SuggestCleanup([png])==new ImageCleanOptions(false,false,false,false,false,true),"new batch resets choices");
        Require(MainWindow.SuggestCleanup([png with { UnverifiedAreas=["unknown"] }])==ImageCleanOptions.Default,"uncertain image metadata");
    }

    static void Render(string output)
    {
        Directory.CreateDirectory(output);
        var app = new App();
        app.InitializeComponent();
        var remote = new InstalledApp(@"D:\示例\GameViewer\bin\GameViewer.exe","UU 远程");
        var dialog = new AppPicker([remote],null);
        dialog.SetResults([remote,new InstalledApp(@"C:\Example\WinStore.App.exe","Microsoft Store",InstalledApps.StoreId),
            new InstalledApp(@"D:\示例\Editor\Editor.exe","Editor",Shortcut:@"C:\Example\Editor.lnk")]);
        dialog.Query.Text="uu远程";
        Require(dialog.Results.Items.Count==1 && dialog.Choose.Content.ToString()=="选中","find existing app");
        dialog.Query.Text="微软商店";
        Require(dialog.Results.Items.Count==1 && dialog.Choose.Content.ToString()=="添加","find store app");
        dialog.Query.Text="not-present";
        Require(!dialog.Choose.IsEnabled,"no stale selection");
        dialog.Query.Text="";
        var pickerPanel = (FrameworkElement)dialog.Content;
        pickerPanel.Measure(new Size(620,480));
        pickerPanel.Arrange(new Rect(0,0,620,480));
        pickerPanel.UpdateLayout();
        Require(dialog.Results.ActualHeight>200 && dialog.Choose.ActualWidth>=84,"picker layout");
        var pickerPreview = new RenderTargetBitmap(620,480,96,96,PixelFormats.Pbgra32);
        pickerPreview.Render(pickerPanel);
        var pngPreview = new PngBitmapEncoder();
        pngPreview.Frames.Add(BitmapFrame.Create(pickerPreview));
        using (var file=File.Create(Path.Combine(output,"picker.png"))) pngPreview.Save(file);
        Require(MainWindow.MayStartSavedRoute(true,true,false,false,null,true),"resume verified selection");
        Require(!MainWindow.MayStartSavedRoute(true,true,false,false,"ui_manual_killswitch",true) &&
            !MainWindow.MayStartSavedRoute(true,true,false,false,null,false) &&
            !MainWindow.MayStartSavedRoute(true,true,false,true,null,true) &&
            !MainWindow.MayStartSavedRoute(true,true,true,false,null,true) &&
            !MainWindow.MayStartSavedRoute(false,true,false,false,null,true) &&
            !MainWindow.MayStartSavedRoute(true,false,false,false,null,true),"unsafe resume");
        var win = new MainWindow();
        T Get<T>(string key) where T : FrameworkElement => (T)win.FindName(key);
        foreach (var key in new[]{"FirstHopBox","FinalHopBox","ExpectedExitBox"})
            Require(Get<TextBox>(key).Text.Length==0,"Pre-filled route input "+key);
        foreach (var key in new[]{"OptDeliverToSharedCheck","UninstallDeleteAccountCheck","UninstallDeleteFilesCheck","UninstallRemoveWfpCheck"})
            Require(Get<CheckBox>(key).IsChecked == false, "automatic destructive choice: "+key);
        Require(win.Title == "Claude Zone" && win.Icon != null, "window brand");
        Require(Get<TextBox>("WorkspaceIdTextBox").Text == "WindowsUser" && Get<TextBox>("WorkUserTextBox").Text == "ClaudeUser", "setup defaults");
        Require(!Get<Expander>("NameOptions").IsExpanded && !Get<Expander>("RouteAdvanced").IsExpanded, "hide advanced setup");
        var command = MainWindow.ElevatedTool("ClaudeZone.Cli.exe", "desktop-configure", @"D:\Shared Test\", "");
        Require(command.Verb == "runas" && command.ArgumentList.Count == 3 && command.ArgumentList[1] == @"D:\Shared Test\", "literal argument handling");
        win.ImportNodes("https://example.com/subscription?token=example");
        Require(Get<TextBox>("FirstHopBox").Text.Length == 0, "subscription URL is not a proxy");
        win.ImportNodes("https://sample:example@node.example.com:8888#Example");
        Require(Get<TextBox>("FirstHopBox").Text == "https://node.example.com:8888" && !Get<ComboBox>("ImportedNodes").Text.Contains("sample:"), "auto-select single node without showing login");
        win.ImportNodes("https://one.example.com:443#Tokyo\nsocks5://two.example.com:1080#Osaka");
        var picker = Get<ComboBox>("ImportedNodes");
        Require(Get<TextBox>("FirstHopBox").Text.Length == 0, "no silent choice among nodes");
        picker.SelectedIndex = 1;
        Get<TextBox>("ExpectedExitBox").Text = "1.1.1.1";
        Get<TextBox>("FinalHopBox").Text = "https://other.example.com";
        picker.SelectedIndex = 2;
        Require(Get<TextBox>("ExpectedExitBox").Text.Length == 0 && Get<TextBox>("FinalHopBox").Text.Length == 0 && Get<TextBox>("RouteNameBox").Text == "Osaka", "changing node clears old exit and chain");
        win.ImportNodes("https://example.com/sub?token=sample");
        Require(picker.SelectedIndex == 2 && !Get<TextBlock>("ImportNote").Text.Contains("sample"), "failed read replaced selection or leaked link");
        Get<ComboBox>("UpstreamNodes").SelectedIndex = 1;
        Require(Get<TextBox>("FirstHopBox").Text == "https://one.example.com:443" && Get<TextBox>("FinalHopBox").Text == "socks5://two.example.com:1080", "order of two hops");
        Get<ComboBox>("UpstreamNodes").SelectedIndex = 0;
        win.ImportNodes("HTTP/HTTPS：exit.example:3128:demo:sample");
        win.ImportNodes("http://first.example:8888#Front\nsocks5://second.example:1080#Backup", true);
        var via = Get<ComboBox>("UpstreamNodes");
        Require(via.SelectedIndex == -1 && Get<TextBox>("FirstHopBox").Text == "", "multiple front nodes require a choice");
        via.SelectedIndex = 1;
        Require(Get<TextBox>("FirstHopBox").Text == "http://first.example:8888" && Get<TextBox>("FinalHopBox").Text == "http://exit.example:3128", "explicit front with HTTP exit");
        win.ImportNodes("http://first.example:8888#Front\nsocks5://second.example:1080#Backup", true);
        Require(via.SelectedIndex == 1, "unchanged selection survives refresh");
        win.ImportNodes("http://changed.example:8888#Front\nsocks5://second.example:1080#Backup", true);
        Require(via.SelectedIndex == -1 && Get<TextBox>("FinalHopBox").Text == "", "same name must not restore changed route");
        win.ImportNodes("socks5://only.example:1080#Only", true);
        Require(via.SelectedIndex == 1 && !Get<TextBlock>("ChainPath").Text.Contains("sample"), "one valid front is selected without showing secrets");
        win.ImportNodes("proxies: [{type: http, name: A, server: a.example, port: 8080}, {type: socks5, name: B, server: b.example, port: 1080, dialer-proxy: A}]");
        picker.SelectedIndex = 2;
        via.SelectedIndex = 0;
        Require(via.SelectedIndex == 1 && Get<TextBox>("FinalHopBox").Text == "socks5://b.example:1080", "declared upstream cannot silently disappear");
        var source = Get<ComboBox>("NodeSource");
        source.SelectedIndex = 2;
        Require(Get<StackPanel>("ManualFields").Visibility == Visibility.Visible && Get<StackPanel>("SubscriptionFields").Visibility == Visibility.Collapsed, "manual fields");
        source.SelectedIndex = 0;
        win.ImportNodes("https://one.example.com:443#Tokyo\nsocks5://two.example.com:1080#Osaka");
        picker.SelectedIndex = 2;
        Get<TextBlock>("SetupStatus").Text = "账户名可用，共享文件夹已检查。";
        Get<TextBlock>("EmptyNodes").Visibility = Visibility.Collapsed;
        Get<Button>("StopNodeButton").Visibility = Get<Button>("EmergencyButton").Visibility = Visibility.Collapsed;
        Get<ListBox>("SavedProfilesList").Items.Add("日常办公");
        Get<ListBox>("SavedRoutesList").Items.Add("示例线路 01");
        Get<ListBox>("ExposedLocationsList").Items.Add(@"D:\Example  ·  普通账户可读");
        Get<TextBlock>("SidebarServiceStateText").Text="策略服务已连接，等待验证";
        Get<TextBlock>("CoworkBoundaryText").Text="示例：本机应用已安装，云端任务尚未验证。";
        foreach (var label in new[]{"Google Chrome · 已安装", "Claude Desktop · 已安装", "Claude Code · 已安装"}) Get<ListBox>("AppsStatusList").Items.Add(label);
        Get<DataGrid>("VerifyGrid").ItemsSource=Enumerable.Range(1,10).Select(n=>new { CategoryCode=n.ToString("00"), Title="示例检查", StatusLabel="待确认", EvidenceSource="合成样本", Summary="未执行真实网络检查。" }).ToArray();
        Get<TextBlock>("EnvPreviewSummaryText").Text="示例预览 · 1 项更改。确认后才会应用。";

        Get<TextBlock>("HeaderLiveStatus").Text="离屏验证 · 合成数据 · Windows 11";
        Get<TextBlock>("HomeCurrentAccount").Text="Synthetic";
        Get<TextBlock>("HomeCurrentTz").Text="UTC";
        Get<TextBlock>("EnvironmentName").Text="日常环境";
        Get<TextBlock>("OsName").Text="Windows 11";
        Get<TextBlock>("Initial").Text="S";
        Get<TextBlock>("GateSummary").Text="专用应用待验证";
        Get<TextBlock>("LaunchGateStatusText").Text="先准备专用账户和共享文件夹。";
        Get<Button>("LaunchChromeVerifyBtn").IsEnabled=true;
        foreach (var (key, text, brush) in new (string,string,string)[] {
            ("CardAccountStatus","账户已绑定","SuccessBrush"),("CardNetworkStatus","待验证","WarnBrush"),
            ("CardEnvStatus","校时正常","SuccessBrush"),("CardAppStatus","已安装 3 / 3","SuccessBrush"),
            ("ServiceValue","● 运行中","SuccessBrush"),("NetworkValue","Wi-Fi · 示例网络","TextPrimaryBrush"),
            ("InternetValue","已连通","SuccessBrush"),("PermitValue","● 待验证","WarnBrush"),
            ("RouteValue","示例线路 01","TextPrimaryBrush"),("TimeValue","14:32:08","TextPrimaryBrush") })
        {
            var block=Get<TextBlock>(key);
            block.Text=text;
            block.SetResourceReference(TextBlock.ForegroundProperty,brush);
        }
        Require(!Get<Button>("ApplyEnvConfirmedBtn").IsEnabled, "apply before preview");
        var tokyo = LocaleTemplateCatalog.MatchStrict(null, "JP", null).Matched!;
        Get<ComboBox>("TemplateCombo").SelectedItem = tokyo;
        Get<TextBox>("OutletCountryBox").Text = "JP";
        Get<TextBlock>("HomeTargetTemplate").Text = "跟随线路  ·  Asia/Tokyo";
        win.ShowRegionTarget(tokyo, false, true, "ja-JP", true, false, false);
        Require(Get<CheckBox>("KeepUsLoginKbdCheck") is {Visibility:Visibility.Visible, IsChecked:true} &&
            Get<Button>("InstallPackButton").Visibility==Visibility.Collapsed, "work account keyboard and installed pack");
        win.ShowRegionTarget(tokyo, true, false, "ja-JP", null, false, false);
        Require(Get<Button>("InstallPackButton").Visibility==Visibility.Collapsed, "unknown language pack");
        win.ShowRegionTarget(tokyo, true, false, "ja-JP", false, false, true);
        Require(Get<Button>("InstallPackButton").Visibility==Visibility.Collapsed, "undetermined region");
        win.ShowRegionTarget(tokyo, true, false, "ja-JP", false, false, false);
        Require(Get<TextBlock>("AccountRegionTitle").Text.Contains("ClaudeUser  ·  日语（ja-JP）") &&
            Get<Button>("InstallPackButton").Visibility==Visibility.Visible &&
            Get<CheckBox>("KeepUsLoginKbdCheck").Visibility==Visibility.Collapsed, "admin missing Japanese language pack");
        Get<Button>("ApplyEnvConfirmedBtn").IsEnabled=true;
        Get<Button>("ApplyEnvConfirmedBtn").Content="应用整机设置";
        Get<WrapPanel>("SelectionActions").Visibility = Visibility.Visible;
        var grid=Get<DataGrid>("EnvDiffGrid");
        Get<TextBlock>("EnvPreviewSummaryText").Text="应用所选地区 · 3 项更改。时区会影响所有账户。语言和地区在专用账户中应用。";
        EnvDiffRowViewModel Sample(string title, string from, string to, string note) => new() {
            FieldKey="Test", DisplayName=title, ScopeLabel="整机系统", CurrentValue=from, TargetValue=to,
            EffectLabel="立即生效", RiskNotice=note, Selected=true };
        grid.ItemsSource = new[]{ Sample("系统时区（含原生夏令时）","China Standard Time","Tokyo Standard Time","所有账户共用时区，主账户的时钟也会变化。"),
            Sample("按城市自动调整时间","已关闭","已启用","按所选城市的规则调整，无夏令时的地区不会拨钟。"),
            Sample("自动设置时区","自动","已关闭","防止系统自动改回原时区，保留自动校时。") };
        var banner=Get<Border>("EditionAlertBanner");
        var title=Get<TextBlock>("EditionAlertTitle");
        var detail=Get<TextBlock>("EditionAlertDetail");
        void Banner(bool blocked)
        {
            banner.Visibility=blocked ? Visibility.Visible : Visibility.Collapsed;
            title.Text=blocked ? "单语言系统提示" : "系统版本已通过体检";
            detail.Text="示例说明文字 · 未调用真实系统检查";
            banner.SetResourceReference(Border.BackgroundProperty, blocked?"DangerSoftBrush":"SuccessSoftBrush");
            banner.SetResourceReference(Border.BorderBrushProperty, blocked?"DangerBrush":"SuccessBrush");
            title.SetResourceReference(TextBlock.ForegroundProperty, blocked?"DangerBrush":"SuccessBrush");
        }
        Banner(false);
        var root=(FrameworkElement)win.Content;
        win.Content=null;
        var host=new Border{Child=root};
        TextElement.SetFontFamily(host,win.FontFamily);
        TextElement.SetFontSize(host,win.FontSize);
        host.SetResourceReference(Border.BackgroundProperty,"AppBgBrush");
        host.SetResourceReference(TextElement.ForegroundProperty,"TextPrimaryBrush");
        var checks=new List<object>();
        var frames=new List<string>();
        var show=typeof(MainWindow).GetMethod("ShowPage",BindingFlags.NonPublic|BindingFlags.Instance)!;
        Get<TextBlock>("VersionTitle").Text = "软件更新   ·   v"+BuildInfo.CandidateVersion;
        Get<CheckBox>("AutoUpdates").IsChecked = true;
        var guideFile=System.IO.Path.Combine(System.IO.Path.GetTempPath(),Guid.NewGuid()+".txt");
        try
        {
            MainWindow.ExportGuide(guideFile);
            var guide=System.IO.File.ReadAllText(guideFile);
            Require(new[]{BuildInfo.CandidateVersion,"确认并部署","权限边界","修复报告","Issue"}.All(guide.Contains),"offline manual");
            try { MainWindow.ExportGuide(guideFile); throw new InvalidOperationException("guide overwritten"); }
            catch (System.IO.IOException) { Require(System.IO.File.ReadAllText(guideFile)==guide,"preserve existing file"); }
        }
        finally { System.IO.File.Delete(guideFile); }
        var sampleRelease = new ZoneRelease("example/desktop","v0.6.0","改进账户切换提示和网络检查。", "ClaudeZone-Setup-0.6.0-win-x64.exe",123,null);
        win.DisplayRelease(sampleRelease);
        Get<Button>("NewVersion").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Require(Get<RadioButton>("NavSettings").IsChecked == true && Get<Button>("DownloadUpdate").Visibility == Visibility.Visible,"update navigation");
        win.DisplayRelease(null);
        Require(Get<Button>("NewVersion").Visibility == Visibility.Collapsed,"stale release");
        win.DisplayRelease(sampleRelease);
        string[] nav=["NavHome","NavAccounts","NavNetwork","NavEnv","NavSettings"];
        for (var section=0;section<nav.Length;section++)
        {
            show.Invoke(win,[section]);
            Get<Button>("SectionNext").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Require(Get<ScrollViewer>("Page"+((section+1)%nav.Length)).Visibility==Visibility.Visible,"next section "+section);
        }
        Get<RadioButton>("NavAccounts").Visibility=Visibility.Collapsed;
        Get<Button>("SectionNext").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Require(Get<ScrollViewer>("Page2").Visibility==Visibility.Visible,"skip hidden account setup");
        Get<RadioButton>("NavAccounts").Visibility=Visibility.Visible;
        Get<StackPanel>("PackBoard").Visibility=Visibility.Visible;
        Get<ProgressBar>("PackProgress").Value=63;
        Get<Button>("PausePack").Visibility=Visibility.Visible;
        Get<TextBlock>("PackDetail").Text=new ClaudeZone.Core.TransferStatus(60<<20,95<<20,16,4.3*1048576).Summary;
        Get<StackPanel>("UpdateBoard").Visibility=Visibility.Visible;
        Get<ProgressBar>("UpdateProgress").Value=37;
        Get<TextBlock>("UpdateDetail").Text=new ClaudeZone.Core.TransferStatus(37<<20,100<<20,16,4.3*1048576).Summary;
        void Theme(bool dark)
        {
            ThemeManager.ApplyTheme(dark);
            Get<TextBlock>("ThemeGlyph").Text=dark ? "\uE706" : "\uE708";
            // The detached tree does not receive application-level broadcasts.
            foreach (System.Collections.DictionaryEntry entry in app.Resources)
                if (entry.Value is Brush) host.Resources[entry.Key]=entry.Value;
        }
        void Check(string frame,string name,TextBlock text,Brush background)
        {
            var fg=((SolidColorBrush)text.Foreground).Color;
            var bg=((SolidColorBrush)background).Color;
            var a=Luminance(fg);
            var b=Luminance(bg);
            var ratio=(Math.Max(a,b)+.05)/(Math.Min(a,b)+.05);
            var source=DependencyPropertyHelper.GetValueSource(text,TextBlock.ForegroundProperty).BaseValueSource;
            Require(fg.A==255 && bg.A==255 && ratio>=4.5,$"{frame} {name} {fg}/{bg} {ratio}");
            checks.Add(new {frame,name,foreground=fg.ToString(),background=bg.ToString(),ratio,source=source.ToString()});
        }
        void Frame(int idx,string suffix,int width=1180,int height=780,int dpi=96,bool end=false)
        {
            show.Invoke(win,[idx]);
            Require(Get<RadioButton>(nav[idx]).IsChecked==true, "navigation");
            var page=Get<ScrollViewer>("Page"+idx);
            var id=$"page{idx}-{(ThemeManager.IsDark?"dark":"day")}-{suffix}";
            host.Width=width;
            host.Height=height;
            host.Measure(new Size(width,height));
            host.Arrange(new Rect(0,0,width,height));
            host.UpdateLayout();
            if (end) page.ScrollToBottom(); else page.ScrollToTop();
            page.UpdateLayout();
            var lastNav=Get<RadioButton>("NavSettings");
            Require(lastNav.TranslatePoint(new Point(lastNav.ActualWidth,0),host).X <= Get<Button>("NewVersion").TranslatePoint(new Point(),host).X+1, "update badge overlaps navigation");
            if (idx==3)
            {
                var scroller=Visuals<ScrollViewer>(grid).First();
                if (end) scroller.ScrollToRightEnd(); else scroller.ScrollToLeftEnd();
                host.UpdateLayout();
                if (end) Require(scroller.HorizontalOffset>0 && scroller.HorizontalOffset>=scroller.ScrollableWidth-1,$"grid end: {scroller.HorizontalOffset} / {scroller.ScrollableWidth}, viewport={scroller.ViewportWidth}");
            }
            if (end) Require(page.VerticalOffset>=page.ScrollableHeight-1,"page end");
            if (idx==0)
            {
                Require(page.ScrollableHeight < 1 && page.ComputedVerticalScrollBarVisibility != Visibility.Visible,"home overflow");
                foreach (var key in new[] {"LauncherPanel", "SafetyPanel", "HeroActions"})
                {
                    var panel=Get<FrameworkElement>(key);
                    var pos=panel.TranslatePoint(new Point(),page);
                    Require(pos.Y>=0 && pos.Y+panel.ActualHeight<=page.ActualHeight+1, "clipped "+key);
                }
                Check(id,"Title",title,banner.Background);
                Check(id,"Detail",detail,banner.Background);
            }
            if (idx is 1 or 3)
            {
                var box=Get<ComboBox>(idx==1?"ModeCombo":"TemplateCombo");
                var bd=(Border)box.Template.FindName("Frame",box);
                var content=(ContentPresenter)box.Template.FindName("SelectedValue",box);
                var text=Visuals<TextBlock>(content).First();
                Require(!string.IsNullOrWhiteSpace(text.Text) && box.SelectedIndex>=0 && text.ActualWidth>0,"selection");
                Check(id,box.Name,text,bd.Background);
            }
            DependencyObject activePanel = idx == 4
                ? new[] { "GeneralSettings", "PrivacySettings", "ProfilesSettings" }.Select(Get<StackPanel>)
                    .Single(p => p.Visibility == Visibility.Visible)
                : page;
            var buttons = Visuals<Button>(activePanel).Where(x => x.Style == app.Resources["PrimaryBtn"] ||
                x.Style == app.Resources["DangerBtn"]).ToArray();
            Require(buttons.Length>0 && buttons.All(x=>x.ActualWidth>0 && x.ActualHeight>0),"button layout");
            foreach (var btn in buttons.Where(x=>x.IsEnabled))
            {
                var bd=(Border)btn.Template.FindName("Bd",btn);
                Check(id,btn.Style==app.Resources["PrimaryBtn"]?"Primary":"Danger",Visuals<TextBlock>(bd).First(),bd.Background);
            }
            Require(!win.IsVisible && !win.IsLoaded && PresentationSource.FromVisual(host)==null,"unexpected live UI");
            var bitmap=new RenderTargetBitmap(width*dpi/96,height*dpi/96,dpi,dpi,PixelFormats.Pbgra32);
            bitmap.Render(host);
            var encoder=new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            using var file=new FileStream(Path.Combine(output,id+".png"),FileMode.CreateNew);
            encoder.Save(file);
            frames.Add(id);
        }
        Require(win.FindName("BrowserObservedIpBox") == null && win.FindName("ConfirmBrowserExitBtn") == null, "manual browser workflow");
        foreach (var dark in new[]{false,true})
        {
            Theme(dark);
            for (var i=0;i<nav.Length;i++) Frame(i,"normal");
            foreach (var i in new[]{0,1,3,4})
            {
                Frame(i,"narrow",920,640);
                Frame(i,"sim150",dpi:144);
            }
            var preview = Get<TextBlock>("EnvPreviewSummaryText");
            var oldPreview = preview.Text;
            preview.Text = MainWindow.ReloginSteps("ClaudeUser");
            Frame(3,"end",920,640,end:true);
            Require(preview.ActualHeight > 55 && preview.Text.Contains("注销"), "relogin instructions");
            preview.Text = oldPreview;
            Get<ComboBox>("BrowserChoice").SelectedIndex = 1;
            Require(Get<TextBlock>("BrowserTitle").Text.Contains("Edge"), "Edge selection");
            Frame(4,"end",920,640,end:true);
            Get<ComboBox>("BrowserChoice").SelectedIndex = 0;
            Get<Button>("OpenPrivacyButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Require(Get<RadioButton>("NavSettings").IsChecked == true && Get<StackPanel>("PrivacySettings").Visibility == Visibility.Visible, "privacy shortcut");
            Frame(4,"privacy");
            Frame(4,"privacy-narrow",920,640,end:true);
            Get<RadioButton>("ProfilesTab").IsChecked = true;
            Require(Get<StackPanel>("ProfilesSettings").Visibility == Visibility.Visible && Get<StackPanel>("PrivacySettings").Visibility == Visibility.Collapsed, "profile tab");
            Frame(4,"profiles",920,640);
            Get<Button>("NewVersion").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Require(Get<StackPanel>("GeneralSettings").Visibility == Visibility.Visible, "return to updates");
            var panel = Get<Border>("BrowserPanel");
            panel.Visibility = Visibility.Visible;
            Get<TextBlock>("MeasuredExitDisplayText").Text = "浏览器自动检查  ·  线路出口 192.0.2.1";
            Get<TextBlock>("BrowserConfirmStatusText").Text = "实测 192.0.2.1 · ja · Asia/Shanghai。时区应为 Asia/Tokyo。";
            Get<Button>("RetryBrowserBtn").Visibility = Visibility.Visible;
            Get<TextBlock>("AppTrafficTime").Text = "示例 · 14:23:01";
            Get<TextBlock>("DesktopTraffic").Text = "观察到连接 Zone 网关";
            Get<TextBlock>("EmbeddedTraffic").Text = "未检测到本地组件运行";
            Get<TextBlock>("CodeTraffic").Text = "当前账户未检测到";
            Get<TextBlock>("ServiceTraffic").Text = "运行中，暂未看到连接";
            Frame(2,"browser",920,640,end:true);
            Get<WrapPanel>("RuleControls").Visibility=Visibility.Visible;
            Get<TextBlock>("AccountProxyState").Text="Claude 和专用浏览器仅走 Zone。其他应用的规则会在重连时自动核对。选“跟随 Zone”并保存可取消规则。";
            Get<TextBlock>("AppConnection").Text="跟随 Zone · 观察到连接 Zone 网关";
            Get<TextBlock>("ImageLocation").Text=@"C:\Program Files\Example\Example.exe";
            Frame(2,"network-owner",920,640,end:true);
            Require(Get<ComboBox>("AppPolicy").ActualWidth >= 150,"network policy width");
            Get<WrapPanel>("RuleControls").Visibility=Visibility.Collapsed;
            Get<Button>("OpenNetworkApp").Visibility=Get<CheckBox>("UseAccountProxy").Visibility=Visibility.Visible;
            Get<TextBlock>("AccountProxyState").Text="已设置本账户代理 · 127.0.0.1:18443";
            Frame(2,"network-account",920,640,end:true);
            Get<Button>("OpenNetworkApp").Visibility=Get<CheckBox>("UseAccountProxy").Visibility=Visibility.Collapsed;
            Require(panel.ActualHeight > 0 && Get<Button>("RetryBrowserBtn").ActualWidth > 0, "browser check panel");
            panel.Visibility = Visibility.Collapsed;
            Banner(true);
            Frame(0,"blocked");
            Banner(false);
        }
        Theme(false);
        source.SelectedIndex = 2;
        Get<TextBox>("ManualHost").Text = "exit.example";
        Get<TextBox>("ManualPort").Text = "3128";
        Get<TextBox>("ManualUser").Text = "example";
        Get<PasswordBox>("ManualPassword").Password = "example";
        Get<Button>("UseManualChain").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Require(Get<Expander>("ChainOptions").IsExpanded && Get<TextBox>("FirstHopBox").Text == "", "manual chain starts pending");
        win.ImportNodes("socks5://one.example:1080#东京\nsocks5://two.example:1080#大阪", true);
        via.SelectedIndex = 1;
        Require(Get<TextBox>("FinalHopBox").Text == "http://exit.example:3128", "manual HTTP exit preserved");
        Frame(2,"chain",1180,980);
        Frame(2,"chain-narrow",920,740);
        Get<PasswordBox>("UpstreamInput").Password = "https://provider.example/sub";
        Require(Get<TextBox>("FirstHopBox").Text == "", "new upstream input blocks stale route");
        via.SelectedIndex = 2;
        Get<TextBox>("ManualPort").Text = "8128";
        Require(Get<TextBox>("FirstHopBox").Text == "" && Get<TextBox>("FinalHopBox").Text == "", "manual edit invalidates both hops");
        Theme(false);
        Frame(0,"return");
        Require(File.ReadAllBytes(Path.Combine(output,"page0-day-normal.png"))
            .SequenceEqual(File.ReadAllBytes(Path.Combine(output,"page0-day-return.png"))),"day roundtrip");
        show.Invoke(win,[1]);
        var entry = win.RequestPasswordAsync("新建 Windows 标准账户：ClaudeUser\n共享文件夹：D:\\ClaudeZoneShared\n\n将设置文件夹权限、限制新账户联网并启动工作区服务。");
        var first = Get<PasswordBox>("SetupPassword");
        var second = Get<PasswordBox>("SetupRepeat");
        void Press(string name) => Get<Button>(name).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        host.Width = 920; host.Height = 640;
        host.Measure(new Size(920,640)); host.Arrange(new Rect(0,0,920,640)); host.UpdateLayout();
        var commit = Get<Button>("SetupCommit");
        Require(commit.ActualWidth > 0 && commit.TranslatePoint(new Point(),host).Y + commit.ActualHeight <= 640, "confirm clipped");
        first.Password = second.Password = "abc";
        Press("SetupCommit");
        Require(!entry.IsCompleted, "short password accepted");
        first.Password = "sample1"; second.Password = "sample2";
        Press("SetupCommit");
        Require(!entry.IsCompleted && second.Password.Length == 0, "different passwords accepted");
        Press("SetupBack");
        Require(entry.IsCompletedSuccessfully && entry.Result == null && first.Password.Length == 0, "cancel retained password");
        entry = win.RequestPasswordAsync("example");
        first.Password = second.Password = "sample3";
        Press("SetupCommit");
        Require(entry.IsCompletedSuccessfully && entry.Result is { Length: 7 } && first.Password.Length + second.Password.Length == 0, "confirmation");
        Array.Clear(entry.Result!);
        var result=new {version=BuildInfo.CandidateVersion,commit=BuildInfo.CommitSha,mode="offscreen",frames,checks};
        File.WriteAllText(Path.Combine(output,"ui.json"),JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true}));
        Console.WriteLine($"PASS WPF {frames.Count} frames, {checks.Count} contrast checks, no live window");
    }
}
