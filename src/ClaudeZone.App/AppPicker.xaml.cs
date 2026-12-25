using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ClaudeZone.Core.Apps;
using Microsoft.Win32;

namespace ClaudeZone.App;

public partial class AppPicker : Window
{
    private sealed record Row(InstalledApp App,string State);
    private readonly HashSet<string> _added;
    private readonly string? _workSid;
    private InstalledApp[] _apps = [];
    internal InstalledApp? Choice { get; private set; }

    internal AppPicker(IEnumerable<InstalledApp> added,string? workSid)
    {
        _added = added.Select(x=>x.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        _workSid = workSid;
        InitializeComponent();
        Loaded += Scan;
    }

    private async void Scan(object sender,RoutedEventArgs e)
    {
        Query.Focus();
        Refresh.IsEnabled = Results.IsEnabled = Choose.IsEnabled = false;
        Count.Text = "正在扫描…";
        try
        {
            var apps = await Task.Run(()=>InstalledApps.Scan(_workSid));
            if (!IsVisible) return;
            SetResults(apps);
        }
        catch (Exception) { Count.Text="扫描失败，可重试或浏览本机"; Refresh.IsEnabled=true; }
    }

    internal void SetResults(InstalledApp[] apps)
    {
        _apps = apps;
        Refresh.IsEnabled = Results.IsEnabled = true;
        Filter(this,new RoutedEventArgs());
    }

    private void Filter(object sender,RoutedEventArgs e)
    {
        if (Results == null || !Results.IsEnabled) return;
        var term = Query.Text.Trim();
        var rows = _apps.Where(a=>a.Matches(term)).Select(a=>new Row(a,_added.Contains(a.Key)?"已添加":"")).ToArray();
        Results.ItemsSource = rows;
        Count.Text = rows.Length == 0 ? "没有匹配的应用" : $"{rows.Length} 个入口";
        if (rows.Length > 0) { Results.SelectedIndex=0; Results.ScrollIntoView(rows[0]); }
    }

    private void Selected(object sender,SelectionChangedEventArgs e)
    {
        Choose.IsEnabled = Results.SelectedItem is Row;
        Choose.Content = Results.SelectedItem is Row { State:"已添加" } ? "选中" : "添加";
    }

    private void DoubleClick(object sender,MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject d && ItemsControl.ContainerFromElement(Results,d) is ListBoxItem) Accept(sender,e);
    }

    private void Accept(object sender,RoutedEventArgs e)
    {
        if (!Choose.IsEnabled || Results.SelectedItem is not Row row) return;
        Choice=row.App;
        DialogResult=true;
    }

    private void Browse(object sender,RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter="应用程序|*.exe",CheckFileExists=true };
        if (dlg.ShowDialog(this)!=true) return;
        try { Choice=InstalledApps.FromFile(dlg.FileName); }
        catch (SystemException) { Choice=null; }
        if (Choice == null) { Count.Text="请选择本机磁盘上的 EXE 原文件"; return; }
        DialogResult=true;
    }
}
