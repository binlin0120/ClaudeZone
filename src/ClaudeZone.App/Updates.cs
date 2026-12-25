using ClaudeZone.Core;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private sealed record UpdateOptions(string Repository, bool Automatic);
    private UpdateOptions _updates = new(GitHubUpdates.OfficialRepository,true);
    private string UpdatePath => Path.Combine(_appDataDir,"updates.json");
    private readonly DispatcherTimer _updateTimer = new() { Interval = TimeSpan.FromHours(6) };
    private ZoneRelease? _release;
    private bool _checking;

    internal static void ExportGuide(string path)
    {
        using var guide = typeof(MainWindow).Assembly.GetManifestResourceStream("ClaudeZone.Guide.md")
            ?? throw new FileNotFoundException();
        using var output = new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        guide.CopyTo(output);
    }

    private void DownloadGuide_Click(object sender,RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title="保存使用说明", FileName=$"ClaudeZone-{BuildInfo.CandidateVersion}-使用说明",
            Filter="文本文件（记事本）|*.txt|Markdown 文件|*.md", AddExtension=true, OverwritePrompt=false
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            if (Path.GetExtension(dialog.FileName).ToLowerInvariant() is not (".txt" or ".md"))
            { GuideStatus.Text="请使用 .txt 或 .md 文件名。"; return; }
            ExportGuide(dialog.FileName);
            GuideStatus.Text="已保存至："+dialog.FileName;
        }
        catch (IOException) when (File.Exists(dialog.FileName)) { GuideStatus.Text="已有同名文件，请换一个文件名。"; }
        catch (Exception) { GuideStatus.Text="未能保存，请换到自己的文档文件夹再试。"; }
    }

    private void InitUpdates()
    {
        VersionTitle.Text = "软件更新   ·   v" + BuildInfo.CandidateVersion;
        try
        {
            if (File.Exists(UpdatePath) && JsonSerializer.Deserialize<UpdateOptions>(File.ReadAllText(UpdatePath)) is { Repository: not null } stored)
                _updates = stored with { Repository=GitHubUpdates.ResolveRepository(stored.Repository) };
        }
        catch (Exception e) { Debug.WriteLine(e.GetType().Name); }
        RepositoryBox.Text = _updates.Repository;
        AutoUpdates.IsChecked = _updates.Automatic;
        UpdateState.Text = GitHubUpdates.ValidRepository(_updates.Repository) ? "只检查正式版，安装前由你确认。" : "尚未配置更新来源。请填写官方 GitHub 仓库。";
        _updateTimer.Tick += (_,_) => AutoCheck();
        _updateTimer.Start();
        AutoCheck();
    }
    private void AutoCheck()
    {
        if (_updates.Automatic && GitHubUpdates.ValidRepository(_updates.Repository)) _ = CheckUpdateAsync();
    }
    private void NewVersion_Click(object sender,RoutedEventArgs e) { OpenSettings(GeneralTab); }
    private void CheckUpdate_Click(object sender,RoutedEventArgs e) => _ = CheckUpdateAsync();
    private void SaveRepo_Click(object sender,RoutedEventArgs e)
    {
        var repo = GitHubUpdates.ResolveRepository(RepositoryBox.Text);
        if (repo.Length > 0 && !GitHubUpdates.ValidRepository(repo)) { UpdateState.Text = "请使用 用户名/仓库名 格式。"; return; }
        if (SaveOptions(_updates with { Repository=repo }))
        {
            RepositoryBox.Text = repo;
            DisplayRelease(null);
            UpdateSource.IsExpanded = false;
            _ = CheckUpdateAsync();
        }
    }
    private void AutoUpdates_Click(object sender,RoutedEventArgs e)
    {
        if (SaveOptions(_updates with { Automatic = AutoUpdates.IsChecked == true })) AutoCheck();
        AutoUpdates.IsChecked = _updates.Automatic;
    }
    private bool SaveOptions(UpdateOptions options)
    {
        try { SaveJson(UpdatePath, options); _updates = options; return true; }
        catch (Exception) { UpdateState.Text="无法保存设置，请检查当前账户的文件权限。"; return false; }
    }
    private static void SaveJson(string file, object value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var tmp = file+Guid.NewGuid().ToString("N")+".tmp";
        try { File.WriteAllText(tmp,JsonSerializer.Serialize(value)); File.Move(tmp,file,true); }
        finally { File.Delete(tmp); }
    }
    internal void DisplayRelease(ZoneRelease? release)
    {
        _release=release;
        NewVersion.Visibility=ReleasePage.Visibility=release == null ? Visibility.Collapsed : Visibility.Visible;
        DownloadUpdate.Visibility=release?.FileName == null ? Visibility.Collapsed : Visibility.Visible;
        if (release != null)
        {
            NewVersion.ToolTip = "查看更新 · " + release.Tag;
            UpdateState.Text = $"发现新版 {release.Tag}  ·  {release.Repository}" +
                (release.FileName == null ? "  ·  缺少可校验的安装包，请查看发布页。" : "") + "\n" + release.Notes;
        }
    }
    private void BusyUpdate(bool busy)
    {
        _checking=busy;
        CheckUpdateButton.IsEnabled=DownloadUpdate.IsEnabled=UpdateSource.IsEnabled=AutoUpdates.IsEnabled=!busy;
    }
    private async Task CheckUpdateAsync()
    {
        if (_checking) return;
        if (!GitHubUpdates.ValidRepository(_updates.Repository))
        { UpdateState.Text="尚未配置更新来源。请填写官方 GitHub 仓库。"; UpdateSource.IsExpanded=true; return; }
        BusyUpdate(true);
        UpdateState.Text="正在检查 GitHub 正式版…";
        try
        {
            DisplayRelease(await GitHubUpdates.CheckAsync(_updates.Repository,_monitorLifetime.Token));
            if (_release == null) UpdateState.Text=$"当前无需更新  ·  上次检查 {DateTime.Now:MM-dd HH:mm}";
        }
        catch (Exception e) { UpdateState.Text = e is InvalidDataException ? e.Message : "检查未完成，请检查网络后重试。"; }
        finally { BusyUpdate(false); }
    }
    private void ReleasePage_Click(object sender,RoutedEventArgs e)
    {
        try { if (_release != null) Process.Start(new ProcessStartInfo(_release.Page){UseShellExecute=true}); }
        catch { UpdateState.Text="无法打开浏览器。"; }
    }
    private CancellationTokenSource? _updateTransfer;
    private DownloadControl? _updateControl;
    private void PauseUpdate_Click(object sender,RoutedEventArgs e)
    {
        if (_updateControl == null) return;
        _updateControl.Toggle();
        PauseUpdate.Content=_updateControl.Paused ? "继续" : "暂停";
    }
    private void CancelUpdate_Click(object sender,RoutedEventArgs e) => _updateTransfer?.Cancel();
    private async void DownloadUpdate_Click(object sender,RoutedEventArgs e)
    {
        if (_checking || _release is not { FileName:not null } release) return;
        var save = new Microsoft.Win32.SaveFileDialog { FileName=release.FileName, Filter="Windows 安装包|*.exe",Title="下载自 "+release.Repository, OverwritePrompt=false };
        BusyUpdate(true);
        try
        {
            if (save.ShowDialog(this)!=true) return;
            if (Path.GetFileName(save.FileName)!=release.FileName || File.Exists(save.FileName))
                throw new InvalidDataException("请选择未占用的位置，并保留发布的文件名。");
            UpdateState.Text="正在下载并核对文件大小和 SHA-256…";
            using var transfer=CancellationTokenSource.CreateLinkedTokenSource(_monitorLifetime.Token);
            _updateTransfer=transfer;
            _updateControl=new();
            PauseUpdate.Content="暂停";
            PauseUpdate.IsEnabled=true;
            UpdateBoard.Visibility=Visibility.Visible;
            UpdateDetail.Text="正在连接下载服务器…"; UpdateProgress.Value=0;
            var progress=new Progress<TransferStatus>(s=> { if(_updateTransfer==transfer) { PauseUpdate.IsEnabled=!s.Checking; UpdateDetail.Text=s.Summary; UpdateProgress.Value=s.Percent; } });
            var path=await GitHubUpdates.DownloadAsync(release,save.FileName,transfer.Token,progress,_updateControl);
            UpdateState.Text="安装包已校验。请在主账户运行一次，更新时会短暂断开线路。\n"+path;
            if (IsWorkDesktop || release.Repository!=GitHubUpdates.OfficialRepository || !IsLoaded ||
                MessageBox.Show(this,"安装包已校验，是否现在打开安装器？请先保存工作。更新会短暂断开线路，并尝试重新打开两个已登录账户中的 Zone。",
                    "Claude Zone 更新",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
            try
            {
                using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,81920,true);
                if (file.Length!=release.Size || !Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(file,transfer.Token))
                        .Equals(release.Digest,StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("文件发生变化，请重新下载。");
                if (!IsLoaded || transfer.IsCancellationRequested) return;
                Process.Start(new ProcessStartInfo(path) { UseShellExecute=false,WorkingDirectory=System.Environment.SystemDirectory })?.Dispose();
            }
            catch (System.ComponentModel.Win32Exception) { UpdateState.Text="无法打开安装器。请在主账户手动运行：\n"+path; }
        }
        catch (OperationCanceledException) { UpdateState.Text=_updateTransfer?.IsCancellationRequested==true ? "已取消下载，临时文件已清除。" : "下载超时，请重试。"; }
        catch (Exception ex) { UpdateState.Text=ex is InvalidDataException ? ex.Message : "下载未完成，请检查网络和目录权限后重试。"; }
        finally { _updateControl=null; _updateTransfer=null; UpdateBoard.Visibility=Visibility.Collapsed; BusyUpdate(false); }
    }
}
