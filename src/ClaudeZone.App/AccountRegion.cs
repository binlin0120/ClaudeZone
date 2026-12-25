using ClaudeZone.Core;
using System.Text.Json;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Windows;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Policy;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private string? _installingLanguage;
    private bool NeedsRegionChoice => TemplateCombo.SelectedItem == null ||
        (!_manualTemplate && _serviceRouteLeaseActive && string.IsNullOrWhiteSpace(_serviceObservedCountry));

    // Only a tie-breaker when the same verified route has no precise zone.
    private string? CityFile(string country)
    {
        if (!_serviceRouteLeaseActive || _serviceObservedCountry != country || _serviceRouteId == null || _serviceMeasuredExitIPv4 == null) return null;
        var key = JsonSerializer.SerializeToUtf8Bytes(new { _serviceRouteId, _serviceMeasuredExitIPv4, country });
        return Path.Combine(_appDataDir, "choices", "city-" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(key)) + ".json");
    }

    private RegionEnvironmentTemplate? RememberedCity(string country)
    {
        try
        {
            if (CityFile(country) is { } file && File.Exists(file) && JsonSerializer.Deserialize<string>(File.ReadAllText(file)) is { } id &&
                LocaleTemplateCatalog.FindById(id) is { } city && city.CountryCode == country) return city;
        }
        catch (Exception) { /* Let the user choose again. */ }
        return null;
    }

    private void RememberCity(RegionEnvironmentTemplate city)
    {
        try { if (CityFile(city.CountryCode) is { } file) SaveJson(file, city.TemplateId); }
        catch (Exception) { EnvActionResultText.Text = "这次选择只在当前窗口生效。"; }
    }

    private void FollowExit_Click(object sender, RoutedEventArgs e)
    {
        var country = _serviceRouteLeaseActive ? _serviceObservedCountry : _suggestedCountry;
        if (country == null) { EnvActionResultText.Text = "请先连接并验证线路。"; return; }
        OutletCountryBox.Clear();
        OutletCityBox.Clear();
        _suggestedCountry = null;
        _manualTemplate = false;
        EnvActionResultText.Text = "";
        SuggestExitRegion(country, _lastServiceStatus?.LiveRoute.ObservedTimeZone, ignoreSaved: true);
        RebuildEnvironmentPreview(false);
    }

    private bool IsAccountTarget(string sid)
    {
        if (Bound) return _serviceBoundWorkSid == sid;
        if (_selectedMode == WorkspaceMode.SingleAccountSoft) return true;
        try { return ClaudeZone.Core.Accounts.WindowsAccountManager.ResolveLocalUserSid(WorkUserTextBox.Text.Trim()).Value == sid; }
        catch (Exception) { return false; }
    }

    private static string LanguageName(string tag) => tag switch
    {
        "ja-JP" => "日语", "en-US" => "美式英语", "en-GB" => "英式英语", "en-SG" => "英语（新加坡）",
        "zh-CN" => "简体中文", "de-DE" => "德语", "ko-KR" => "韩语", "zh-TW" => "繁体中文",
        "fr-FR" => "法语", "nl-NL" => "荷兰语", "es-ES" => "西班牙语", "it-IT" => "意大利语", _ => tag
    };

    internal void ShowRegionTarget(RegionEnvironmentTemplate template, bool admin, bool correctUser,
        string language, bool? installed, bool restore, bool blocked)
    {
        var name = _selectedMode == WorkspaceMode.SingleAccountSoft && !Bound ? "当前账户" : WorkUserTextBox.Text.Trim();
        var label = LanguageName(language);
        AccountRegionTitle.Text = restore ? "恢复日常环境" : $"{name}  ·  {label}（{language}）";
        AccountRegionDetail.Text = restore ? (admin ? "仅恢复整机设置。账户语言在原账户内恢复。" : "仅恢复本人账户的备份。") :
            $"区域格式 {template.CultureName}  ·  浏览器 {template.DisplayLanguageTag}  ·  {template.CurrencySymbol}";
        var locked = _edition?.IsSingleLanguageLocked == true;
        var installing = _installingLanguage != null;
        var canInstall = admin && !locked && !blocked && !restore && installed == false;
        InstallPackButton.Visibility = canInstall && !installing ? Visibility.Visible : Visibility.Collapsed;
        InstallPackButton.Content = $"安装{label}语言包";
        InstallPackButton.IsEnabled = !installing;
        KeepUsLoginKbdCheck.Visibility = !admin && correctUser && !restore && !blocked && template.IsNonUsPhysicalKeyboard
            ? Visibility.Visible : Visibility.Collapsed;
        PackStateText.Text = installing ? $"正在处理{LanguageName(_installingLanguage!)}语言包，请稍候…" :
            locked ? "当前 Windows 版本不支持切换显示语言。" :
            restore && admin ? "主账户的显示语言保持不变。" :
            installed == null ? "无法确认显示语言包，请在 Windows 语言设置中检查。" :
            !installed.Value ? (canInstall ? $"缺少{label}语言包。安装后主账户仍用原语言。" : $"请先在管理员账户安装{label}语言包，再刷新。") :
            admin || !correctUser ? $"语言包已就绪。登录 {name} 后在这里应用，主账户保留原语言。" :
            "语言包已就绪。只有更改显示语言时才需要注销并重新登录。";
        if (blocked && !restore)
        {
            AccountRegionTitle.Text = "请先选择目标地区";
            AccountRegionDetail.Text = $"出口地区：{_suggestedCountry}。请从左侧选择对应的城市。";
            PackStateText.Text = "选择后将显示语言、时区和区域格式。";
        }
    }

    private CancellationTokenSource? _packTransfer;
    private DownloadControl? _packControl;
    private void PausePack_Click(object sender,RoutedEventArgs e)
    {
        if (_packControl == null) return;
        _packControl.Toggle();
        PausePack.Content=_packControl.Paused ? "继续" : "暂停";
    }
    private void CancelPack_Click(object sender,RoutedEventArgs e)
    {
        _packTransfer?.Cancel();
        CancelPack.IsEnabled=PausePack.IsEnabled=false;
        PackDetail.Text="正在取消，请稍候…";
    }
    private async void InstallPack_Click(object sender, RoutedEventArgs e)
    {
        if (_installingLanguage != null || !Elevated() || _edition?.IsSingleLanguageLocked != false ||
            _currentPreviewPlan is not { IsRestoreToDaily: false } plan || NeedsRegionChoice ||
            LocaleTemplateCatalog.FindById(plan.TargetProfileId) is not { } template) return;
        var language=template.WindowsDisplayLanguage;
        if (WindowsEnvironmentInspector.HasDisplayLanguage(language)!=false) { RebuildEnvironmentPreview(false); return; }
        var build=System.Environment.OSVersion.Version.Build;
        var source=Path.Combine(_appDataDir,"language-packs",$"{build}-{language}.json");
        bool direct=false;
        if (MessageBox.Show(this,$"下载并安装{LanguageName(language)}显示语言包（{language}）。\n优先从微软分段下载，找不到可校验的地址时由 Windows 更新接管。\n主账户保留原语言。本次不额外请求语音、手写等功能。",
            "安装显示语言包",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes || _currentPreviewPlan!=plan) return;
        using var transfer=CancellationTokenSource.CreateLinkedTokenSource(_monitorLifetime.Token);
        _packTransfer=transfer;
        _installingLanguage=language;
        InstallPackButton.IsEnabled=false;
        InstallPackButton.Visibility=Visibility.Collapsed;
        PackBoard.Visibility=Visibility.Visible;
        CancelPack.IsEnabled=true;
        CancelPack.Content="取消下载";
        PausePack.Visibility=Visibility.Collapsed;
        PausePack.Content="暂停";
        PackProgress.IsIndeterminate=true; PackProgress.Value=0;
        PackStateText.Text=$"正在准备{LanguageName(language)}显示语言包";
        PackDetail.Text="正在查找适合这台电脑的微软语言包…";
        var result="";
        var owned=Path.Combine(Path.GetTempPath(),"ClaudeZone-"+Guid.NewGuid().ToString("N")+".cab");
        bool downloaded=false;
        try
        {
            using var http=new System.Net.Http.HttpClient(new System.Net.Http.HttpClientHandler{AllowAutoRedirect=false,UseCookies=false}) { Timeout=TimeSpan.FromSeconds(45) };
            LanguageSource? spec=null;
            if (File.Exists(source))
            {
                try { spec=JsonSerializer.Deserialize<LanguageSource>(await File.ReadAllTextAsync(source,transfer.Token)); }
                catch (JsonException) { }
                if (spec?.Valid(language,build)!=true) spec=null;
            }
            spec ??= await LanguageDiscovery.FindAsync(http,language,build,transfer.Token);
            transfer.Token.ThrowIfCancellationRequested();
            direct=spec!=null;
            if (spec!=null)
            {
                _packControl=new();
                PausePack.Visibility=Visibility.Visible;
                PausePack.IsEnabled=true;
                PackDetail.Text="正在连接微软下载服务器…";
                await SegmentedDownload.FetchAsync(http,new Uri(spec.Url),owned,spec.Size,spec.Sha256,
                    new Progress<TransferStatus>(x=> {
                        if (_packTransfer!=transfer || downloaded || transfer.IsCancellationRequested) return;
                        PausePack.IsEnabled=!x.Checking;
                        PackProgress.IsIndeterminate=false; PackProgress.Value=x.Percent; PackDetail.Text=x.Summary;
                    }),transfer.Token,_packControl);
                downloaded=true;
                transfer.Token.ThrowIfCancellationRequested();
                PausePack.Visibility=Visibility.Collapsed;
                CancelPack.IsEnabled=false;
                PackProgress.IsIndeterminate=true;
                PackDetail.Text="已校验，正在由 Windows 安装，请勿关闭电脑。";
            }
            else
            {
                CancelPack.Content="请求取消";
                PackStateText.Text="由 Windows 更新处理，语言组件和显示语言包可能分批安装。";
            }
            transfer.Token.ThrowIfCancellationRequested();
            var pwsh=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","pwsh","pwsh.exe"));
            var start=new ProcessStartInfo(pwsh){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true,RedirectStandardInput=true};
            start.Environment["CZ_DISPLAY_LANGUAGE"]=language;
            start.Environment["CZ_CAB"]=owned;
            start.ArgumentList.Add("-NoProfile"); start.ArgumentList.Add("-NonInteractive"); start.ArgumentList.Add("-Command");
            start.ArgumentList.Add(direct ? CabScript : WindowsScript);
            var progress = new LanguageInstallProgress(language);
            var tail = direct ? null : new LanguageLogTail();
            using var proc=Process.Start(start) ?? throw new IOException();
            var err=proc.StandardError.ReadToEndAsync();
            var exit=proc.WaitForExitAsync();
            var watch=Stopwatch.StartNew();
            var nextPoll = TimeSpan.Zero;
            bool requested=false;
            var line=proc.StandardOutput.ReadLineAsync();
            while (!exit.IsCompleted)
            {
                if (!direct && !requested && transfer.IsCancellationRequested)
                {
                    requested=true;
                    if (!proc.HasExited) await proc.StandardInput.WriteLineAsync("cancel");
                }
                while (line.IsCompleted && await line is string text)
                {
                    if (int.TryParse(text,out var n)) progress.ReportJob(n,watch.Elapsed);
                    line=proc.StandardOutput.ReadLineAsync();
                }
                if (tail != null && !requested && watch.Elapsed >= nextPoll)
                {
                    await Task.Run(() => tail.Poll(progress, watch.Elapsed));
                    nextPoll = watch.Elapsed + TimeSpan.FromSeconds(2);
                }
                var view = progress.View(watch.Elapsed);
                PackProgress.IsIndeterminate = requested || direct || view.Percent == null;
                if (view.Percent is int percent) PackProgress.Value = percent;
                var status = direct ? "Windows 正在安装显示语言包" : requested ? "已请求取消，等待 Windows 响应" : view.Detail;
                PackDetail.Text = $"{status}  ·  已用 {(int)watch.Elapsed.TotalMinutes:00}:{watch.Elapsed.Seconds:00}";
                await Task.WhenAny(exit,Task.Delay(500));
            }
            await exit; await err;
            CancelPack.IsEnabled = false;
            PackProgress.IsIndeterminate = true;
            PackDetail.Text = "正在核对显示语言包…";
            result=WindowsEnvironmentInspector.HasDisplayLanguage(language)==true ? $"{language} 已就绪。请在专用账户应用设置。" :
                requested ? "已向 Windows 请求取消。系统可能继续处理已提交的组件，请稍后刷新。" :
                proc.ExitCode==0 ? "Windows 已结束任务，但还未检测到显示语言包。请稍后刷新确认。" : "安装未完成，请检查 Windows 更新后重试。";
        }
        catch(OperationCanceledException) {result=transfer.IsCancellationRequested ? "已取消语言包下载。" : "语言包下载超时，请重试。";}
        catch(Exception ex) { result=ex is InvalidDataException ? ex.Message : "安装未完成，请检查 Windows 更新、下载源和网络。"; }
        finally
        {
            if(downloaded) try {File.Delete(owned);} catch(Exception){result+=" 安装缓存未能清除。";}
            _packControl=null; _packTransfer=null; _installingLanguage=null;
            PackBoard.Visibility=Visibility.Collapsed;
            if(IsLoaded) { await RefreshAllReadOnlyAsync(); EnvActionResultText.Text=result; PackStateText.Text=result; }
        }
    }

    private const string WindowsScript="""
        $ErrorActionPreference='Stop'
        Import-Module (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\LanguagePackManagement\LanguagePackManagement.psd1')
        $job=LanguagePackManagement\Install-Language -Language $env:CZ_DISPLAY_LANGUAGE -ExcludeFeatures -AsJob
        $reader=[IO.StreamReader]::new([Console]::OpenStandardInput())
        $cancel=$reader.ReadLineAsync()
        $last=-1
        while($job.State -in 'NotStarted','Running','Blocked') {
          if($cancel.IsCompleted){ Stop-Job -Job $job; exit 2 }
          $records=@($job.Progress)+@($job.ChildJobs | ForEach-Object { $_.Progress })
          $r=$records | Where-Object { $_.PercentComplete -ge 0 } | Select-Object -Last 1
          if($null -ne $r -and $r.PercentComplete -ne $last){$last=$r.PercentComplete; [Console]::WriteLine($last)}
          Start-Sleep -Milliseconds 750
        }
        Receive-Job $job -ErrorAction Stop | Out-Null
        if($job.State -ne 'Completed'){exit 1}
        """;
    private const string CabScript="""
        $ErrorActionPreference='Stop'
        Import-Module (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\Dism\Dism.psd1')
        $package=Get-WindowsPackage -Online -PackagePath $env:CZ_CAB
        $prefix='Microsoft-Windows-Client-LanguagePack-Package~31bf3856ad364e35~amd64~'+$env:CZ_DISPLAY_LANGUAGE+'~'
        if(!$package.Applicable -or !$package.PackageName.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){exit 3}
        Add-WindowsPackage -Online -PackagePath $env:CZ_CAB -NoRestart -ErrorAction Stop | Out-Null
        """;
}
