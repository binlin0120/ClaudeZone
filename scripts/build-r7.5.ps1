<#
.SYNOPSIS
    Claude Zone R7.5 cold-clone-safe offline reproducible builder & packager (CZ-36, CZ-37, CZ-38, CZ-41, R7.5 pipe regression).
    - Explicitly runs offline `dotnet restore --source <OfflineNugetFeed>` BEFORE `dotnet build --no-restore`.
    - Ensures parent `dist\` directory exists before atomic Move-Item (never touches historical R2/R3/R4/R5/R6 candidates).
    - Runs Go vet + Go tests + R7.5 .NET unit/integration/compound-fault/R5/R6/R7.5 regression tests.
    - Bundles the offline customer guide and checks all delivered Markdown links.
    - Verifies ALL 4 standalone EXEs (CLI, Service, SessionHelper, Gateway) version + commit stamps,
      AND verifies production Gateway rejects `allowLocalTestTargets: true` (CZ-14)!
    - Keeps ALL caches & temp folders strictly inside .cache/ (zero C: drive temp residue).
#>
[CmdletBinding()]
param(
    [string]$DotnetExe = (Get-Command dotnet.exe -ErrorAction Stop).Source,
    [string]$GoExe = 'C:\Program Files\Go\bin\go.exe',
    [string]$GitExe = (Get-Command git.exe -ErrorAction Stop).Source,
    [string]$OfflineNugetFeed = '',
    [string]$TargetName = 'ClaudeZone-0.1.2-win-x64',
    [string]$PwshHome = "$env:LOCALAPPDATA\Microsoft\PowerShell\7",
    [switch]$AllowDirty
)

$ErrorActionPreference = 'Stop'
if ($TargetName -notmatch '^ClaudeZone-[0-9]+\.[0-9]+\.[0-9]+-win-x64$') { throw '正式版目标名称无效' }
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
[Diagnostics.Process]::GetCurrentProcess().PriorityClass='BelowNormal'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = '1'
$env:POWERSHELL_TELEMETRY_OPTOUT = '1'
$env:DOTNET_PROCESSOR_COUNT = '1'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
$env:GOTOOLCHAIN = 'local'
$env:GOMAXPROCS = '1'
$repoRoot = Split-Path -Parent $PSScriptRoot
$cacheRoot = Join-Path $repoRoot '.cache'
$stagingDir = Join-Path $cacheRoot "staging-$TargetName"
$distParent = Join-Path $repoRoot 'dist'
$distDir = Join-Path $distParent $TargetName
$candidateVersion = '0.1.2'
if ($TargetName -ne "ClaudeZone-$candidateVersion-win-x64") { throw '版本与目标名称不符' }

if ([string]::IsNullOrWhiteSpace($OfflineNugetFeed)) {
    $repoNuget = Join-Path $cacheRoot 'nuget'
    if (Test-Path (Join-Path $repoNuget 'microsoft.netcore.app.runtime.win-x64')) {
        $OfflineNugetFeed = $repoNuget
    } else {
        throw "离线构建前置检查失败（CZ-37）：未找到本地离线 NuGet 缓存（缺少 microsoft.netcore.app.runtime.win-x64）。请传入 -OfflineNugetFeed <本地离线包目录>。"
    }
}
$OfflineNugetFeed = [System.IO.Path]::GetFullPath($OfflineNugetFeed)
if (-not (Test-Path $OfflineNugetFeed)) {
    throw "离线 NuGet 源目录不存在：$OfflineNugetFeed"
}

$env:GOCACHE = Join-Path $cacheRoot 'go-build'
$env:GOMODCACHE = Join-Path $cacheRoot 'gomodcache'
$env:GOPATH = Join-Path $cacheRoot 'gopath'
$env:NUGET_PACKAGES = $OfflineNugetFeed
$env:DOTNET_CLI_HOME = Join-Path $cacheRoot 'dotnet-home'
$env:DOTNET_ROOT = Split-Path -Parent $DotnetExe
$env:TEMP = Join-Path $cacheRoot 'tmp'
$env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = Join-Path $cacheRoot 'extracted'
$env:DOTNET_ROOT_X64 = $env:DOTNET_ROOT
$env:TMP = Join-Path $cacheRoot 'tmp'

New-Item -ItemType Directory -Force -Path $env:GOCACHE, $env:GOMODCACHE, $env:GOPATH, $env:DOTNET_CLI_HOME, $env:TEMP | Out-Null

Write-Host "=== [1/9] 校验 Git 工作区状态与提交追溯性 (CZ-36) ===" -ForegroundColor Cyan
Push-Location $repoRoot
try {
    $gitSha = (& $GitExe rev-parse HEAD).Trim()
    $gitShort = (& $GitExe rev-parse --short=8 HEAD).Trim()
    $dirty = (& $GitExe status --porcelain)
    if ($LASTEXITCODE -or $gitSha -notmatch '^[a-f0-9]{40}$' -or $gitShort -ne $gitSha.Substring(0,8)) { throw 'Invalid Git metadata' }
    if ($dirty -and -not $AllowDirty) {
        throw "安全拦截（CZ-36）：Git 工作区存在未提交改动，禁止构建正式候选包！请先提交干净 commit 后重试。"
    }
    $dotnetVer = (& $DotnetExe --version).Trim()
    $goVer = (& $GoExe version).Trim()
    Write-Host "  HEAD Commit   : $gitSha ($gitShort)"
    Write-Host "  .NET SDK      : $dotnetVer ($DotnetExe)"
    Write-Host "  Go Toolchain  : $goVer"
    Write-Host "  Offline NuGet : $OfflineNugetFeed"
} finally {
    Pop-Location
}

Write-Host "=== [2/9] 运行 Go vet 与网关测试套件 ===" -ForegroundColor Cyan
Push-Location (Join-Path $repoRoot 'src\ClaudeZone.Gateway')
try {
    & $GoExe vet -tags with_utls ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet 失败。" }
    & $GoExe test -tags with_utls -count=1 -v ./...
    if ($LASTEXITCODE -ne 0) { throw "Go 单元测试失败。" }
} finally {
    Pop-Location
}

Write-Host "=== [3/9] 离线还原并编译全部 解决方案 C# 工程 (SourceRevisionId=$gitShort) ===" -ForegroundColor Cyan
$slnPath = Join-Path $repoRoot 'src\ClaudeZone.sln'
& $DotnetExe restore $slnPath --source $OfflineNugetFeed -p:NuGetAudit=false --nologo
if ($LASTEXITCODE -ne 0) { throw "离线 dotnet restore 失败（请检查 -OfflineNugetFeed 是否完整）。" }

& $DotnetExe build $slnPath -c Release --no-restore -p:UseSharedCompilation=false "-p:SourceRevisionId=$gitShort" --nologo
if ($LASTEXITCODE -ne 0) { throw "C# 解决方案编译失败。" }

Write-Host "=== [4/9] 运行 C# 离线单元测试、跨模块集成与 R7.5 回归套件 (R7.5) ===" -ForegroundColor Cyan
& (Join-Path $repoRoot 'src\ClaudeZone.Tests\bin\Release\net10.0\ClaudeZone.Tests.exe')
if ($LASTEXITCODE -ne 0) { throw "C# 离线集成回归测试失败。" }

& $DotnetExe build (Join-Path $repoRoot 'src\ClaudeZone.DesktopTests') -c Release --source $OfflineNugetFeed -p:NuGetAudit=false -p:UseSharedCompilation=false "-p:SourceRevisionId=$gitShort" --nologo
if ($LASTEXITCODE) { throw 'WIC build failed' }
$ffArchive = Join-Path $cacheRoot 'ffmpeg-n8.1-latest-win64-lgpl-shared-8.1.zip'
$ffHash = '25d87e1437178c1c55165a4615498e9611f90f1fc91199b64d46a1d5e450fc56'
if ((Get-FileHash -LiteralPath $ffArchive).Hash -ne $ffHash) { throw 'FFmpeg archive mismatch' }
$ffTemp = Join-Path $cacheRoot ('ff-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $ffTemp | Out-Null
$zip = [IO.Compression.ZipFile]::OpenRead($ffArchive)
try {
    foreach ($item in $zip.Entries) {
        if ($item.FullName -match '^[^/]+/(LICENSE\.txt|bin/(ffmpeg\.exe|ffprobe\.exe|[a-z0-9-]+\.dll))$') {
            [IO.Compression.ZipFileExtensions]::ExtractToFile($item,(Join-Path $ffTemp $item.Name))
        }
    }
} finally { $zip.Dispose() }
if (-not (Select-String -LiteralPath "$ffTemp/LICENSE.txt" -Pattern 'LESSER GENERAL PUBLIC LICENSE' -Quiet)) { throw 'LGPL notice missing' }
$fixture = Join-Path $cacheRoot ('sample-'+[guid]::NewGuid().ToString('N')+'.mp4')
& "$ffTemp/ffmpeg.exe" -nostdin -v error -f lavfi -i 'color=c=blue:s=128x96:d=1' -f lavfi -i 'sine=frequency=440:duration=1' -metadata 'title=fixture-title' -c:v mpeg4 -c:a aac $fixture
if ($LASTEXITCODE) { throw 'video fixture failed' }
& (Join-Path $repoRoot 'src\ClaudeZone.DesktopTests\bin\Release\net10.0-windows\ClaudeZone.DesktopTests.exe') $ffTemp $fixture
if ($LASTEXITCODE) { throw 'WIC tests failed' }
& python -B -X utf8 (Join-Path $PSScriptRoot 'test_lab_guard.py')
if ($LASTEXITCODE) { throw 'Guard tests failed' }
& python -B -X utf8 (Join-Path $PSScriptRoot 'test_release_checks.py')
if ($LASTEXITCODE) { throw 'R7.5 release checks failed' }

& python -B -X utf8 (Join-Path $PSScriptRoot 'host73\test_host.py')
if ($LASTEXITCODE) { throw 'host regression failed' }
$uiRoot = Join-Path $repoRoot 'src\ClaudeZone.UiTests'
& $DotnetExe build $uiRoot -c Release --source $OfflineNugetFeed -p:NuGetAudit=false -p:UseSharedCompilation=false "-p:SourceRevisionId=$gitShort" --nologo
if ($LASTEXITCODE) { throw 'UI regression build failed' }
$uiBin = Join-Path $uiRoot 'bin\Release\net10.0-windows'
$render = Join-Path $cacheRoot ("ui-$gitShort-" + [Guid]::NewGuid().ToString('N'))
Write-Host "UI evidence: $render"
& $DotnetExe (Join-Path $uiBin 'ClaudeZone.UiTests.dll') $render
if ($LASTEXITCODE) { throw 'UI regression failed' }


Write-Host "=== [5/9] 在暂存区组装全部二进制与文档：$stagingDir ===" -ForegroundColor Cyan
if ((Test-Path $stagingDir) -or (Test-Path $distDir)) { throw '构建目标已存在，请使用新克隆与空目标。' }
New-Item -ItemType Directory -Force -Path $stagingDir, (Join-Path $stagingDir 'app'), (Join-Path $stagingDir 'docs') | Out-Null

Push-Location (Join-Path $repoRoot 'src\ClaudeZone.Gateway')
try {
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'
    $ldFlags = "-s -w -X main.buildVersion=$candidateVersion -X main.buildCommit=$gitShort"
    & $GoExe build -tags with_utls -trimpath -ldflags $ldFlags -o (Join-Path $stagingDir 'ClaudeZone.Gateway.exe') .
    if ($LASTEXITCODE -ne 0) { throw "Go 网关编译失败。" }
    $goModMeta = & $GoExe version -m (Join-Path $stagingDir 'ClaudeZone.Gateway.exe')
    if (-not $AllowDirty -and (-not ($goModMeta -match 'vcs\.modified=false') -or -not ($goModMeta -match "vcs\.revision=$gitSha"))) {
        throw "安全拦截（CZ-36）：编译后的 Go 网关包含 vcs.modified=true 脏标记！"
    }
} finally {
    Pop-Location
}

$scPublish = @(
    '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true',
    '-p:UseSharedCompilation=false', '-p:NuGetAudit=false', '-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true',
    '-p:EnableCompressionInSingleFile=true', '-p:DebugType=none',
    "-p:SourceRevisionId=$gitShort",
    "-p:RestoreSources=$OfflineNugetFeed",
    '--source', $OfflineNugetFeed,
    '--nologo', '-o', $stagingDir
)
foreach ($proj in @('src\ClaudeZone.Cli\ClaudeZone.Cli.csproj', 'src\ClaudeZone.Service\ClaudeZone.Service.csproj', 'src\ClaudeZone.SessionHelper\ClaudeZone.SessionHelper.csproj')) {
    & $DotnetExe publish (Join-Path $repoRoot $proj) @scPublish
    if ($LASTEXITCODE -ne 0) { throw "离线发布失败：$proj" }
}

foreach ($item in 'ClaudeZone.App.exe','ClaudeZone.App.dll','ClaudeZone.Core.dll','YamlDotNet.dll','ClaudeZone.App.deps.json','ClaudeZone.App.runtimeconfig.json') {
    Copy-Item -LiteralPath (Join-Path $repoRoot "src\ClaudeZone.App\bin\Release\net10.0-windows\$item") -Destination (Join-Path $stagingDir 'app')
}
New-Item -ItemType Directory -Path "$stagingDir/app/tools" | Out-Null
Copy-Item -LiteralPath $ffTemp -Destination "$stagingDir/app/tools/ffmpeg" -Recurse
# R7.5: verify the shipped file metadata as well as the console banners.
foreach ($binary in 'ClaudeZone.Cli.exe','ClaudeZone.Service.exe','ClaudeZone.SessionHelper.exe','app/ClaudeZone.App.exe','app/ClaudeZone.App.dll','app/ClaudeZone.Core.dll') {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $stagingDir $binary))
    if ($info.ProductVersion -ne "$candidateVersion+$gitShort") {
        throw "版本资源与本轮提交不符 $binary ($($info.ProductVersion))"
    }
}

$launcherCmd = @'
@echo off
setlocal EnableExtensions
chcp 65001 >nul
if /I "%~1"=="--check" goto check
"%~dp0ClaudeZone.Cli.exe" desktop-launch
set "rc=%errorlevel%"
if not "%rc%"=="0" if "%~1"=="" pause
exit /b %rc%
:check
"%~dp0ClaudeZone.Cli.exe" desktop-check
exit /b %errorlevel%
'@
$entry = Join-Path $stagingDir '启动-ClaudeZone桌面端.cmd'
[IO.File]::WriteAllText($entry, ($launcherCmd -replace '\r?\n', "`r`n") + "`r`n", [Text.UTF8Encoding]::new($false))
# App-local runtimes. Never copy SDK, local settings, profiles or user modules.
$localRuntime = Join-Path $stagingDir 'runtime'
$psLocal = Join-Path $stagingDir 'pwsh'
New-Item -ItemType Directory -Path $localRuntime,$psLocal | Out-Null
foreach ($file in 'dotnet.exe','LICENSE.txt','ThirdPartyNotices.txt') {
    Copy-Item -LiteralPath (Join-Path $env:DOTNET_ROOT $file) -Destination $localRuntime
}
foreach ($part in 'host\fxr','shared\Microsoft.NETCore.App','shared\Microsoft.WindowsDesktop.App') {
    $dest = Join-Path $localRuntime $part
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $env:DOTNET_ROOT "$part\10.0.15") -Destination $dest -Recurse
}
$psRelease = (Get-Item -LiteralPath "$PwshHome\pwsh.exe").VersionInfo.ProductVersion.Split(' ')[0]
$psConfig = Get-Content -Raw -LiteralPath "$PwshHome/powershell.config.json" | ConvertFrom-Json
if ($psConfig.'Microsoft.PowerShell:ExecutionPolicy' -ne 'RemoteSigned' -or
    ($psConfig.PSObject.Properties.Name | Where-Object { $_ -notin 'Microsoft.PowerShell:ExecutionPolicy','WindowsPowerShellCompatibilityModuleDenyList' })) {
    throw 'Use the stock PowerShell release configuration.'
}
foreach ($file in 'pwsh.exe','pwsh.deps.json','pwsh.runtimeconfig.json','powershell.config.json','LICENSE.txt','ThirdPartyNotices.txt') {
    Copy-Item -LiteralPath (Join-Path $PwshHome $file) -Destination $psLocal
}
Copy-Item -Path "$PwshHome\*.dll" -Destination $psLocal
New-Item -ItemType Directory -Path "$psLocal\Modules" | Out-Null
foreach ($module in 'Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security','Microsoft.PowerShell.Host','CimCmdlets','PSReadLine') {
    Copy-Item -LiteralPath "$PwshHome\Modules\$module" -Destination "$psLocal\Modules" -Recurse
}
& "$psLocal\pwsh.exe" -NoProfile -NonInteractive -Command '$ErrorActionPreference="Stop"; Get-Command Set-Culture,New-WinUserLanguageList,Set-WinUserLanguageList,Set-WinUILanguageOverride,Set-WinHomeLocation | Select-Object Name,Source'
if ($LASTEXITCODE) { throw 'pwsh International preflight failed' }
& "$psLocal\pwsh.exe" -NoProfile -NonInteractive -Command '$ErrorActionPreference="Stop"; Import-Module (Join-Path $PSHOME "Modules\PSReadLine\PSReadLine.psd1"); Get-Command Get-PSReadLineOption | Select-Object Name,Source'
if ($LASTEXITCODE) { throw 'Bundled PSReadLine preflight failed' }
& "$localRuntime\dotnet.exe" --list-runtimes
if ($LASTEXITCODE) { throw 'runtime inventory failed' }
$probe = & $entry --check
if ($LASTEXITCODE -ne 0 -or "$probe" -notmatch 'Runtime=portable Core=10\.0\.15 Desktop=10\.0\.15 x64') { throw "桌面入口自检失败 $probe" }
Write-Host "Launcher check $probe"
Copy-Item -LiteralPath "$repoRoot/docs/ClaudeZone-使用说明.md" -Destination "$stagingDir/使用说明.txt"
foreach ($file in 'ClaudeZone.App.dll','ClaudeZone.Core.dll','YamlDotNet.dll') {
    if ((Get-FileHash -LiteralPath "$uiBin\$file").Hash -ne (Get-FileHash -LiteralPath "$stagingDir\app\$file").Hash) {
        throw "Offscreen probe used a different assembly $file"
    }
}

Copy-Item -LiteralPath "$repoRoot/docs/Network-LICENSES.txt" -Destination "$stagingDir/docs"
Copy-Item -LiteralPath "$repoRoot/src/ClaudeZone.App/Brand/Lucide-LICENSE.txt" -Destination "$stagingDir/docs"
$nugetList = if (Test-Path $OfflineNugetFeed) {
    Get-ChildItem -LiteralPath $OfflineNugetFeed -Directory | ForEach-Object {
        $vers = (Get-ChildItem -LiteralPath $_.FullName -Directory | Select-Object -ExpandProperty Name) -join ', '
        "  - $($_.Name): $vers"
    }
} else { @('  (empty)') }

$depLines = @(
    "# Claude Zone Offline Build Provenance & Dependency Inventory (CZ-36 / CZ-37)"
    "ProductVersion   : $candidateVersion"
    "GitCommit        : $gitSha"
    "GitWorkingTree   : $(if ($dirty) { 'DIRTY (AllowDirty)' } else { 'CLEAN' })"
    "BuiltAtUtc       : $((Get-Date).ToUniversalTime().ToString('O'))"
    "DotnetSdk        : $dotnetVer"
    "PortableRuntime  : WindowsDesktop + Core x64 10.0.15 (runtime), PowerShell $psRelease (pwsh), license and third-party notices in each root"
    "GoToolchain      : $goVer"
    "Network imports  : YamlDotNet 18.1.2; Go modules pinned by go.sum; see docs/Network-LICENSES.txt"
    "FFmpeg + FFprobe : n8.1.4-43-gfc652537fd-20261222 / LGPL v3 shared; unmodified programs and DLLs; app/tools/ffmpeg/LICENSE.txt"
    "Archive SHA256   : $ffHash (https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/latest/ffmpeg-n8.1-latest-win64-lgpl-shared-8.1.zip)"
    "Source and build : https://github.com/FFmpeg/FFmpeg/tree/fc652537fd / https://github.com/FFmpeg-Builds/FFmpeg-Builds"
    "GoExternalModules: see docs/Network-LICENSES.txt and src/ClaudeZone.Gateway/go.sum"

    "NuGetPackagesUsed:"
) + $nugetList + @(
    ""
    "Notes:"
    "  - ClaudeZone.Cli.exe / ClaudeZone.Service.exe / ClaudeZone.SessionHelper.exe are self-contained win-x64 single-file binaries built offline."
    "  - ClaudeZone.Gateway.exe is a static Go amd64 binary (Mihomo TLS, with_utls, allowLocalTestTargetsBuildFlag=false)."
    "  - ClaudeZone.App.exe is a framework-dependent .NET 10 WPF app."
)
[System.IO.File]::WriteAllText((Join-Path $stagingDir 'DEPENDENCY-SOURCES.txt'), ($depLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "=== [6/9] 暂存包独立启动、版本一致性与生产安全门禁冒烟校验 ===" -ForegroundColor Cyan
$cliVerOut = ((& (Join-Path $stagingDir 'ClaudeZone.Cli.exe') --version) -join ' ').Trim()
$svcVerOut = ((& (Join-Path $stagingDir 'ClaudeZone.Service.exe') --version) -join ' ').Trim()
$gwVerOut  = ((& (Join-Path $stagingDir 'ClaudeZone.Gateway.exe') --version) -join ' ').Trim()
$hlpVerOut = ((& (Join-Path $stagingDir 'ClaudeZone.SessionHelper.exe') --version) -join ' ').Trim()
Write-Host "  CLI          : $cliVerOut"
Write-Host "  Service      : $svcVerOut"
Write-Host "  Gateway      : $gwVerOut"
Write-Host "  SessionHelper: $hlpVerOut"
foreach ($out in @($cliVerOut, $svcVerOut, $gwVerOut, $hlpVerOut)) {
    if ($out -notmatch [regex]::Escape($candidateVersion) -or $out -notmatch [regex]::Escape($gitShort)) {
        throw "版本或提交号一致性校验失败（CZ-41）：$out"
    }
}

$gwExe = Join-Path $stagingDir 'ClaudeZone.Gateway.exe'
& (Join-Path $repoRoot 'src\ClaudeZone.Tests\bin\Release\net10.0\ClaudeZone.Tests.exe') --gateway-smoke $gwExe
if ($LASTEXITCODE) { throw '受限网关启动与通信校验失败（CZ-10）。' }
$badPolicy = '{"runId":"smoke","physicalIfIndex":1,"firstHop":{"protocol":"http","host":"127.0.0.1","port":8080},"expectedExitIPv4":"45.77.88.99","allowLocalTestTargets":true}'
$gwRejectOut = ($badPolicy | & $gwExe 2>&1) -join ' '
if ($LASTEXITCODE -eq 0 -or $gwRejectOut -notmatch 'local_test_targets_forbidden_in_production') {
    throw "安全拦截失败（CZ-14）：生产态 ClaudeZone.Gateway.exe 未拒绝 allowLocalTestTargets=true！输出=$gwRejectOut"
}
Write-Host "  Gateway Prod : 已确认拒绝 allowLocalTestTargets=true (CZ-14 PASS)" -ForegroundColor Green

Write-Host "=== [7/9] 校验暂存包内全部 Markdown 相对链接完整性 ===" -ForegroundColor Cyan
$mdFiles = Get-ChildItem -LiteralPath $stagingDir -Filter '*.md' -File -Recurse | Sort-Object FullName
$checkedRelLinks = 0
$brokenLinks = New-Object System.Collections.Generic.List[string]
foreach ($md in $mdFiles) {
    $raw = [System.IO.File]::ReadAllText($md.FullName)
    foreach ($m in [regex]::Matches($raw, '\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')) {
        $target = $m.Groups[1].Value.Trim()
        if ($target -match '^(https?://|mailto:|file://|#)') { continue }
        $cleanTarget = ($target -split '#', 2)[0]
        if ([string]::IsNullOrWhiteSpace($cleanTarget)) { continue }
        $decoded = [System.Uri]::UnescapeDataString($cleanTarget)
        $resolved = [System.IO.Path]::GetFullPath((Join-Path $md.DirectoryName $decoded))
        $checkedRelLinks++
        $inStaging = $resolved.StartsWith(($stagingDir + [IO.Path]::DirectorySeparatorChar), [System.StringComparison]::OrdinalIgnoreCase)
        if (-not $inStaging -or -not (Test-Path -LiteralPath $resolved)) {
            $relMd = $md.FullName.Substring($stagingDir.Length + 1)
            $brokenLinks.Add("$relMd -> $target (resolved=$resolved)")
        }
    }
}
if ($brokenLinks.Count -gt 0) {
    throw "包内 Markdown 相对链接校验失败，发现 $($brokenLinks.Count) 处断链：`r`n  - $($brokenLinks -join "`r`n  - ")"
}
Write-Host "  Markdown Links: 扫描 $($mdFiles.Count) 份文档，核验 $checkedRelLinks 处包内相对链接全部有效（0 断链）" -ForegroundColor Green

Write-Host "=== [8/9] 生成全文件 SHA-256 清单 (MANIFEST-SHA256.txt) ===" -ForegroundColor Cyan
$allFiles = Get-ChildItem -LiteralPath $stagingDir -File -Recurse |
    Where-Object { $_.Name -ne 'MANIFEST-SHA256.txt' } |
    Sort-Object FullName
$manifestLines = foreach ($f in $allFiles) {
    $rel = $f.FullName.Substring($stagingDir.Length + 1)
    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    "$h  $rel"
}
[System.IO.File]::WriteAllText((Join-Path $stagingDir 'MANIFEST-SHA256.txt'), ($manifestLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "=== [9/9] 从暂存区原子发布至：$distDir ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $distParent | Out-Null
Move-Item -LiteralPath $stagingDir -Destination $distDir

Write-Host ""
Write-Host "=== Claude Zone 正式版构建完成（全文件清单共 $($allFiles.Count) 个文件） ===" -ForegroundColor Green
Write-Host "  输出目录: $distDir"
Write-Host "  提交哈希: $gitSha"
