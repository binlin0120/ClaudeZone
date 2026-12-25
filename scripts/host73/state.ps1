$ErrorActionPreference = 'Stop'
try {
    $nics = @(Get-NetAdapter)
    $routes = @(Get-NetRoute | Where-Object DestinationPrefix -In '0.0.0.0/0','::/0' |
        Sort-Object DestinationPrefix,ifIndex,RouteMetric,InterfaceMetric |
        Select-Object AddressFamily,ifIndex,RouteMetric,InterfaceMetric)
    $inet = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    [ordered]@{
        elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        adapters = $nics.Count
        active = @($nics | Where-Object Status -EQ 'Up' | Sort-Object ifIndex | ForEach-Object { [int]$_.ifIndex })
        defaults = $routes
        proxyEnabled = [bool]$inet.ProxyEnable
        proxyConfigured = ![string]::IsNullOrWhiteSpace($inet.ProxyServer)
        bfe = [string](Get-Service -Name BFE).Status
        timeService = [string](Get-Service -Name W32Time).Status
        zone = (Get-TimeZone).Id
        autoZone = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate').Start
        runtimeOverridePresent = @('User','Machine' | ForEach-Object {
            $null -ne [Environment]::GetEnvironmentVariable('CLAUDEZONE_DOTNET_ROOT', $_)
        })
        processes = @(Get-Process | Where-Object ProcessName -Like 'ClaudeZone*').Count
    } | ConvertTo-Json -Depth 5 -Compress
} catch {
    [Console]::Error.WriteLine("Read-only inventory unavailable at line $($_.InvocationInfo.ScriptLineNumber)")
    exit 2
}
