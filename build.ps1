# Run with PowerShell 7 on Windows. Only restore from the existing SDK and NuGet cache.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location $PSScriptRoot
$out = "$PWD\dist\0.6.6"
New-Item -ItemType Directory -Force .tmp,"$out\previews" | Out-Null
$env:TEMP = $env:TMP = $env:DOTNET_CLI_HOME = "$PWD\.tmp"
if (!$env:NUGET_PACKAGES) { $env:NUGET_PACKAGES = "$HOME\.nuget\packages" }
$env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = "$PWD\.tmp\bundles"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
$env:DOTNET_NOLOGO = '1'
$common = @('-c','Release','--source',"$PWD\.tmp",'-p:UseSharedCompilation=false')
dotnet build tests @common
dotnet tests\bin\Release\net8.0-windows\Tests.dll
node tests\mac.js

dotnet publish Windows @common -r win-x64 --self-contained false -p:PublishSingleFile=true -p:DebugType=None -o "$out\WindowsLite"
dotnet publish Windows @common -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -o "$out\Windows"
foreach ($variant in 'WindowsLite','Windows') {
    foreach ($option in '--check','--smoke','--render') {
        $log = "$PWD\.tmp\$variant$option"
        $process = Start-Process -FilePath "$out\$variant\MonoGuard.exe" -WorkingDirectory "$out\previews" -ArgumentList $option -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput "$log.txt" -RedirectStandardError "$log.err"
        if ($process.ExitCode -ne 0) { throw "Failed $variant $option exit $($process.ExitCode), see $log.err" }
        Get-Content -LiteralPath "$log.txt" -Encoding utf8 | Select-Object -First 2
    }
}
python -B pack.py
