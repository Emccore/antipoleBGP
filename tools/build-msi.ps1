# 构建 Windows MSI 安装包（需先运行 tools\build-win-exe.bat 产出 dist\antipole-tunnel.exe）
# 依赖：.NET SDK + WiX v5（脚本会自动尝试安装 wix 全局工具）
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

if (-not (Test-Path "dist\antipole-tunnel.exe")) {
    throw "缺少 dist\antipole-tunnel.exe，请先运行 tools\build-win-exe.bat"
}
$wix = Get-Command wix -ErrorAction SilentlyContinue
if (-not $wix) {
    dotnet tool install --global wix --version 5.0.2
    $env:PATH = "$env:USERPROFILE\.dotnet\tools;$env:PATH"
    $wix = Get-Command wix -ErrorAction SilentlyContinue
}
if (-not $wix) { throw "未找到 wix 工具（需要 .NET SDK 8+）" }

& $wix.Source build tools\antipole.wxs -d SourceDir=dist -o dist\antipole-tunnel.msi -arch x64
if ($LASTEXITCODE -ne 0) { throw "wix build 失败" }
$h = (Get-FileHash dist\antipole-tunnel.msi -Algorithm SHA256).Hash.ToLower()
"$h  antipole-tunnel.msi" | Out-File -Encoding ascii dist\antipole-tunnel.msi.sha256
Write-Host "MSI 完成：dist\antipole-tunnel.msi"
