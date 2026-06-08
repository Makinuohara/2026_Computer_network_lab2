$ErrorActionPreference = "Stop"

$reportDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$tectonic = Join-Path $reportDir "tools\tectonic.exe"
$source = Join-Path $reportDir "report.tex"
$outputName = "实验二-协议数据的捕获和解析-王浩然.pdf"

if (-not (Test-Path -LiteralPath $tectonic)) {
    throw "未找到 Tectonic：$tectonic"
}

Push-Location $reportDir
try {
    & $tectonic -X compile --keep-logs --keep-intermediates $source
    if ($LASTEXITCODE -ne 0) {
        throw "LaTeX 编译失败，退出码：$LASTEXITCODE"
    }
    Copy-Item -LiteralPath (Join-Path $reportDir "report.pdf") `
        -Destination (Join-Path $reportDir $outputName) -Force
    Write-Host "已生成：$outputName"
}
finally {
    Pop-Location
}
