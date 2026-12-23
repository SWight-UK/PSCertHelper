[CmdletBinding()]
param(
    [switch] $SkipTests,
    [switch] $SkipAnalyzer
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$buildRoot = Join-Path $root 'build'
$moduleBuildRoot = Join-Path $buildRoot 'PSCertHelper'

Write-Host 'Validating module manifest...'
$manifest = Test-ModuleManifest -Path (Join-Path $root 'PSCertHelper.psd1')

if (-not $SkipTests) {
    Write-Host 'Running Pester tests...'
    $pester = Get-Module Pester -ListAvailable | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $pester) { throw 'Pester is required. Install it with Install-Module Pester -Scope CurrentUser.' }
    $configuration = New-PesterConfiguration
    $configuration.Run.Path = Join-Path $root 'tests'
    $configuration.Run.PassThru = $true
    $configuration.Output.Verbosity = 'Detailed'
    $configuration.TestResult.Enabled = $true
    $configuration.TestResult.OutputPath = Join-Path $root 'TestResults\Pester.xml'
    $configuration.TestResult.OutputFormat = 'NUnitXml'
    $result = Invoke-Pester -Configuration $configuration
    if ($result.FailedCount -gt 0) { throw "$($result.FailedCount) Pester test(s) failed." }
}

if (-not $SkipAnalyzer) {
    $analyzer = Get-Module PSScriptAnalyzer -ListAvailable | Sort-Object Version -Descending | Select-Object -First 1
    if ($analyzer) {
        Write-Host 'Running PSScriptAnalyzer...'
        $analysis = Invoke-ScriptAnalyzer -Path $root -Recurse -IncludeDefaultRules
        $errors = @($analysis | Where-Object Severity -eq 'Error')
        if ($errors.Count -gt 0) {
            $errors | Format-Table RuleName,Severity,ScriptName,Line,Message -AutoSize
            throw "$($errors.Count) PSScriptAnalyzer error(s) found."
        }
    } else {
        Write-Host 'PSScriptAnalyzer is not installed; skipping analysis.' -ForegroundColor Yellow
    }
}

New-Item -ItemType Directory -Path $moduleBuildRoot -Force | Out-Null
foreach ($file in @(
    'PSCertHelper.psd1',
    'PSCertHelper.psm1',
    'PSCertHelper.Gui.ps1',
    'LICENSE',
    'README.md',
    'CHANGELOG.md'
)) {
    Copy-Item -LiteralPath (Join-Path $root $file) -Destination $moduleBuildRoot -Force
}

Test-ModuleManifest -Path (Join-Path $moduleBuildRoot 'PSCertHelper.psd1') | Out-Null
Write-Host "Built module at $moduleBuildRoot"
