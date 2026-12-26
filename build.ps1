[CmdletBinding()]
param(
    [switch] $SkipTests,
    [switch] $SkipAnalyzer
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$buildRoot = Join-Path $root 'build'
$moduleBuildRoot = Join-Path $buildRoot 'PSCertHelper'
$moduleFiles = @(
    'PSCertHelper.psd1',
    'PSCertHelper.psm1',
    'PSCertHelper.format.ps1xml',
    'PSCertHelper.Gui.ps1',
    'LICENSE',
    'README.md',
    'CHANGELOG.md'
)

Write-Host 'Validating module manifest...'
$manifest = Test-ModuleManifest -Path (Join-Path $root 'PSCertHelper.psd1')

New-Item -ItemType Directory -Path $moduleBuildRoot -Force | Out-Null
$unexpected = @(Get-ChildItem -LiteralPath $moduleBuildRoot -Force | Where-Object { $_.PSIsContainer -or $_.Name -notin $moduleFiles })
if ($unexpected.Count -gt 0) {
    throw "Unexpected files or directories in the staging directory; remove them after review: $($unexpected.Name -join ', ')"
}
foreach ($file in $moduleFiles) {
    Copy-Item -LiteralPath (Join-Path $root $file) -Destination $moduleBuildRoot -Force
}
$stagedManifest = Test-ModuleManifest -Path (Join-Path $moduleBuildRoot 'PSCertHelper.psd1')
if ($stagedManifest.Version -ne $manifest.Version) { throw 'Staged module version does not match the source manifest.' }
$actualFiles = @(Get-ChildItem -LiteralPath $moduleBuildRoot -File -Force | Select-Object -ExpandProperty Name)
if (@(Compare-Object $moduleFiles $actualFiles).Count -ne 0) { throw 'The staged file list does not match the expected package.' }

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
    $previousTestModule = $env:PSCERTHELPER_TEST_MODULE
    try {
        $env:PSCERTHELPER_TEST_MODULE = Join-Path $moduleBuildRoot 'PSCertHelper.psd1'
        $result = Invoke-Pester -Configuration $configuration
    } finally {
        $env:PSCERTHELPER_TEST_MODULE = $previousTestModule
    }
    if ($result.FailedCount -gt 0) { throw "$($result.FailedCount) Pester test(s) failed." }
}

if (-not $SkipAnalyzer) {
    $analyzer = Get-Module PSScriptAnalyzer -ListAvailable | Sort-Object Version -Descending | Select-Object -First 1
    if ($analyzer) {
        Write-Host 'Running PSScriptAnalyzer...'
        $analysis = @(Invoke-ScriptAnalyzer -Path $root -Recurse -IncludeDefaultRules |
            Where-Object { $_.ScriptPath -notlike "$buildRoot\*" })
        $errors = @($analysis | Where-Object Severity -eq 'Error')
        $warnings = @($analysis | Where-Object Severity -eq 'Warning')
        if ($warnings.Count -gt 0) {
            Write-Warning "$($warnings.Count) PSScriptAnalyzer warning(s) require review."
            $warnings | Format-Table RuleName,ScriptName,Line,Message -AutoSize
        }
        if ($errors.Count -gt 0) {
            $errors | Format-Table RuleName,Severity,ScriptName,Line,Message -AutoSize
            throw "$($errors.Count) PSScriptAnalyzer error(s) found."
        }
    } else {
        Write-Host 'PSScriptAnalyzer is not installed; skipping analysis.' -ForegroundColor Yellow
    }
}

Remove-Module PSCertHelper -ErrorAction SilentlyContinue
Import-Module (Join-Path $moduleBuildRoot 'PSCertHelper.psd1') -Force -ErrorAction Stop
$expectedCommands = @('Export-PSCertReport', 'Get-PSCertInspection', 'Show-PSCertHelper')
$actualCommands = @(Get-Command -Module PSCertHelper | Select-Object -ExpandProperty Name)
if (@(Compare-Object $expectedCommands $actualCommands).Count -ne 0) { throw 'The staged module exports unexpected commands.' }
Write-Host "Built module at $moduleBuildRoot"
