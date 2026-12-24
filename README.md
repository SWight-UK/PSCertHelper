# PSCertHelper

PSCertHelper inspects certificates on Windows and provides read-only renewal
guidance. It can inspect a public certificate file, PFX/P12, Windows certificate
store, or HTTPS endpoint. It does not install or renew certificates, change
stores or application bindings, or test whether a private key is usable.

## Requirements

- Windows with Windows PowerShell 5.1 or PowerShell 7.
- For PFX inspection in Windows PowerShell, .NET Framework 4.7.2 or newer.
- The graphical interface requires Windows Forms and an STA PowerShell session.

## Installation

After the module has been published to PowerShell Gallery:

```powershell
Install-Module PSCertHelper -Scope CurrentUser
Import-Module PSCertHelper
```

To use a local checkout instead, import its manifest:

```powershell
Import-Module .\PSCertHelper.psd1
```

For detailed command help, use:

```powershell
Get-Help Get-PSCertInspection -Full
Get-Help Export-PSCertReport -Full
Get-Help Show-PSCertHelper -Full
```

## Usage

Open the graphical interface from an STA session:

```powershell
Show-PSCertHelper
```

If needed, start an STA session with `powershell.exe -STA` or `pwsh.exe -STA`,
then import the module and run the command. Choose a source, enter the required
details, and select **Inspect**. The report can be exported from the interface.

Alternatively, inspect certificates from the command line:

```powershell
# One DER or PEM public certificate
$report = Get-PSCertInspection -Path .\server.cer

# A Windows store certificate
Get-PSCertInspection -StoreLocation CurrentUser -StoreName My -Thumbprint 'YOUR_THUMBPRINT'

# A PFX/P12; the password is requested interactively and keys are imported ephemerally
$password = Read-Host 'PFX password' -AsSecureString
try {
    Get-PSCertInspection -PfxPath .\server.pfx -Password $password
} finally {
    $password.Dispose()
}

# An HTTPS endpoint
Get-PSCertInspection -HostName example.com -Port 443 -TimeoutSeconds 15
```

`-TimeoutSeconds` accepts 1-300 seconds and defaults to 15. It applies separately
to the TCP connection and TLS authentication waits, not to the entire inspection.
Chain and revocation checks may take additional time.

Export one or more pipeline results to a single file:

```powershell
$report | Export-PSCertReport -Path .\report.txt -Format Text
$report | Export-PSCertReport -Path .\report.json -Format Json
$report | Export-PSCertReport -Path .\report.csv -Format Csv
```

To combine reports for multiple certificates:

```powershell
@('.\server.cer', '.\client.cer') |
    ForEach-Object { Get-PSCertInspection -Path $_ -ErrorAction Stop } |
    Export-PSCertReport -Path .\reports.json -Format Json
```

At least one inspection result is required. An empty export fails rather than
creating an empty report.

Existing destination files are overwritten. Text is human-readable, JSON is an
array of reports, and CSV encodes nested values as JSON. Reports can contain
sensitive certificate names, paths, and endpoint details; protect the files. PFX
passwords and private keys are not included.

## Interpreting results

Checks report success, failure, or unknown with an explanation. Chain details
label the leaf, intermediates, and root when present; a partial chain reports a
missing root. A root label identifies the chain terminus, not necessarily a
trusted certificate. Check the separate trust and chain results.

`Unknown` means the check is inconclusive, not successful. Trust reports
`Success` only when Windows successfully validates the chain under the selected
policy. An untrusted root reports `Failure`; a partial chain or another
validation failure reports `Unknown` for trust. Review the separate validity,
chain, revocation, hostname, and TLS results rather than treating trust alone
as proof that a certificate is suitable.

The default chain check uses cached revocation information. Some runtimes cannot
disable issuer downloads even in this mode. `-OnlineRevocation` permits online
chain and revocation checks. HTTPS inspection accepts certificate validation
errors to inspect the certificate and reports them separately; the TLS
handshake can itself trigger network retrieval even in offline mode. It sends no
application data. Private key presence does not establish usability, and the
report does not verify application bindings.

## Development and local testing

From the repository root, install Pester 5 or newer in each PowerShell edition
you plan to test. PSScriptAnalyzer is optional locally; install it to include
static analysis:

```powershell
Install-Module Pester -MinimumVersion 5.7.1 -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser
```

Run the build in both supported PowerShell editions:

```powershell
pwsh -NoProfile -File .\build.ps1
powershell.exe -NoProfile -File .\build.ps1
```

The build validates the manifest, runs Pester, checks for PSScriptAnalyzer errors
when the analyzer is installed, and stages the module for local use. Expect zero
failed tests and a `Built module` message. Test results are written to
`TestResults\Pester.xml`; module files are copied to `build\PSCertHelper`.
The build does not publish to PowerShell Gallery.

The local TLS integration test requires Python on `PATH` and Git for Windows
OpenSSL at `%ProgramFiles%\Git\usr\bin\openssl.exe`. It skips with an explanation
if either dependency is missing; these tools are not required to use the module.
The remaining tests use temporary certificates and reports.

For a quicker targeted run:

```powershell
Invoke-Pester -Path .\tests\PSCertHelper.Tests.ps1 -Output Detailed
```

The build accepts `-SkipTests` and `-SkipAnalyzer`, but those switches do not
provide full validation. The [CI workflow](.github/workflows/powershell.yml)
runs the build on Windows PowerShell and PowerShell 7.

See the [changelog](CHANGELOG.md) for release history and unreleased changes.

## License

[MIT](LICENSE)

