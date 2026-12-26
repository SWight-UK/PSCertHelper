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
details, and select **Inspect**. Separate multiple paths, hostnames, or
thumbprints with `|` to inspect them together. For PFX files the same password
is used for each target. The Summary, Certificate details, Chain and policy,
and Guidance tabs group successful reports by source; failed targets appear in
the Summary. Successful reports can be exported together.
Batch targets share the other selected settings, such as the endpoint port and
IP override or the store location and name. The interface also exposes the
expiry warning threshold and endpoint timeout.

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

# Connect to a particular IP while keeping the DNS hostname for SNI and name validation
Get-PSCertInspection -HostName example.com -IPAddress 192.0.2.10

# Warn when 30 days or less remain rather than the default 60
Get-PSCertInspection -Path .\server.cer -ExpiryWarningDays 30
```

The console shows a concise summary by default. To see every property, use
`$report | Format-List *`; for automation or export, use `$report` directly
without piping through a `Format-*` command.

The summary displays expiry in local time with its UTC offset. It rounds down
to full days: for example, 60 days and 4 hours is shown as 60 full days. If less
than a full day remains, the summary says so. Expiry warnings are separate from
the validity result.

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
    Get-PSCertInspection -ErrorAction Continue -ErrorVariable inspectionErrors |
    Export-PSCertReport -Path .\reports.json -Format Json
$inspectionErrors
```

At least one inspection result is required. An empty export fails rather than
creating an empty report. Individual inspection failures are non-terminating by
default and include the target; use `-ErrorAction Stop` to stop at the first
failure. `Get-PSCertInspection` also accepts store, PFX and endpoint parameter
names from pipeline objects when the appropriate parameter set is selected.
For example, `@([pscustomobject]@{HostName='example.com'; Port=443}) |
Get-PSCertInspection -TimeoutSeconds 15` selects the endpoint parameter set.
Without an endpoint-specific parameter, pipeline input is interpreted as a
certificate-file path.

Existing destination files are overwritten. Text uses the same organized
sections as the GUI, JSON is an array of reports, and CSV encodes nested values
as JSON. Exports contain successful reports, not the errors from failed
targets. Reports can contain
sensitive certificate names, paths, and endpoint details; protect the files. PFX
passwords and private keys are not included. `-WhatIf` previews an export and
`-Confirm` requests confirmation. CSV content derived from a certificate is
untrusted input; take care when opening it in spreadsheet applications.

## Report schema

Reports have a `SchemaVersion` of `1.0` and include the producing
`ModuleVersion`. This version introduces structured `SubjectAlternativeNames`
with `Type` and `Value`; unknown SAN types are represented as base64 encoded
values. `PublicKeySize` is null when it cannot be determined. Timestamps are ISO
8601 strings with offsets. `DaysRemaining` is the signed number of full days
remaining rounded down, so an expired certificate can have a negative value.
`ExpiryWarning` is true when the certificate has not expired and its precise
remaining lifetime is at most `ExpiryWarningDays` (60 by default). This warning
does not replace the validity check.

Checks include `Status`, `ReasonCode` and an explanation. The endpoint section
reports the connected IP and the negotiated TLS protocol when available; one
negotiated protocol does not enumerate every protocol a server supports. The
chain elements are the chain Windows built, not necessarily what the server
sent. `ChainPolicy`, `ChainStatus`, and `ChainEvidence` describe the validation
and its limits; the server-presented chain is currently unavailable.

## Interpreting results

Checks report success, failure, or unknown with an explanation. Chain details
label the leaf and intermediates. A self-issued chain terminus is shown as a
root candidate, not proof of a root or trust; a partial chain reports that the
root is absent from the reported chain. Check the separate trust and chain
results.

`Unknown` means the check is inconclusive, not successful. Trust reports
`Success` only when Windows successfully validates the chain under the selected
policy. An untrusted root reports `Failure`; otherwise, a partial chain or another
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

The build stages the module, validates its manifest, runs Pester against the staged
module, and checks for PSScriptAnalyzer errors when the analyzer is installed.
It displays analyzer warnings for review. Expect zero failed tests and a
`Built module` message. Test results are written to
`TestResults\Pester.xml`; module files are copied to `build\PSCertHelper`.
Staging refuses unexpected files rather than deleting them. The build does not
publish to PowerShell Gallery.

The build's `Write-Host` analyzer warnings are for progress messages. The test
job's runspace warnings refer to parameters explicitly supplied with
`Start-Job -ArgumentList`; they are not captured outer variables.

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

## Gallery release process

Before enabling releases, configure the GitHub environment named `psgallery`
with required reviewers and an environment secret named `PSGALLERY_API_KEY`.
Protect the API key, restrict who can modify the environment and release tags,
and rotate the key as needed. Environment protection must be configured in
repository settings; the workflow file alone does not enforce reviewer approval.
The publish job checks that the environment has a required reviewer and fails
closed if it does not, but repository administrators must still configure and
maintain that protection before running a release.
Validate the build, release notes, artifact contents, Gallery account ownership,
module name, and version first.

The CI workflow runs both shell editions, uploads the validated module for a
`v<version>` tag, and publishes only after the environment gate is approved.
The tag must match the manifest version. It checks for an existing Gallery
version and runs `Publish-Module -WhatIf` before publishing. The workflow is
configured for the public PowerShell Gallery, not a private repository. Test
installation of the staged module separately using a local or private repository
before relying on the release process. The workflow cannot replace a published
version: correct a failed release with an appropriate new version. Pushing a
matching tag starts the gated workflow; approving its publish job can publish
the package publicly.

## License

[MIT](LICENSE)

