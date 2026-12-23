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
Get-PSCertInspection -PfxPath .\server.pfx -Password $password

# An HTTPS endpoint
Get-PSCertInspection -HostName example.com -Port 443 -TimeoutSeconds 15
```

Export one or more pipeline results to a single file:

```powershell
$report | Export-PSCertReport -Path .\report.txt -Format Text
$report | Export-PSCertReport -Path .\report.json -Format Json
$report | Export-PSCertReport -Path .\report.csv -Format Csv
```

Existing destination files are overwritten. Text is human-readable, JSON is an
array of reports, and CSV encodes nested values as JSON. Reports can contain
sensitive certificate names, paths, and endpoint details; protect the files. PFX
passwords and private keys are not included.

## Interpreting results

Checks report success, failure, or unknown with an explanation. Chain details
label the leaf, intermediates, and root when present; a partial chain reports a
missing root. A root label identifies the chain terminus, not necessarily a
trusted certificate. Check the separate trust and chain results.

The default chain check uses cached revocation information. Some runtimes cannot
disable issuer downloads even in this mode. `-OnlineRevocation` permits online
chain and revocation checks. HTTPS inspection accepts certificate validation
errors to inspect the certificate and reports them separately; the TLS
handshake can itself trigger network retrieval even in offline mode. It sends no
application data. Private key presence does not establish usability, and the
report does not verify application bindings.

## License

[MIT](LICENSE)

