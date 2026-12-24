Set-StrictMode -Version Latest

if ($env:OS -ne 'Windows_NT') {
    throw 'PSCertHelper requires Windows.'
}

$endpointSource = @'
using System;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace PSCertHelper {
    public sealed class EndpointResult {
        public X509Certificate2 Certificate;
        public SslPolicyErrors PolicyErrors;
        public string HandshakeError;
    }
    public static class EndpointProbe {
        public static EndpointResult Inspect(string host, int port, int timeoutMilliseconds) {
            var result = new EndpointResult();
            using (var client = new TcpClient()) {
                var connect = client.BeginConnect(host, port, null, null);
                using (connect.AsyncWaitHandle) {
                    if (!connect.AsyncWaitHandle.WaitOne(timeoutMilliseconds))
                        throw new TimeoutException("The TCP connection timed out.");
                    client.EndConnect(connect);
                }
                RemoteCertificateValidationCallback callback = (sender, certificate, chain, errors) => {
                    result.PolicyErrors = errors;
                    if (certificate != null)
                        result.Certificate = new X509Certificate2(certificate.GetRawCertData());
                    return true;
                };
                using (var ssl = new SslStream(client.GetStream(), false, callback)) {
                    var auth = ssl.BeginAuthenticateAsClient(host, null, SslProtocols.None, false, null, null);
                    using (auth.AsyncWaitHandle) {
                        if (!auth.AsyncWaitHandle.WaitOne(timeoutMilliseconds)) {
                            if (result.Certificate == null)
                                throw new TimeoutException("The TLS handshake timed out.");
                            result.HandshakeError = "The TLS handshake timed out after receiving a certificate.";
                        } else {
                            try { ssl.EndAuthenticateAsClient(auth); }
                            catch (Exception ex) {
                                if (result.Certificate == null) throw;
                                result.HandshakeError = ex.Message;
                            }
                        }
                    }
                }
            }
            if (result.Certificate == null)
                throw new AuthenticationException("The endpoint did not provide a certificate.");
            return result;
        }
    }
}
'@
if (-not ('PSCertHelper.EndpointProbe' -as [type])) {
    Add-Type -TypeDefinition $endpointSource -IgnoreWarnings -WarningAction SilentlyContinue
}

function Get-InspectionResult {
    param(
        [Parameter(Mandatory)] [Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [Parameter(Mandatory)] [string] $Source,
        [Parameter(Mandatory)] [string] $PrivateKeyAvailability,
        [switch] $OnlineRevocation,
        [AllowNull()] $Endpoint
    )

    $now = [DateTime]::Now
    $dateState = if ($now -lt $Certificate.NotBefore) {
        [pscustomobject]@{ Status = 'Failure'; Explanation = 'The certificate is not valid yet.' }
    } elseif ($now -gt $Certificate.NotAfter) {
        [pscustomobject]@{ Status = 'Failure'; Explanation = 'The certificate has expired.' }
    } else {
        [pscustomobject]@{ Status = 'Success'; Explanation = 'The certificate is currently within its validity dates.' }
    }
    $san = @()
    $keyUsage = @()
    $extendedKeyUsage = @()
    foreach ($extension in $Certificate.Extensions) {
        switch ($extension.Oid.Value) {
            '2.5.29.17' { $san += $extension.Format($true).Trim() }
            '2.5.29.15' { $keyUsage += $extension.Format($true).Trim() }
            '2.5.29.37' { $extendedKeyUsage += $extension.Format($true).Trim() }
        }
    }

    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode = if ($OnlineRevocation) { 'Online' } else { 'Offline' }
        $chain.ChainPolicy.RevocationFlag = 'ExcludeRoot'
        $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(10)
        $downloadsDisabled = $false
        if (-not $OnlineRevocation -and $chain.ChainPolicy.PSObject.Properties['DisableCertificateDownloads']) {
            $chain.ChainPolicy.DisableCertificateDownloads = $true
            $downloadsDisabled = $true
        }
        $chainBuilt = $chain.Build($Certificate)
        $statuses = @($chain.ChainStatus | ForEach-Object {
            [pscustomobject]@{ Code = $_.Status.ToString(); Description = $_.StatusInformation.Trim() }
        })
        $elements = @($chain.ChainElements | ForEach-Object {
            [pscustomobject]@{
                Subject = $_.Certificate.Subject
                Issuer = $_.Certificate.Issuer
                Thumbprint = $_.Certificate.Thumbprint
                Status = @($_.ChainElementStatus | ForEach-Object {
                    [pscustomobject]@{ Code = $_.Status.ToString(); Description = $_.StatusInformation.Trim() }
                })
            }
        })
        $flags = [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::NoError
        foreach ($item in $chain.ChainStatus) { $flags = $flags -bor $item.Status }
        $revoked = [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::Revoked
        $unknownRevocation = [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::RevocationStatusUnknown -bor
            [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::OfflineRevocation
        $incomplete = [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::PartialChain -bor
            [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot
        $revocation = if ($flags -band $revoked) {
            [pscustomobject]@{ Status = 'Failure'; Explanation = 'A certificate in the chain is reported revoked.' }
        } elseif (($flags -band $unknownRevocation) -or ($flags -band $incomplete)) {
            [pscustomobject]@{ Status = 'Unknown'; Explanation = 'Revocation could not be established for the complete chain.' }
        } else {
            [pscustomobject]@{ Status = 'Success'; Explanation = 'The chain check reported no revocation failure for certificates checked (the root is excluded).' }
        }
        $chainCheck = if ($chainBuilt) {
            [pscustomobject]@{ Status = 'Success'; Explanation = 'Windows built and validated the certificate chain under the selected policy.' }
        } elseif ($flags -band $unknownRevocation -and -not ($flags -band (-bnot $unknownRevocation))) {
            [pscustomobject]@{ Status = 'Unknown'; Explanation = 'Chain validation could not establish revocation status.' }
        } else {
            [pscustomobject]@{ Status = 'Failure'; Explanation = 'Windows did not validate the chain; review the chain status details.' }
        }
        $trust = if ($flags -band [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot) {
            [pscustomobject]@{ Status = 'Failure'; Explanation = 'The chain ends at an untrusted root.' }
        } elseif ($flags -band [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::PartialChain) {
            [pscustomobject]@{ Status = 'Unknown'; Explanation = 'A complete chain could not be built, so trust could not be established.' }
        } elseif ($chainBuilt) {
            [pscustomobject]@{ Status = 'Success'; Explanation = 'Windows found a trusted root for the built chain.' }
        } else {
            [pscustomobject]@{ Status = 'Unknown'; Explanation = 'Trust could not be independently established; review the chain status.' }
        }
        $downloadNote = if ($OnlineRevocation) {
            'Online chain and revocation checks may contact certificate authorities.'
        } elseif ($downloadsDisabled) {
            'Certificate downloads were disabled for this chain check; revocation uses cached information.'
        } else {
            'Revocation uses cached information. This runtime cannot disable automatic issuer downloads during chain building.'
        }
    } finally {
        $chain.Dispose()
    }
    $hostname = [pscustomobject]@{ Status = 'Unknown'; Explanation = 'Hostname matching is only checked for an HTTPS endpoint.' }
    $transport = [pscustomobject]@{ Status = 'Unknown'; Explanation = 'No HTTPS handshake was performed.' }
    $tlsValidation = [pscustomobject]@{ Status = 'Unknown'; Explanation = 'No HTTPS validation was performed.' }
    if ($null -ne $Endpoint) {
        if ($Endpoint.PolicyErrors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) {
            $hostname = [pscustomobject]@{ Status = 'Failure'; Explanation = 'The endpoint hostname does not match the certificate.' }
        } else {
            $hostname = [pscustomobject]@{ Status = 'Success'; Explanation = 'Windows TLS hostname validation matched the endpoint name.' }
        }
        if ($Endpoint.HandshakeError) {
            $transport = [pscustomobject]@{ Status = 'Failure'; Explanation = "The TLS handshake did not finish: $($Endpoint.HandshakeError)" }
        } else {
            $transport = [pscustomobject]@{ Status = 'Success'; Explanation = 'The TLS handshake completed; no application data was sent.' }
        }
        if ($Endpoint.PolicyErrors -eq [Net.Security.SslPolicyErrors]::None) {
            $tlsValidation = [pscustomobject]@{ Status = 'Success'; Explanation = 'The TLS stack reported no certificate validation errors.' }
        } else {
            $tlsValidation = [pscustomobject]@{ Status = 'Failure'; Explanation = "The TLS stack reported: $($Endpoint.PolicyErrors). The connection accepted these errors only to inspect the certificate." }
        }
        $downloadNote += ' The TLS handshake uses platform validation and may perform network retrieval even in offline mode.'
    }
    [pscustomobject]@{
        PSTypeName = 'PSCertHelper.Inspection'
        Source = $Source
        InspectedAt = [DateTimeOffset]::Now.ToString('o')
        Subject = $Certificate.Subject
        Issuer = $Certificate.Issuer
        Thumbprint = $Certificate.Thumbprint
        SerialNumber = $Certificate.SerialNumber
        NotBefore = $Certificate.NotBefore.ToString('o')
        NotAfter = $Certificate.NotAfter.ToString('o')
        SubjectAlternativeNames = $san
        KeyUsage = $keyUsage
        ExtendedKeyUsage = $extendedKeyUsage
        PublicKeyAlgorithm = $Certificate.PublicKey.Oid.FriendlyName
        PublicKeyAlgorithmOid = $Certificate.PublicKey.Oid.Value
        SignatureAlgorithm = $Certificate.SignatureAlgorithm.FriendlyName
        SignatureAlgorithmOid = $Certificate.SignatureAlgorithm.Value
        PrivateKeyAvailability = $PrivateKeyAvailability
        Validity = $dateState
        Hostname = $hostname
        Handshake = $transport
        TlsValidation = $tlsValidation
        Chain = $chainCheck
        Trust = $trust
        ChainStatus = $statuses
        ChainElements = $elements
        Revocation = $revocation
        RevocationMode = if ($OnlineRevocation) { 'Online' } else { 'Offline' }
        NetworkLimitations = $downloadNote
        Guidance = @(
            'Identify the certificate owner, issuing CA, renewal process, and required names and usages.',
            'Arrange renewal with the issuing CA before expiry; verify the replacement and its chain.',
            'Coordinate installation and any binding or service changes separately, then verify the application.',
            'This report does not prove an application binding or that a private key is usable.'
        )
    }
}

function Get-PSCertInspection {
    <#
    .SYNOPSIS
    Inspects a Windows certificate without modifying certificates or stores.
    .DESCRIPTION
    Select a store certificate by location, store name and thumbprint, a public certificate file,
    a password-protected PFX/P12, or an HTTPS host and port. PFX keys are imported ephemerally.
    The default chain check uses cached revocation information. Depending on the runtime, issuer
    certificates may still be downloaded. Online checks may contact certificate authorities.
    HTTPS inspection accepts certificate validation errors to obtain the certificate; review the
    reported TLS validation result. The handshake may perform network retrieval even in offline mode.
    No application data is sent, and no certificates or stores are modified.
    .PARAMETER StoreLocation
    Explicit Windows certificate store location.
    .PARAMETER StoreName
    Explicit store name, such as My or Root.
    .PARAMETER Thumbprint
    Thumbprint of the certificate to inspect.
    .PARAMETER Path
    Path to one DER or PEM encoded public certificate.
    .PARAMETER PfxPath
    Path to a PFX or P12 file. Windows PowerShell requires .NET Framework 4.7.2 or newer for
    ephemeral key import.
    .PARAMETER Password
    PFX password supplied as a SecureString. Do not put passwords in command history.
    The caller owns this SecureString and should dispose it after inspection.
    .PARAMETER HostName
    HTTPS DNS name or IP address, without a scheme.
    .PARAMETER Port
    HTTPS TCP port, default 443.
    .PARAMETER TimeoutSeconds
    Timeout in seconds, from 1 to 300, default 15. Applied separately to the TCP connection
    and TLS authentication waits. This is not an overall inspection deadline; chain and
    revocation checks may take additional time.
    .PARAMETER OnlineRevocation
    Allow online chain and revocation checks, which may contact CA infrastructure.
    .EXAMPLE
    Get-PSCertInspection -Path .\server.cer

    Inspect one DER or PEM encoded public certificate.
    .EXAMPLE
    Get-PSCertInspection -StoreLocation CurrentUser -StoreName My -Thumbprint '0123456789ABCDEF'

    Inspect the matching certificate in the current user's personal store.
    .EXAMPLE
    $password = Read-Host 'PFX password' -AsSecureString
    try {
        Get-PSCertInspection -PfxPath .\certificate.pfx -Password $password
    } finally {
        $password.Dispose()
    }

    Inspect a PFX using an interactively supplied password and ephemeral key import.
    .EXAMPLE
    Get-PSCertInspection -HostName example.com -Port 443

    Inspect the certificate presented by an HTTPS endpoint.
    .EXAMPLE
    Get-PSCertInspection -Path .\server.cer -OnlineRevocation

    Allow online revocation checks while building the chain.
    .OUTPUTS
    PSCertHelper.Inspection

    An inspection report containing certificate details, checks, chain information, and guidance.
    .NOTES
    Private key presence does not establish that the key is usable. A report does not prove which
    certificate an application is configured to use.
    Unknown is inconclusive, not successful. Trust succeeds only when Windows validates the chain
    under the selected policy; review the separate validity, chain, revocation and TLS results.
    #>
    [CmdletBinding(DefaultParameterSetName = 'File')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Store')]
        [ValidateSet('CurrentUser', 'LocalMachine')] [string] $StoreLocation,
        [Parameter(Mandatory, ParameterSetName = 'Store')]
        [ValidateNotNullOrEmpty()] [string] $StoreName,
        [Parameter(Mandatory, ParameterSetName = 'Store')]
        [ValidateNotNullOrEmpty()] [string] $Thumbprint,
        [Parameter(Mandatory, ParameterSetName = 'File')]
        [ValidateNotNullOrEmpty()] [string] $Path,
        [Parameter(Mandatory, ParameterSetName = 'Pfx')]
        [ValidateNotNullOrEmpty()] [string] $PfxPath,
        [Parameter(Mandatory, ParameterSetName = 'Pfx')]
        [Security.SecureString] $Password,
        [Parameter(Mandatory, ParameterSetName = 'Endpoint')]
        [ValidateNotNullOrEmpty()] [string] $HostName,
        [Parameter(ParameterSetName = 'Endpoint')]
        [ValidateRange(1, 65535)] [int] $Port = 443,
        [Parameter(ParameterSetName = 'Endpoint')]
        [ValidateRange(1, 300)] [int] $TimeoutSeconds = 15,
        [switch] $OnlineRevocation
    )
    $certificate = $null
    $store = $null
    $storeCertificates = $null
    try {
        $endpoint = $null
        switch ($PSCmdlet.ParameterSetName) {
            'Store' {
                $store = [Security.Cryptography.X509Certificates.X509Store]::new($StoreName, $StoreLocation)
                $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
                $normalized = ($Thumbprint -replace '\s', '').ToUpperInvariant()
                $storeCertificates = $store.Certificates
                $found = @($storeCertificates | Where-Object Thumbprint -eq $normalized)
                if ($found.Count -ne 1) { throw "Expected one certificate matching the thumbprint; found $($found.Count)." }
                $certificate = $found[0]
                $source = "Store: $StoreLocation\$StoreName ($normalized)"
                $privateKey = if ($certificate.HasPrivateKey) { 'Present according to the store; usability is not tested.' } else { 'Not associated with this store certificate.' }
            }
            'File' {
                $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
                $bytes = [IO.File]::ReadAllBytes($resolved)
                $text = [Text.Encoding]::ASCII.GetString($bytes)
                if ($text -match '-----BEGIN ') {
                    if ($text -notmatch '\A\s*-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+)\s*-----END CERTIFICATE-----\s*\z') {
                        throw 'Expected exactly one PEM public certificate and no other content.'
                    }
                    $bytes = [Convert]::FromBase64String($Matches[1])
                }
                if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes) -ne 'Cert') {
                    throw 'The file must contain one public certificate, not a PFX or certificate collection.'
                }
                $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
                $source = "Public certificate file: $resolved"
                $privateKey = 'Unknown; a public certificate file cannot establish whether a private key exists elsewhere.'
            }
            'Pfx' {
                if ($PSVersionTable.PSEdition -eq 'Desktop') {
                    $release = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction Stop).Release
                    if ($release -lt 461808) { throw 'PFX inspection requires .NET Framework 4.7.2 or newer for ephemeral key import.' }
                }
                $resolved = (Resolve-Path -LiteralPath $PfxPath -ErrorAction Stop).ProviderPath
                $bytes = [IO.File]::ReadAllBytes($resolved)
                if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes) -ne 'Pfx') {
                    throw 'The file is not a PFX or P12.'
                }
                $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                    $bytes, $Password, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
                $source = "PFX file: $resolved"
                $privateKey = if ($certificate.HasPrivateKey) { 'Present in the ephemeral import; usability is not tested.' } else { 'Not associated with the selected PFX certificate.' }
            }
            'Endpoint' {
                if ($HostName -match '[/\\\s?#]' -or $HostName -match '://') { throw 'Specify a host name or IP address without a URL, path, or port.' }
                $endpoint = [PSCertHelper.EndpointProbe]::Inspect($HostName, $Port, $TimeoutSeconds * 1000)
                $certificate = $endpoint.Certificate
                $source = "HTTPS endpoint: $($HostName):$Port"
                $privateKey = 'Unknown; a TLS certificate does not reveal the server private key.'
            }
        }
        Get-InspectionResult -Certificate $certificate -Source $source -PrivateKeyAvailability $privateKey -OnlineRevocation:$OnlineRevocation -Endpoint $endpoint
    } finally {
        if ($null -ne $storeCertificates) {
            foreach ($storedCertificate in $storeCertificates) { $storedCertificate.Dispose() }
        } elseif ($null -ne $certificate) { $certificate.Dispose() }
        if ($null -ne $store) { $store.Close(); $store.Dispose() }
    }
}

function Export-PSCertReport {
    <#
    .SYNOPSIS
    Exports inspection results to text, JSON, or CSV.
    .DESCRIPTION
    Reports can contain sensitive certificate names, paths, and endpoint details. Protect them accordingly.
    Text uses the same readable layout as the graphical interface. JSON contains an array of reports;
    CSV represents nested fields as JSON text. The destination is overwritten if it exists. No private
    keys or PFX passwords are exported. At least one inspection result is required; an empty
    export fails rather than creating an empty report.
    .PARAMETER InputObject
    One PSCertHelper inspection result, accepted directly or from the pipeline. Pipeline results are
    collected and written together to the destination.
    .PARAMETER Path
    Destination file path. The file is written as UTF-8 and replaced if it already exists.
    .PARAMETER Format
    Output format: Text, Json, or Csv.
    .EXAMPLE
    Get-PSCertInspection -Path .\server.cer | Export-PSCertReport -Path .\report.txt -Format Text

    Write a human-readable report.
    .EXAMPLE
    Get-PSCertInspection -Path .\server.cer | Export-PSCertReport -Path .\report.json -Format Json

    Write the report as a JSON array.
    .EXAMPLE
    @('.\server.cer', '.\client.cer') |
        ForEach-Object { Get-PSCertInspection -Path $_ -ErrorAction Stop } |
        Export-PSCertReport -Path .\reports.json -Format Json

    Write multiple inspection results to one JSON array.
    .INPUTS
    PSCertHelper.Inspection

    Inspection results from Get-PSCertInspection.
    .OUTPUTS
    None
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)] [AllowNull()] [psobject] $InputObject,
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [ValidateSet('Text', 'Json', 'Csv')] [string] $Format
    )
    begin { $reports = [Collections.Generic.List[object]]::new() }
    process {
        if ($null -eq $InputObject) { return }
        if ($InputObject.PSObject.TypeNames -notcontains 'PSCertHelper.Inspection') {
            throw 'Only PSCertHelper inspection results can be exported.'
        }
        $reports.Add($InputObject)
    }
    end {
        if ($reports.Count -eq 0) {
            throw 'At least one PSCertHelper inspection result is required.'
        }
        Write-Warning 'Reports can contain sensitive certificate and endpoint details. Protect the output file.'
        switch ($Format) {
            'Json' { ConvertTo-Json -InputObject @($reports.ToArray()) -Depth 12 | Set-Content -LiteralPath $Path -Encoding UTF8 }
            'Text' {
                $sections = foreach ($report in $reports) {
                    Format-PSCertDisplay -Report $report
                }
                $separator = "`r`n`r`n============================================================`r`n`r`n"
                ("PSCertHelper report`r`n`r`n" + ($sections -join $separator)) | Set-Content -LiteralPath $Path -Encoding UTF8
            }
            'Csv' {
                $rows = foreach ($report in $reports) {
                    $row = [ordered]@{}
                    foreach ($property in $report.PSObject.Properties) {
                        $value = $property.Value
                        if ($value -is [array] -or $value -is [pscustomobject]) {
                            $row[$property.Name] = ConvertTo-Json -InputObject $value -Depth 12 -Compress
                        } else { $row[$property.Name] = $value }
                    }
                    [pscustomobject] $row
                }
                $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
            }
        }
    }
}

. (Join-Path $PSScriptRoot 'PSCertHelper.Gui.ps1')
Export-ModuleMember -Function Get-PSCertInspection, Export-PSCertReport, Show-PSCertHelper
