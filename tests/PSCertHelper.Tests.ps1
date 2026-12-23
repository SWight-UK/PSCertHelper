BeforeAll {
    $modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSCertHelper.psd1'
    Import-Module $modulePath -Force
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=localhost', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $sanBuilder = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $sanBuilder.AddDnsName('localhost')
    $request.CertificateExtensions.Add($sanBuilder.Build())
    $current = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(10))
    $expired = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-10), [DateTimeOffset]::UtcNow.AddDays(-1))
    $future = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(1), [DateTimeOffset]::UtcNow.AddDays(10))
    $issuerRsa = [Security.Cryptography.RSA]::Create(2048)
    $issuerRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=Temporary issuer', $issuerRsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $issuerRequest.CertificateExtensions.Add(
        [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $true, 1, $true))
    $issuer = $issuerRequest.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-2), [DateTimeOffset]::UtcNow.AddDays(20))
    $leaf = $request.Create($issuer, [DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(10), [byte[]](1, 2, 3, 4))
    $currentPath = Join-Path $TestDrive 'current.cer'
    $expiredPath = Join-Path $TestDrive 'expired.cer'
    $futurePath = Join-Path $TestDrive 'future.cer'
    $pfxPath = Join-Path $TestDrive 'current.pfx'
    $leafPath = Join-Path $TestDrive 'incomplete-chain.cer'
    [IO.File]::WriteAllBytes($currentPath, $current.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    [IO.File]::WriteAllBytes($expiredPath, $expired.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    [IO.File]::WriteAllBytes($futurePath, $future.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    [IO.File]::WriteAllBytes($pfxPath, $current.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'test-only-password'))
    [IO.File]::WriteAllBytes($leafPath, $leaf.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    $securePassword = [Security.SecureString]::new()
    foreach ($character in 'test-only-password'.ToCharArray()) { $securePassword.AppendChar($character) }
}

AfterAll {
    $securePassword.Dispose()
    $current.Dispose()
    $expired.Dispose()
    $future.Dispose()
    $leaf.Dispose()
    $issuer.Dispose()
    $issuerRsa.Dispose()
    $rsa.Dispose()
}

Describe 'Command help' {
    It 'documents inspection networking and each export parameter' {
        $inspectionHelp = Get-Help Get-PSCertInspection -Full
        ($inspectionHelp.description.text -join ' ') | Should -Match 'validation errors'
        ($inspectionHelp.parameters.parameter | Where-Object name -eq 'TimeoutSeconds').description.text |
            Should -Match 'seconds'
        $exportHelp = Get-Help Export-PSCertReport -Full
        foreach ($name in @('InputObject', 'Path', 'Format')) {
            $parameter = $exportHelp.parameters.parameter | Where-Object name -eq $name
            ($parameter.description.text -join ' ') | Should -Not -BeNullOrEmpty
        }
        ($exportHelp.parameters.parameter | Where-Object name -eq 'Path').description.text |
            Should -Match 'replaced'
    }

    It 'documents the graphical interface STA requirement' {
        $help = Get-Help Show-PSCertHelper -Full
        ($help.description.text -join ' ') | Should -Match 'STA'
        @($help.examples.example).Count | Should -BeGreaterThan 0
    }
}

Describe 'Certificate inspection' {
    It 'reports valid dates and an untrusted self-signed chain accurately' {
        $result = Get-PSCertInspection -Path $currentPath
        $result.Validity.Status | Should -Be 'Success'
        $result.Chain.Status | Should -Be 'Failure'
        $result.Trust.Status | Should -Be 'Failure'
        $result.Revocation.Status | Should -Be 'Unknown'
        $result.SubjectAlternativeNames -join ' ' | Should -Match 'localhost'
        $result.PrivateKeyAvailability | Should -Match 'Unknown'
        $result.NetworkLimitations | Should -Match 'cached'
    }

    It 'reports an expired certificate' {
        (Get-PSCertInspection -Path $expiredPath).Validity.Explanation | Should -Match 'expired'
    }

    It 'reports a not-yet-valid certificate' {
        (Get-PSCertInspection -Path $futurePath).Validity.Explanation | Should -Match 'not valid yet'
    }

    It 'reports an incomplete chain and unknown trust and revocation' {
        $result = Get-PSCertInspection -Path $leafPath
        $result.Chain.Status | Should -Be 'Failure'
        $result.Trust.Status | Should -Be 'Unknown'
        $result.Revocation.Status | Should -Be 'Unknown'
        $result.ChainStatus.Code -join ',' | Should -Match 'PartialChain'
    }

    It 'imports the PFX ephemerally and does not expose a password or key in the report' {
        $result = Get-PSCertInspection -PfxPath $pfxPath -Password $securePassword
        $result.PrivateKeyAvailability | Should -Match 'ephemeral'
        $json = ConvertTo-Json -InputObject $result -Depth 12
        $json | Should -Not -Match 'test-only-password|BEGIN.*PRIVATE KEY'
    }

    It 'passes an ephemeral Windows key to the inspection boundary' {
        Mock -ModuleName PSCertHelper Get-InspectionResult {
            param($Certificate)
            $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
            try { [pscustomobject]@{ IsEphemeral = $key.Key.IsEphemeral } }
            finally { $key.Dispose() }
        }
        (Get-PSCertInspection -PfxPath $pfxPath -Password $securePassword).IsEphemeral | Should -BeTrue
    }

    It 'rejects a PFX passed as a public file and rejects a wrong password' {
        { Get-PSCertInspection -Path $pfxPath -ErrorAction Stop } | Should -Throw
        $wrong = [Security.SecureString]::new()
        foreach ($character in 'wrong'.ToCharArray()) { $wrong.AppendChar($character) }
        try { { Get-PSCertInspection -PfxPath $pfxPath -Password $wrong -ErrorAction Stop } | Should -Throw }
        finally { $wrong.Dispose() }
    }

    It 'reports connection errors instead of fabricating a result' {
        { Get-PSCertInspection -HostName '127.0.0.1' -Port 1 -ErrorAction Stop } | Should -Throw
    }
}

Describe 'Local TLS endpoint' {
    It 'inspects an untrusted certificate and checks matching and mismatched hostnames' {
        $openssl = Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'
        $python = Get-Command python -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $openssl) -or -not $python) {
            Set-ItResult -Skipped -Because 'Git for Windows OpenSSL and Python are required for the local TLS test.'
            return
        }
        $portFile = Join-Path $TestDrive 'port.txt'
        $certFile = Join-Path $TestDrive 'tls-cert.pem'
        $keyFile = Join-Path $TestDrive 'tls-test-key.pem'
        $previousErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $openssl req -x509 -newkey rsa:2048 -nodes -keyout $keyFile -out $certFile -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' 2>$null
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($LASTEXITCODE -ne 0) { throw 'Failed to generate the temporary TLS test certificate.' }
        $serverScript = Join-Path $TestDrive 'tls-server.py'
        $python = @'
import socket, ssl, sys
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    with open(sys.argv[3], "w") as port:
        port.write(str(listener.getsockname()[1]))
    for _ in range(2):
        client, _ = listener.accept()
        with context.wrap_socket(client, server_side=True):
            pass
'@
        [IO.File]::WriteAllText($serverScript, $python)
        $server = Start-Job -ArgumentList $serverScript, $certFile, $keyFile, $portFile -ScriptBlock {
            param($ScriptPath, $CertificatePath, $KeyPath, $PortFile)
            & python $ScriptPath $CertificatePath $KeyPath $PortFile
            if ($LASTEXITCODE -ne 0) { throw 'Local TLS test server failed.' }
        }
        try {
            $deadline = [DateTime]::UtcNow.AddSeconds(20)
            while (-not (Test-Path -LiteralPath $portFile) -and [DateTime]::UtcNow -lt $deadline) {
                if ($server.State -ne 'Running') { throw "Local TLS server failed: $(Receive-Job $server | Out-String)" }
                Start-Sleep -Milliseconds 100
            }
            if (-not (Test-Path -LiteralPath $portFile)) { throw 'Local TLS server did not start.' }
            $port = [int] (Get-Content -LiteralPath $portFile -Raw)
            try { $matching = Get-PSCertInspection -HostName localhost -Port $port }
            catch {
                $null = Wait-Job $server -Timeout 3
                $serverErrors = @($server.ChildJobs[0].Error | ForEach-Object { $_.ToString() }) -join '; '
                throw "Endpoint inspection failed: $($_.Exception.Message); server errors: $serverErrors"
            }
            $mismatched = Get-PSCertInspection -HostName 127.0.0.1 -Port $port
            $matching.Hostname.Status | Should -Be 'Success'
            $matching.TlsValidation.Status | Should -Be 'Failure'
            $matching.Handshake.Status | Should -Be 'Success'
            $mismatched.Hostname.Status | Should -Be 'Failure'
            $mismatched.TlsValidation.Status | Should -Be 'Failure'
            $null = Wait-Job $server -Timeout 10
            $server.State | Should -Be 'Completed'
            Receive-Job $server -ErrorAction Stop
        } finally {
            if ($server.State -eq 'Running') { Stop-Job $server }
            Remove-Job $server -Force
        }
    }
}

Describe 'GUI inspection display' {
    It 'presents certificate results and chain details as readable text' {
        $result = Get-PSCertInspection -Path $currentPath
        $display = & (Get-Module PSCertHelper) {
            param($report)
            Format-PSCertDisplay -Report $report
        } $result
        $display | Should -Match 'Validity: Success -'
        $display | Should -Match 'Trust: Failure -'
        $display | Should -Match 'Revocation: Unknown -'
        $display | Should -Match $result.Thumbprint
        $display | Should -Match 'CHAIN DETAILS'
        $display | Should -Match 'UntrustedRoot'
        $display | Should -Match 'Leaf / root certificate \(chain terminus\)'
        $display | Should -Match 'RENEWAL CHECKLIST'
        $display | Should -Not -Match '"Subject"\s*:'
    }

    It 'labels leaf, intermediate, and root certificates and identifies a missing root' {
        $result = Get-PSCertInspection -Path $currentPath
        $result.ChainElements = @(
            [pscustomobject]@{ Subject = 'CN=Leaf'; Issuer = 'CN=Intermediate'; Thumbprint = 'leaf'; Status = @() }
            [pscustomobject]@{ Subject = 'CN=Intermediate'; Issuer = 'CN=Root'; Thumbprint = 'intermediate'; Status = @() }
            [pscustomobject]@{ Subject = 'CN=Root'; Issuer = 'CN=Root'; Thumbprint = 'root'; Status = @() }
        )
        $display = & (Get-Module PSCertHelper) { param($report) Format-PSCertDisplay -Report $report } $result
        $display | Should -Match 'Leaf certificate'
        $display | Should -Match 'Intermediate certificate 1'
        $display | Should -Match 'Root certificate \(chain terminus\)'
        $display | Should -Not -Match 'Root certificate: Not present'

        $result.ChainElements = $result.ChainElements[0..1]
        $result.ChainStatus = @([pscustomobject]@{ Code = 'PartialChain'; Description = 'A partial chain was built.' })
        $display = & (Get-Module PSCertHelper) { param($report) Format-PSCertDisplay -Report $report } $result
        $display | Should -Match 'Intermediate certificate 1'
        $display | Should -Match 'Root certificate: Not present in the reported chain'
    }

    It 'shows distinct status text and colours and resets stale results' {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $validity = [Windows.Forms.Label]::new()
        $hostname = [Windows.Forms.Label]::new()
        $chain = [Windows.Forms.Label]::new()
        $tooltip = [Windows.Forms.ToolTip]::new()
        try {
            $badges = [ordered]@{
                Validity = @{ Label = $validity; Caption = 'Validity' }
                Hostname = @{ Label = $hostname; Caption = 'Hostname' }
                Chain = @{ Label = $chain; Caption = 'Chain' }
            }
            $report = [pscustomobject]@{
                Validity = [pscustomobject]@{ Status = 'Success'; Explanation = 'Valid dates.' }
                Hostname = [pscustomobject]@{ Status = 'Failure'; Explanation = 'Name mismatch.' }
                Chain = [pscustomobject]@{ Status = 'Unknown'; Explanation = 'Not established.' }
            }
            & (Get-Module PSCertHelper) {
                param($items, $tip, $result)
                Show-InspectionStatus -Badges $items -Tooltip $tip -Report $result
            } $badges $tooltip $report
            $validity.Text | Should -Be 'Validity: Success'
            $hostname.AccessibleName | Should -Be 'Hostname: Failure'
            $chain.Text | Should -Be 'Chain: Unknown'
            $tooltip.GetToolTip($chain) | Should -Be 'Not established.'
            if (-not [Windows.Forms.SystemInformation]::HighContrast) {
                $validity.BackColor.ToArgb() | Should -Not -Be $hostname.BackColor.ToArgb()
                $hostname.BackColor.ToArgb() | Should -Not -Be $chain.BackColor.ToArgb()
            }
            & (Get-Module PSCertHelper) {
                param($items, $tip)
                Show-InspectionStatus -Badges $items -Tooltip $tip -Report $null
            } $badges $tooltip
            $validity.Text | Should -Be 'Validity: Not checked'
            $tooltip.GetToolTip($validity) | Should -Match 'Run an inspection'
        } finally {
            $validity.Dispose()
            $hostname.Dispose()
            $chain.Dispose()
            $tooltip.Dispose()
        }
    }
}

Describe 'Report exports' {
    It 'rejects export calls with no inspection reports' {
        $reportPath = Join-Path $TestDrive 'empty.json'
        { Export-PSCertReport -Path $reportPath -Format Json -ErrorAction Stop } |
            Should -Throw 'At least one PSCertHelper inspection result is required.'
    }

    It 'exports multiple inspection reports as one JSON array' {
        $reportPath = Join-Path $TestDrive 'multiple.json'
        @(Get-PSCertInspection -Path $currentPath; Get-PSCertInspection -Path $expiredPath) |
            Export-PSCertReport -Path $reportPath -Format Json -WarningAction SilentlyContinue
        $reports = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
        @($reports).Count | Should -Be 2
    }

    It 'exports nested certificate details to <Format>' -ForEach @(
        @{ Format = 'Text'; Extension = 'txt' }
        @{ Format = 'Json'; Extension = 'json' }
        @{ Format = 'Csv'; Extension = 'csv' }
    ) {
        $reportPath = Join-Path $TestDrive "report.$Extension"
        $result = Get-PSCertInspection -Path $currentPath
        $result | Export-PSCertReport -Path $reportPath -Format $Format -WarningAction SilentlyContinue
        $text = Get-Content -LiteralPath $reportPath -Raw
        $text | Should -Match $result.Thumbprint
        $text | Should -Match 'ChainElements'
        $text | Should -Not -Match 'test-only-password|BEGIN.*PRIVATE KEY'
        if ($Format -eq 'Text') {
            $text | Should -Match 'PSCertHelper report'
            $text | Should -Match 'CERTIFICATE INSPECTION'
            $text | Should -Match 'CHAIN DETAILS'
            $text | Should -Not -Match '^\s*\{'
        }
    }
}
