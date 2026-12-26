BeforeAll {
    $modulePath = if ($env:PSCERTHELPER_TEST_MODULE) {
        $env:PSCERTHELPER_TEST_MODULE
    } else {
        Join-Path (Split-Path $PSScriptRoot -Parent) 'PSCertHelper.psd1'
    }
    Import-Module $modulePath -Force
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=localhost', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $sanBuilder = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $sanBuilder.AddDnsName('localhost')
    $sanBuilder.AddIpAddress([Net.IPAddress]::Parse('127.0.0.1'))
    $sanBuilder.AddEmailAddress('test@example.invalid')
    $request.CertificateExtensions.Add($sanBuilder.Build())
    $current = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(10))
    $expired = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-10), [DateTimeOffset]::UtcNow.AddDays(-1))
    $future = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(1), [DateTimeOffset]::UtcNow.AddDays(10))
    $insideWarning = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(60).AddHours(-1))
    $outsideWarning = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(60).AddHours(1))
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
    $insideWarningPath = Join-Path $TestDrive 'inside-warning.cer'
    $outsideWarningPath = Join-Path $TestDrive 'outside-warning.cer'
    $pfxPath = Join-Path $TestDrive 'current.pfx'
    $leafPath = Join-Path $TestDrive 'incomplete-chain.cer'
    [IO.File]::WriteAllBytes($currentPath, $current.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    [IO.File]::WriteAllBytes($expiredPath, $expired.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    [IO.File]::WriteAllBytes($futurePath, $future.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    [IO.File]::WriteAllBytes($insideWarningPath, $insideWarning.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    [IO.File]::WriteAllBytes($outsideWarningPath, $outsideWarning.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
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
    $insideWarning.Dispose()
    $outsideWarning.Dispose()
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
        ($inspectionHelp.parameters.parameter | Where-Object name -eq 'IPAddress').description.text -join ' ' |
            Should -Match 'DNS hostname'
        ($inspectionHelp.parameters.parameter | Where-Object name -eq 'ExpiryWarningDays').description.text -join ' ' |
            Should -Match 'precise remaining lifetime'
        ($inspectionHelp.inputTypes | Out-String) | Should -Match 'System.String'
        ($inspectionHelp.inputTypes | Out-String) | Should -Match 'System.Management.Automation.PSObject'
        $exportHelp = Get-Help Export-PSCertReport -Full
        ($exportHelp.description.text -join ' ') | Should -Match 'Failed-target errors'
        ($exportHelp.description.text -join ' ') | Should -Match 'spreadsheet'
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
        ($help.description.text -join ' ') | Should -Match 'Exports contain successful reports'
        ($help.description.text -join ' ') | Should -Match 'Batch targets share'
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
        $result.SubjectAlternativeNames[0].Type | Should -Be 'DNS'
        $result.SubjectAlternativeNames[0].Value | Should -Be 'localhost'
        ($result.SubjectAlternativeNames | Where-Object Type -eq 'IP').Value | Should -Be '127.0.0.1'
        ($result.SubjectAlternativeNames | Where-Object Type -eq 'Email').Value | Should -Be 'test@example.invalid'
        $result.PrivateKeyAvailability | Should -Match 'Unknown'
        $result.NetworkLimitations | Should -Match 'cached'
    }

    It 'reports an expired certificate' {
        (Get-PSCertInspection -Path $expiredPath).Validity.Explanation | Should -Match 'expired'
    }

    It 'reports versioned output and applies the configurable expiry threshold' {
        $result = Get-PSCertInspection -Path $currentPath
        $result.SchemaVersion | Should -Be '1.0'
        $result.ModuleVersion | Should -Be (Get-Module PSCertHelper).Version.ToString()
        $result.PublicKeySize | Should -Be 2048
        $result.ExpiryWarningDays | Should -Be 60
        $result.ExpiryWarning | Should -BeTrue
        $result.Guidance -join ' ' | Should -Match 'expires within 60 days'
        $result.Validity.ReasonCode | Should -Be 'WithinValidity'
        (Get-PSCertInspection -Path $currentPath -ExpiryWarningDays 1).ExpiryWarning | Should -BeFalse
        (Get-PSCertInspection -Path $insideWarningPath).ExpiryWarning | Should -BeTrue
        (Get-PSCertInspection -Path $outsideWarningPath).ExpiryWarning | Should -BeFalse
        $expiredResult = Get-PSCertInspection -Path $expiredPath
        $expiredResult.Validity.ReasonCode | Should -Be 'Expired'
        $expiredResult.Guidance -join ' ' | Should -Match 'expired certificate'
    }

    It 'uses the exact expiry boundary and floors signed days' {
        $now = [DateTime]::SpecifyKind([datetime]'2026-01-01', [DateTimeKind]::Utc)
        $results = & (Get-Module PSCertHelper) {
            param($time)
            @(
                Get-ExpiryDetail -Now $time -NotAfter $time.AddDays(60) -WarningDays 60
                Get-ExpiryDetail -Now $time -NotAfter $time.AddDays(60).AddSeconds(1) -WarningDays 60
                Get-ExpiryDetail -Now $time -NotAfter $time.AddSeconds(-1) -WarningDays 60
            )
        } $now
        $results[0].Warning | Should -BeTrue
        $results[0].DaysRemaining | Should -Be 60
        $results[1].Warning | Should -BeFalse
        $results[2].Warning | Should -BeFalse
        $results[2].DaysRemaining | Should -Be -1
    }

    It 'continues a pipeline after an individual file fails' {
        $errors = @()
        $results = @($currentPath, (Join-Path $TestDrive 'missing.cer'), $expiredPath) |
            Get-PSCertInspection -ErrorAction Continue -ErrorVariable +errors 2>$null
        @($results).Count | Should -Be 2
        @($errors).Count | Should -BeGreaterThan 0
        { @($currentPath, (Join-Path $TestDrive 'missing.cer'), $expiredPath) |
            Get-PSCertInspection -ErrorAction Stop } | Should -Throw '*missing.cer*'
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

    It 'accepts a single PEM certificate and rejects a PEM collection' {
        $pemPath = Join-Path $TestDrive 'single.pem'
        $multiPath = Join-Path $TestDrive 'multiple.pem'
        $base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($currentPath), [Base64FormattingOptions]::InsertLineBreaks)
        $pem = "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n"
        [IO.File]::WriteAllText($pemPath, $pem)
        [IO.File]::WriteAllText($multiPath, $pem + $pem)
        (Get-PSCertInspection -Path $pemPath).Thumbprint | Should -Be $current.Thumbprint
        { Get-PSCertInspection -Path $multiPath -ErrorAction Stop } | Should -Throw '*exactly one PEM*'
    }

    It 'reports an invalid store without creating it' {
        { Get-PSCertInspection -StoreLocation CurrentUser -StoreName 'PSCertHelper-nonexistent-test-store' -Thumbprint '1234' -ErrorAction Stop } |
            Should -Throw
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
        $sniFile = Join-Path $TestDrive 'sni.txt'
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
def record_sni(sock, name, ctx):
    with open(sys.argv[4], "a") as output:
        output.write((name or "(none)") + "\n")
context.sni_callback = record_sni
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
        $server = Start-Job -ArgumentList $serverScript, $certFile, $keyFile, $portFile, $sniFile -ScriptBlock {
            param($ScriptPath, $CertificatePath, $KeyPath, $PortFile, $SniFile)
            & python $ScriptPath $CertificatePath $KeyPath $PortFile $SniFile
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
            try { $matching = Get-PSCertInspection -HostName localhost -IPAddress 127.0.0.1 -Port $port }
            catch {
                $null = Wait-Job $server -Timeout 3
                $serverErrors = @($server.ChildJobs[0].Error | ForEach-Object { $_.ToString() }) -join '; '
                throw "Endpoint inspection failed: $($_.Exception.Message); server errors: $serverErrors"
            }
            $mismatched = [pscustomobject]@{ HostName = '127.0.0.1'; Port = $port } |
                Get-PSCertInspection -TimeoutSeconds 15
            $matching.Hostname.Status | Should -Be 'Success'
            $matching.TlsValidation.Status | Should -Be 'Failure'
            $matching.Handshake.Status | Should -Be 'Success'
            $matching.Endpoint.RemoteAddress | Should -Be '127.0.0.1'
            $matching.Endpoint.NegotiatedProtocol | Should -Match '^Tls'
            $mismatched.Hostname.Status | Should -Be 'Failure'
            $mismatched.TlsValidation.Status | Should -Be 'Failure'
            $null = Wait-Job $server -Timeout 10
            $server.State | Should -Be 'Completed'
            Receive-Job $server -ErrorAction Stop
            @(Get-Content -LiteralPath $sniFile)[0] | Should -Be 'localhost'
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
        $display | Should -Match 'DNS: localhost'
        $display | Should -Match 'Expiry warning within 60 days: True'
        $display | Should -Match 'CHAIN DETAILS'
        $display | Should -Match 'UntrustedRoot'
        $display | Should -Match 'Leaf certificate / self-issued chain terminus \(root candidate\)'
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
        $display | Should -Match 'Self-issued chain terminus \(root candidate\)'
        $display | Should -Not -Match 'Root certificate: Not present'

        $result.ChainElements[2].Issuer = 'CN=Another issuer'
        $display = & (Get-Module PSCertHelper) { param($report) Format-PSCertDisplay -Report $report } $result
        $display | Should -Match 'Chain terminus \(root not established\)'
        $display | Should -Not -Match 'root candidate'

        $result.ChainElements = $result.ChainElements[0..1]
        $result.ChainStatus = @([pscustomobject]@{ Code = 'PartialChain'; Description = 'A partial chain was built.' })
        $display = & (Get-Module PSCertHelper) { param($report) Format-PSCertDisplay -Report $report } $result
        $display | Should -Match 'Intermediate certificate 1'
        $display | Should -Match 'Root certificate: Not present in the reported chain'
    }

    It 'shows each batch result and identifies failed targets without a batch-wide verdict' {
        $reports = @(Get-PSCertInspection -Path $currentPath; Get-PSCertInspection -Path $expiredPath)
        $sections = & (Get-Module PSCertHelper) {
            param($items)
            Get-PSCertBatchSection -Reports $items -Errors @('Inspection failed for missing.cer')
        } $reports
        $sections.Summary | Should -Match 'current.cer'
        $sections.Summary | Should -Match 'expired.cer'
        $sections.Summary | Should -Match 'Validity: Success'
        $sections.Summary | Should -Match 'Validity: Failure'
        $sections.Summary | Should -Match 'FAILED TARGETS'
        $sections.Summary | Should -Match 'missing.cer'
        foreach ($name in @('Certificate', 'Chain', 'Guidance')) {
            $sections[$name] | Should -Match 'current.cer'
            $sections[$name] | Should -Match 'expired.cer'
        }
    }

    It 'shows expiry and local offsets without changing validity results' {
        $report = Get-PSCertInspection -Path $currentPath
        foreach ($timestamp in @('2027-01-15T12:00:00+00:00', '2027-07-15T12:00:00+05:30')) {
            $report.NotAfter = $timestamp
            $expected = ([DateTimeOffset]::Parse($timestamp)).ToLocalTime().ToString('dd MMM yyyy HH:mm:ss zzz', [Globalization.CultureInfo]::CurrentCulture)
            $sections = & (Get-Module PSCertHelper) { param($value) Get-PSCertDisplaySection -Report $value } $report
            $sections.Summary | Should -Match ([regex]::Escape($expected))
            $sections.Certificate | Should -Match ([regex]::Escape($timestamp))
        }
        $report.DaysRemaining = 0
        $sections = & (Get-Module PSCertHelper) { param($value) Get-PSCertDisplaySection -Report $value } $report
        $sections.Summary | Should -Match 'Less than one full day remaining'
        $sections.Summary | Should -Match 'Validity: Success'
        $expiredSections = & (Get-Module PSCertHelper) { param($value) Get-PSCertDisplaySection -Report $value } (Get-PSCertInspection -Path $expiredPath)
        $expiredSections.Summary | Should -Match 'Expiry: Expired'
        $futureSections = & (Get-Module PSCertHelper) { param($value) Get-PSCertDisplaySection -Report $value } (Get-PSCertInspection -Path $futurePath)
        $futureSections.Summary | Should -Match 'not valid yet'
    }
}

Describe 'Console inspection display' {
    It 'renders a readable default view without changing pipeline objects' {
        $report = Get-PSCertInspection -Path $currentPath
        $console = $report | Out-String -Width 160
        $console | Should -Match 'Expires \(local\)'
        $console | Should -Match "$($report.DaysRemaining) full days remaining"
        $console | Should -Match 'Validity\s*: Success'
        $console | Should -Match 'Hostname\s*: Unknown'
        $console | Should -Match 'Revocation\s*: Unknown'
        $before = ConvertTo-Json -InputObject $report -Depth 12
        $null = $report | Out-String -Width 50
        (ConvertTo-Json -InputObject $report -Depth 12) | Should -Be $before
        $report.DaysRemaining | Should -BeOfType ([int])
        $report.SubjectAlternativeNames[0].Value | Should -Be 'localhost'
        ($report | Format-List * | Out-String -Width 160) | Should -Match 'ChainElements'
    }

    It 'renders separate summaries for multiple pipeline results' {
        $reports = @(Get-PSCertInspection -Path $currentPath; Get-PSCertInspection -Path $expiredPath)
        $console = $reports | Out-String -Width 160
        $console | Should -Match 'current.cer'
        $console | Should -Match 'expired.cer'
        $console | Should -Match 'Expiry\s*: Expired'
    }

    It 'registers the format view in the inspected module manifest' {
        $manifest = Import-PowerShellDataFile -Path $modulePath
        $manifest.FormatsToProcess | Should -Contain 'PSCertHelper.format.ps1xml'
        Test-Path -LiteralPath (Join-Path (Split-Path $modulePath) 'PSCertHelper.format.ps1xml') | Should -BeTrue
    }
}

Describe 'Report exports' {
    It 'reports an unwritable destination' {
        $reportPath = Join-Path $TestDrive 'missing-directory\report.json'
        { Get-PSCertInspection -Path $currentPath | Export-PSCertReport -Path $reportPath -Format Json -ErrorAction Stop } |
            Should -Throw
    }
    It 'does not create or overwrite files with WhatIf' {
        $reportPath = Join-Path $TestDrive 'whatif.json'
        [IO.File]::WriteAllText($reportPath, 'unchanged')
        Get-PSCertInspection -Path $currentPath | Export-PSCertReport -Path $reportPath -Format Json -WhatIf
        [IO.File]::ReadAllText($reportPath) | Should -Be 'unchanged'
        $newPath = Join-Path $TestDrive 'new-whatif.json'
        Get-PSCertInspection -Path $currentPath | Export-PSCertReport -Path $newPath -Format Json -WhatIf
        Test-Path -LiteralPath $newPath | Should -BeFalse
    }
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
            $text | Should -Match 'Network limitations:'
            $text | Should -Match 'Server-presented chain:'
            $text | Should -Match 'Validity reason code: WithinValidity'
            $text | Should -Match 'RENEWAL CHECKLIST'
            $text | Should -Match ([regex]::Escape($result.NotAfter))
            $text | Should -Not -Match '^\s*\{'
        } elseif ($Format -eq 'Json') {
            $reports = @(ConvertFrom-Json -InputObject $text)
            $reports[0].SchemaVersion | Should -Be '1.0'
            $reports[0].SubjectAlternativeNames[0].Type | Should -Be 'DNS'
            $reports[0].Validity.ReasonCode | Should -Be 'WithinValidity'
        }
    }
}
