function Get-PSCertDisplaySection {
    param([Parameter(Mandatory)] [psobject] $Report)

    $summary = [Collections.Generic.List[string]]::new()
    $summary.Add('CERTIFICATE INSPECTION')
    $summary.Add("Source: $($Report.Source)")
    $summary.Add("Subject: $($Report.Subject)")
    $summary.Add("Issuer: $($Report.Issuer)")
    $expiry = [DateTimeOffset]::Parse($Report.NotAfter, [Globalization.CultureInfo]::InvariantCulture).ToLocalTime()
    $summary.Add("Expires (local): $($expiry.ToString('dd MMM yyyy HH:mm:ss zzz', [Globalization.CultureInfo]::CurrentCulture))")
    $remaining = if ($Report.Validity.ReasonCode -eq 'Expired') {
        'Expired'
    } elseif ($Report.DaysRemaining -eq 0) {
        'Less than one full day remaining'
    } elseif ($Report.DaysRemaining -eq 1) {
        '1 full day remaining'
    } else {
        "$($Report.DaysRemaining) full days remaining"
    }
    $summary.Add("Expiry: $remaining")
    $warning = if ($Report.Validity.ReasonCode -eq 'Expired') {
        'Not applicable (expired)'
    } elseif ($Report.ExpiryWarning) {
        "Warning ($($Report.ExpiryWarningDays) days)"
    } else {
        "No warning ($($Report.ExpiryWarningDays) days)"
    }
    $summary.Add("Renewal threshold: $warning")
    $summary.Add('')
    $summary.Add('CHECKS')
    $checks = @(
        @{ Name = 'Validity'; Value = $Report.Validity }
        @{ Name = 'Hostname'; Value = $Report.Hostname }
        @{ Name = 'TLS handshake'; Value = $Report.Handshake }
        @{ Name = 'TLS validation'; Value = $Report.TlsValidation }
        @{ Name = 'Chain'; Value = $Report.Chain }
        @{ Name = 'Trust'; Value = $Report.Trust }
        @{ Name = 'Revocation'; Value = $Report.Revocation }
    )
    foreach ($check in $checks) {
        $summary.Add("$($check.Name): $($check.Value.Status) - $($check.Value.Explanation)")
    }
    $details = [Collections.Generic.List[string]]::new()
    $details.Add('CERTIFICATE DETAILS')
    $details.Add("Source: $($Report.Source)")
    $details.Add("Report schema: $($Report.SchemaVersion)")
    $details.Add("Module version: $($Report.ModuleVersion)")
    $details.Add("Inspected (ISO 8601): $($Report.InspectedAt)")
    $details.Add("Subject: $($Report.Subject)")
    $details.Add("Issuer: $($Report.Issuer)")
    $details.Add("Thumbprint: $($Report.Thumbprint)")
    $details.Add("Serial number: $($Report.SerialNumber)")
    $details.Add("Not valid before (ISO 8601): $($Report.NotBefore)")
    $details.Add("Not valid after (ISO 8601): $($Report.NotAfter)")
    $details.Add("Days remaining (rounded down): $($Report.DaysRemaining)")
    $details.Add("Expiry warning within $($Report.ExpiryWarningDays) days: $($Report.ExpiryWarning)")
    $details.Add("Public key algorithm: $($Report.PublicKeyAlgorithm) ($($Report.PublicKeyAlgorithmOid))")
    $details.Add("Public key size: $($Report.PublicKeySize)")
    $details.Add("Signature algorithm: $($Report.SignatureAlgorithm) ($($Report.SignatureAlgorithmOid))")
    $details.Add("Private key: $($Report.PrivateKeyAvailability)")
    foreach ($check in $checks) {
        $details.Add("$($check.Name) reason code: $($check.Value.ReasonCode)")
    }
    foreach ($section in @(
        @{ Name = 'Subject alternative names'; Values = @($Report.SubjectAlternativeNames) }
        @{ Name = 'Key usage'; Values = @($Report.KeyUsage) }
        @{ Name = 'Extended key usage'; Values = @($Report.ExtendedKeyUsage) }
    )) {
        $details.Add("$($section.Name):")
        if ($section.Values.Count -eq 0) { $details.Add('  Not listed in the certificate.') }
        foreach ($value in $section.Values) {
            if ($section.Name -eq 'Subject alternative names') { $details.Add("  $($value.Type): $($value.Value)") }
            else { $details.Add("  $value") }
        }
    }
    if ($null -ne $Report.Endpoint) {
        $details.Add("Connected address: $($Report.Endpoint.RemoteAddress)")
        $details.Add("Negotiated TLS protocol: $($Report.Endpoint.NegotiatedProtocol)")
    }
    $chain = [Collections.Generic.List[string]]::new()
    $chain.Add('CHAIN DETAILS')
    $chain.Add("Source: $($Report.Source)")
    $chain.Add($Report.ChainEvidence)
    $chain.Add("Server-presented chain: $($Report.ServerPresentedChain)")
    $chain.Add("Revocation mode: $($Report.RevocationMode)")
    $chain.Add("Revocation scope: $($Report.ChainPolicy.RevocationFlag)")
    $chain.Add("Verification time (ISO 8601): $($Report.ChainPolicy.VerificationTime)")
    $chain.Add("Certificate downloads disabled: $($Report.ChainPolicy.CertificateDownloadsDisabled)")
    $chain.Add("Network limitations: $($Report.NetworkLimitations)")
    $chain.Add('ChainElements:')
    $chainElements = @($Report.ChainElements)
    if ($chainElements.Count -eq 0) { $chain.Add('No chain elements were available.') }
    $chainIncomplete = @($Report.ChainStatus | Where-Object Code -eq 'PartialChain').Count -gt 0
    $intermediateNumber = 0
    for ($index = 0; $index -lt $chainElements.Count; $index++) {
        $element = $chainElements[$index]
        if ($index -eq 0 -and $chainElements.Count -eq 1) {
            $role = if (-not $chainIncomplete -and $element.Subject -eq $element.Issuer) {
                'Leaf certificate / self-issued chain terminus (root candidate)'
            } elseif (-not $chainIncomplete) {
                'Leaf certificate / chain terminus (root not established)'
            } else { 'Leaf certificate' }
        } elseif ($index -eq 0) {
            $role = 'Leaf certificate'
        } elseif ($index -eq ($chainElements.Count - 1) -and -not $chainIncomplete) {
            $role = if ($element.Subject -eq $element.Issuer) {
                'Self-issued chain terminus (root candidate)'
            } else {
                'Chain terminus (root not established)'
            }
        } else {
            $intermediateNumber++
            $role = "Intermediate certificate $intermediateNumber"
        }
        $chain.Add($role)
        $chain.Add("  Subject: $($element.Subject)")
        $chain.Add("  Issuer: $($element.Issuer)")
        $chain.Add("  Thumbprint: $($element.Thumbprint)")
        foreach ($chainStatus in $element.Status) {
            $chain.Add("  $($chainStatus.Code): $($chainStatus.Description)")
        }
    }
    if ($chainIncomplete) {
        $chain.Add('Root certificate: Not present in the reported chain.')
    }
    foreach ($chainStatus in $Report.ChainStatus) {
        $chain.Add("Chain status - $($chainStatus.Code): $($chainStatus.Description)")
    }
    $guidanceLines = [Collections.Generic.List[string]]::new()
    $guidanceLines.Add('RENEWAL CHECKLIST')
    $guidanceLines.Add("Source: $($Report.Source)")
    foreach ($guidance in $Report.Guidance) { $guidanceLines.Add("- $guidance") }
    [ordered]@{
        Summary = $summary -join "`r`n"
        Certificate = $details -join "`r`n"
        Chain = $chain -join "`r`n"
        Guidance = $guidanceLines -join "`r`n"
    }
}

function Format-PSCertDisplay {
    param([Parameter(Mandatory)] [psobject] $Report)
    $sections = Get-PSCertDisplaySection -Report $Report
    return @($sections.Values) -join "`r`n`r`n"
}

function Get-PSCertBatchSection {
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Reports,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Errors
    )
    $rendered = @($Reports | ForEach-Object { Get-PSCertDisplaySection -Report $_ })
    $sections = [ordered]@{}
    foreach ($key in @('Summary', 'Certificate', 'Chain', 'Guidance')) {
        $sections[$key] = (($rendered | ForEach-Object { $_[$key] }) -join "`r`n`r`n==============================`r`n`r`n")
    }
    if ($Errors.Count -gt 0) {
        $sections.Summary += "`r`n`r`nFAILED TARGETS`r`n$($Errors -join "`r`n")"
    }
    return $sections
}

function Show-PSCertHelper {
    <#
    .SYNOPSIS
    Opens the Windows Forms certificate inspection interface.
    .DESCRIPTION
    Select a public certificate, PFX/P12, HTTPS endpoint, or Windows certificate store as the source.
    Inspections run in a background runspace. Tabs show summaries, certificate details, chain and policy
    details, and renewal guidance. Reports can be exported as text, JSON, or CSV and can contain sensitive
    certificate and endpoint details.
    Separate multiple paths, hostnames or thumbprints with |. The same password is used for all PFX targets.
    Each tab groups all successful reports by source; failed targets are shown in the summary.
    Exports contain successful reports, not failed-target errors. Batch targets share other selected
    settings such as the endpoint port and IP override or the store location and name.
    Timeout, IP override and expiry-warning threshold are configurable.
    The interface requires Windows and an STA PowerShell session.
    .EXAMPLE
    Show-PSCertHelper

    Open the certificate inspection interface.
    .INPUTS
    None
    .OUTPUTS
    None
    .NOTES
    If the current session is not STA, start a new session with powershell.exe -STA or pwsh.exe -STA.
    #>
    [CmdletBinding()]
    param()

    if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
        throw 'The Windows Forms interface requires an STA PowerShell session (start PowerShell with -STA).'
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = [Windows.Forms.Form]::new()
    $form.Text = 'PSCertHelper - read-only inspection'
    $form.Size = [Drawing.Size]::new(900, 720)
    $form.StartPosition = 'CenterScreen'
    $form.MinimumSize = [Drawing.Size]::new(700, 600)

    function Add-Label([string] $Text, [int] $X, [int] $Y, [int] $Width = 100) {
        $label = [Windows.Forms.Label]::new()
        $label.Text = $Text
        $label.Location = [Drawing.Point]::new($X, $Y)
        $label.Size = [Drawing.Size]::new($Width, 24)
        $form.Controls.Add($label)
        return $label
    }
    function Add-TextBox([int] $X, [int] $Y, [int] $Width) {
        $box = [Windows.Forms.TextBox]::new()
        $box.Location = [Drawing.Point]::new($X, $Y)
        $box.Width = $Width
        $form.Controls.Add($box)
        return $box
    }
    $null = Add-Label 'Source' 12 16
    $source = [Windows.Forms.ComboBox]::new()
    $source.DropDownStyle = 'DropDownList'
    $source.Items.AddRange(@('Public file', 'PFX/P12', 'HTTPS endpoint', 'Windows store'))
    $source.SelectedIndex = 0
    $source.Location = [Drawing.Point]::new(120, 12)
    $source.Width = 200
    $form.Controls.Add($source)
    $targetLabel = Add-Label 'Path' 12 49
    $target = Add-TextBox 120 45 510
    $target.Anchor = 'Top,Left,Right'
    $browse = [Windows.Forms.Button]::new()
    $browse.Text = 'Browse...'
    $browse.Location = [Drawing.Point]::new(646, 43)
    $browse.Width = 90
    $browse.Anchor = 'Top,Right'
    $form.Controls.Add($browse)
    $portLabel = Add-Label 'Port' 646 49 35
    $portLabel.Anchor = 'Top,Right'
    $port = Add-TextBox 682 45 65
    $port.Anchor = 'Top,Right'
    $port.Text = '443'
    $passwordLabel = Add-Label 'PFX password' 12 82
    $password = Add-TextBox 120 78 200
    $password.UseSystemPasswordChar = $true
    $addressLabel = Add-Label 'IP override' 335 82 80
    $address = Add-TextBox 415 78 215
    $locationLabel = Add-Label 'Store location' 12 115
    $location = [Windows.Forms.ComboBox]::new()
    $location.DropDownStyle = 'DropDownList'
    $location.Items.AddRange(@('CurrentUser', 'LocalMachine'))
    $location.SelectedIndex = 0
    $location.Location = [Drawing.Point]::new(120, 111)
    $location.Width = 200
    $form.Controls.Add($location)
    $storeNameLabel = Add-Label 'Store name' 335 115 80
    $storeName = Add-TextBox 415 111 120
    $storeName.Text = 'My'
    $thumbprintLabel = Add-Label 'Thumbprint' 12 148
    $thumbprint = Add-TextBox 120 144 510
    $thumbprint.Anchor = 'Top,Left,Right'
    $selectCertificate = [Windows.Forms.Button]::new()
    $selectCertificate.Text = 'Choose...'
    $selectCertificate.Location = [Drawing.Point]::new(646, 142)
    $selectCertificate.Width = 90
    $selectCertificate.Anchor = 'Top,Right'
    $form.Controls.Add($selectCertificate)
    $options = [Windows.Forms.FlowLayoutPanel]::new()
    $options.Location = [Drawing.Point]::new(12, 177)
    $options.Size = [Drawing.Size]::new(860, 30)
    $options.Anchor = 'Top,Left,Right'
    $options.WrapContents = $false
    $form.Controls.Add($options)
    $online = [Windows.Forms.CheckBox]::new()
    $online.Text = 'Online revocation (may contact CAs)'
    $online.Width = 300
    $options.Controls.Add($online)
    $timeoutLabel = [Windows.Forms.Label]::new()
    $timeoutLabel.Text = 'Timeout'
    $timeoutLabel.Width = 55
    $timeoutLabel.TextAlign = 'MiddleLeft'
    $options.Controls.Add($timeoutLabel)
    $timeout = [Windows.Forms.TextBox]::new()
    $timeout.Width = 50
    $timeout.Text = '15'
    $options.Controls.Add($timeout)
    $expiryLabel = [Windows.Forms.Label]::new()
    $expiryLabel.Text = 'Expiry days'
    $expiryLabel.Width = 75
    $expiryLabel.TextAlign = 'MiddleLeft'
    $options.Controls.Add($expiryLabel)
    $expiry = [Windows.Forms.TextBox]::new()
    $expiry.Width = 55
    $expiry.Text = '60'
    $options.Controls.Add($expiry)
    $inspect = [Windows.Forms.Button]::new()
    $inspect.Text = 'Inspect'
    $inspect.Location = [Drawing.Point]::new(12, 208)
    $form.Controls.Add($inspect)
    $export = [Windows.Forms.Button]::new()
    $export.Text = 'Export report'
    $export.Width = 110
    $export.Location = [Drawing.Point]::new(100, 208)
    $export.Enabled = $false
    $form.Controls.Add($export)
    $status = [Windows.Forms.Label]::new()
    $status.Text = 'Separate targets with |. Reports may contain sensitive details.'
    $status.Location = [Drawing.Point]::new(225, 214)
    $status.Size = [Drawing.Size]::new(610, 30)
    $status.Anchor = 'Top,Left,Right'
    $form.Controls.Add($status)
    $tabs = [Windows.Forms.TabControl]::new()
    $tabs.Location = [Drawing.Point]::new(12, 245)
    $tabs.Size = [Drawing.Size]::new(860, 420)
    $tabs.Anchor = 'Top,Bottom,Left,Right'
    $tabs.AccessibleName = 'Inspection report sections'
    $form.Controls.Add($tabs)
    $sectionBoxes = [ordered]@{}
    foreach ($entry in @(
        @{ Key = 'Summary'; Caption = 'Summary' }
        @{ Key = 'Certificate'; Caption = 'Certificate details' }
        @{ Key = 'Chain'; Caption = 'Chain and policy' }
        @{ Key = 'Guidance'; Caption = 'Guidance' }
    )) {
        $page = [Windows.Forms.TabPage]::new($entry.Caption)
        $box = [Windows.Forms.TextBox]::new()
        $box.Multiline = $true
        $box.ReadOnly = $true
        $box.ScrollBars = 'Vertical'
        $box.WordWrap = $true
        $box.Dock = 'Fill'
        $box.AccessibleName = "$($entry.Caption) report"
        $page.Controls.Add($box)
        $tabs.TabPages.Add($page)
        $sectionBoxes[$entry.Key] = $box
    }
    $sectionBoxes.Summary.Text = 'Run an inspection to see results.'

    $state = @{ Worker = $null; Async = $null; Report = $null; Password = $null }
    $timer = [Windows.Forms.Timer]::new()
    $timer.Interval = 200
    $modulePath = Join-Path $PSScriptRoot 'PSCertHelper.psd1'
    $updateSource = {
        $selection = [string] $source.SelectedItem
        $isFile = $selection -in @('Public file', 'PFX/P12')
        $isEndpoint = $selection -eq 'HTTPS endpoint'
        $isStore = $selection -eq 'Windows store'
        $targetLabel.Visible = -not $isStore
        $target.Visible = -not $isStore
        $targetLabel.Text = if ($isEndpoint) { 'Host name' } else { 'Path' }
        $browse.Visible = $isFile
        $portLabel.Visible = $isEndpoint
        $port.Visible = $isEndpoint
        $passwordLabel.Visible = $selection -eq 'PFX/P12'
        $password.Visible = $selection -eq 'PFX/P12'
        $addressLabel.Visible = $isEndpoint
        $address.Visible = $isEndpoint
        $timeoutLabel.Visible = $isEndpoint
        $timeout.Visible = $isEndpoint
        if ($selection -ne 'PFX/P12') { $password.Clear() }
        $locationLabel.Visible = $isStore
        $location.Visible = $isStore
        $storeNameLabel.Visible = $isStore
        $storeName.Visible = $isStore
        $thumbprintLabel.Visible = $isStore
        $thumbprint.Visible = $isStore
        $selectCertificate.Visible = $isStore
    }
    $source.Add_SelectedIndexChanged($updateSource)
    & $updateSource
    $browse.Add_Click({
        $dialog = [Windows.Forms.OpenFileDialog]::new()
        try {
            $dialog.Filter = if ($source.SelectedItem -eq 'PFX/P12') {
                'PFX/P12 files (*.pfx;*.p12)|*.pfx;*.p12|All files (*.*)|*.*'
            } else {
                'Certificate files (*.cer;*.crt;*.der;*.pem)|*.cer;*.crt;*.der;*.pem|All files (*.*)|*.*'
            }
            if ($dialog.ShowDialog($form) -eq 'OK') { $target.Text = $dialog.FileName }
        } catch {
            [void] [Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Cannot open file picker')
        } finally { $dialog.Dispose() }
    })
    $selectCertificate.Add_Click({
        $store = $null
        $certificates = $null
        $dialog = $null
        try {
            if ([string]::IsNullOrWhiteSpace($storeName.Text)) { throw 'Enter a store name first.' }
            $store = [Security.Cryptography.X509Certificates.X509Store]::new($storeName.Text.Trim(), [string] $location.SelectedItem)
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
            $certificates = $store.Certificates
            $dialog = [Windows.Forms.Form]::new()
            $dialog.Text = 'Select certificate (read-only)'
            $dialog.StartPosition = 'CenterParent'
            $dialog.Size = [Drawing.Size]::new(850, 500)
            $dialog.MinimumSize = [Drawing.Size]::new(600, 300)
            $list = [Windows.Forms.ListView]::new()
            $list.View = 'Details'
            $list.FullRowSelect = $true
            $list.MultiSelect = $false
            $list.HideSelection = $false
            $list.Location = [Drawing.Point]::new(12, 12)
            $list.Size = [Drawing.Size]::new(810, 390)
            $list.Anchor = 'Top,Bottom,Left,Right'
            [void] $list.Columns.Add('Subject', 330)
            [void] $list.Columns.Add('Expires (local time)', 150)
            [void] $list.Columns.Add('Thumbprint', 300)
            foreach ($certificate in $certificates) {
                $subject = if ([string]::IsNullOrWhiteSpace($certificate.Subject)) { '(No subject)' } else { $certificate.Subject }
                $item = [Windows.Forms.ListViewItem]::new($subject)
                [void] $item.SubItems.Add($certificate.NotAfter.ToString('g'))
                [void] $item.SubItems.Add($certificate.Thumbprint)
                $item.Tag = $certificate.Thumbprint
                [void] $list.Items.Add($item)
            }
            $dialog.Controls.Add($list)
            $choose = [Windows.Forms.Button]::new()
            $choose.Text = 'Select'
            $choose.Location = [Drawing.Point]::new(657, 415)
            $choose.Anchor = 'Bottom,Right'
            $choose.Enabled = $false
            $choose.DialogResult = 'OK'
            $dialog.Controls.Add($choose)
            $cancel = [Windows.Forms.Button]::new()
            $cancel.Text = 'Cancel'
            $cancel.Location = [Drawing.Point]::new(747, 415)
            $cancel.Anchor = 'Bottom,Right'
            $cancel.DialogResult = 'Cancel'
            $dialog.Controls.Add($cancel)
            $dialog.AcceptButton = $choose
            $dialog.CancelButton = $cancel
            $list.Add_SelectedIndexChanged({ $choose.Enabled = $list.SelectedItems.Count -eq 1 })
            $list.Add_DoubleClick({
                if ($list.SelectedItems.Count -eq 1) { $dialog.DialogResult = 'OK'; $dialog.Close() }
            })
            if ($dialog.ShowDialog($form) -eq 'OK') { $thumbprint.Text = [string] $list.SelectedItems[0].Tag }
        } catch {
            [void] [Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Cannot select certificate')
        } finally {
            if ($null -ne $dialog) { $dialog.Dispose() }
            if ($null -ne $certificates) { foreach ($certificate in $certificates) { $certificate.Dispose() } }
            if ($null -ne $store) { $store.Dispose() }
        }
    })
    $timer.Add_Tick({
        if ($null -ne $state.Async -and $state.Async.IsCompleted) {
            $timer.Stop()
            try {
                $results = @($state.Worker.EndInvoke($state.Async))
                $errors = @($state.Worker.Streams.Error | ForEach-Object { $_.ToString() })
                if ($results.Count -eq 0) {
                    if ($errors.Count -gt 0) { throw ($errors -join "`r`n") }
                    throw 'Inspection returned no results.'
                }
                $state.Report = $results
                $reportSections = Get-PSCertBatchSection -Reports $results -Errors $errors
                foreach ($key in $sectionBoxes.Keys) {
                    $sectionBoxes[$key].Text = $reportSections[$key]
                }
                $status.Text = "Inspected $($results.Count) target(s); $($errors.Count) error(s)."
                $export.Enabled = $true
            } catch {
                $status.Text = 'Inspection failed.'
                foreach ($box in $sectionBoxes.Values) { $box.Clear() }
                $sectionBoxes.Summary.Text = $_.Exception.Message
            } finally {
                $state.Worker.Dispose()
                if ($null -ne $state.Password) { $state.Password.Dispose(); $state.Password = $null }
                $state.Worker = $null
                $state.Async = $null
                $inspect.Enabled = $true
            }
        }
    })
    $inspect.Add_Click({
        try {
            $state.Report = $null
            $export.Enabled = $false
            $inspect.Enabled = $false
            foreach ($box in $sectionBoxes.Values) { $box.Clear() }
            $sectionBoxes.Summary.Text = 'Inspecting...'
            $tabs.SelectedIndex = 0
            $parameters = @{ OnlineRevocation = $online.Checked; ExpiryWarningDays = [int] $expiry.Text }
            switch ($source.SelectedItem) {
                'Public file' { $targetParameter = 'Path'; $targetText = $target.Text }
                'PFX/P12' {
                    $targetParameter = 'PfxPath'
                    $targetText = $target.Text
                    $state.Password = [Security.SecureString]::new()
                    foreach ($character in $password.Text.ToCharArray()) { $state.Password.AppendChar($character) }
                    $parameters.Password = $state.Password
                    $password.Clear()
                }
                'HTTPS endpoint' {
                    $targetParameter = 'HostName'
                    $targetText = $target.Text
                    $parameters.Port = [int] $port.Text
                    $parameters.TimeoutSeconds = [int] $timeout.Text
                    if (-not [string]::IsNullOrWhiteSpace($address.Text)) { $parameters.IPAddress = $address.Text }
                }
                'Windows store' {
                    $targetParameter = 'Thumbprint'
                    $targetText = $thumbprint.Text
                    $parameters.StoreLocation = [string] $location.SelectedItem
                    $parameters.StoreName = $storeName.Text
                }
            }
            $targets = @($targetText.Split([char]'|') | ForEach-Object { $_.Trim() })
            if (@($targets | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
                throw 'Enter a value for each target; separate multiple targets with |.'
            }
            $status.Text = 'Inspecting in the background...'
            $state.Worker = [PowerShell]::Create()
            $null = $state.Worker.AddScript('param($modulePath, $parameters, $targetParameter, $targets) Import-Module $modulePath -ErrorAction Stop; foreach ($target in $targets) { $parameters[$targetParameter] = $target; Get-PSCertInspection @parameters -ErrorAction Continue }')
            $null = $state.Worker.AddArgument($modulePath).AddArgument($parameters).AddArgument($targetParameter).AddArgument($targets)
            $state.Async = $state.Worker.BeginInvoke()
            $timer.Start()
        } catch {
            if ($null -ne $state.Worker) { $state.Worker.Dispose(); $state.Worker = $null }
            if ($null -ne $state.Password) { $state.Password.Dispose(); $state.Password = $null }
            $inspect.Enabled = $true
            $status.Text = 'Inspection failed.'
            $sectionBoxes.Summary.Text = $_.Exception.Message
        }
    })
    $export.Add_Click({
        $dialog = [Windows.Forms.SaveFileDialog]::new()
        try {
            $dialog.Filter = 'Text report (*.txt)|*.txt|JSON report (*.json)|*.json|CSV report (*.csv)|*.csv'
            if ($dialog.ShowDialog($form) -eq 'OK') {
                $formats = @('Text', 'Json', 'Csv')
                $state.Report | Export-PSCertReport -Path $dialog.FileName -Format $formats[$dialog.FilterIndex - 1] -WarningAction SilentlyContinue -ErrorAction Stop
                [void] [Windows.Forms.MessageBox]::Show($form, 'The report may contain sensitive certificate or endpoint details. Protect it accordingly.', 'Report saved')
            }
        } catch {
            [void] [Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Export failed')
        } finally { $dialog.Dispose() }
    })
    $form.Add_FormClosing({
        if ($null -ne $state.Async) {
            $_.Cancel = $true
            $status.Text = 'Wait for the background inspection to finish before closing.'
        }
    })
    try { [void] $form.ShowDialog() }
    finally {
        $timer.Stop()
        if ($null -ne $state.Async -and $null -ne $state.Worker) {
            if (-not $state.Async.IsCompleted) { $state.Worker.Stop() }
            $state.Async = $null
        }
        if ($null -ne $state.Worker) { $state.Worker.Dispose(); $state.Worker = $null }
        if ($null -ne $state.Password) { $state.Password.Dispose(); $state.Password = $null }
        $timer.Dispose()
        $form.Dispose()
    }
}
