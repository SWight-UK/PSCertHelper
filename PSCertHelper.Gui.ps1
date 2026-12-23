function Format-PSCertDisplay {
    param([Parameter(Mandatory)] [psobject] $Report)

    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('CERTIFICATE INSPECTION')
    $lines.Add("Source: $($Report.Source)")
    $lines.Add("Inspected: $($Report.InspectedAt)")
    $lines.Add('')
    $lines.Add('RESULTS')
    foreach ($check in @(
        @{ Name = 'Validity'; Value = $Report.Validity }
        @{ Name = 'Hostname'; Value = $Report.Hostname }
        @{ Name = 'TLS handshake'; Value = $Report.Handshake }
        @{ Name = 'TLS validation'; Value = $Report.TlsValidation }
        @{ Name = 'Chain'; Value = $Report.Chain }
        @{ Name = 'Trust'; Value = $Report.Trust }
        @{ Name = 'Revocation'; Value = $Report.Revocation }
    )) {
        $lines.Add("$($check.Name): $($check.Value.Status) - $($check.Value.Explanation)")
    }
    $lines.Add("Revocation mode: $($Report.RevocationMode)")
    $lines.Add("Network limitations: $($Report.NetworkLimitations)")
    $lines.Add('')
    $lines.Add('CERTIFICATE DETAILS')
    $lines.Add("Subject: $($Report.Subject)")
    $lines.Add("Issuer: $($Report.Issuer)")
    $lines.Add("Thumbprint: $($Report.Thumbprint)")
    $lines.Add("Serial number: $($Report.SerialNumber)")
    $lines.Add("Not valid before: $($Report.NotBefore)")
    $lines.Add("Not valid after: $($Report.NotAfter)")
    $lines.Add("Public key algorithm: $($Report.PublicKeyAlgorithm) ($($Report.PublicKeyAlgorithmOid))")
    $lines.Add("Signature algorithm: $($Report.SignatureAlgorithm) ($($Report.SignatureAlgorithmOid))")
    $lines.Add("Private key: $($Report.PrivateKeyAvailability)")
    foreach ($section in @(
        @{ Name = 'Subject alternative names'; Values = @($Report.SubjectAlternativeNames) }
        @{ Name = 'Key usage'; Values = @($Report.KeyUsage) }
        @{ Name = 'Extended key usage'; Values = @($Report.ExtendedKeyUsage) }
    )) {
        $lines.Add("$($section.Name):")
        if ($section.Values.Count -eq 0) { $lines.Add('  Not listed in the certificate.') }
        foreach ($value in $section.Values) { $lines.Add("  $value") }
    }
    $lines.Add('')
    $lines.Add('CHAIN DETAILS')
    $lines.Add('ChainElements:')
    $chainElements = @($Report.ChainElements)
    if ($chainElements.Count -eq 0) { $lines.Add('No chain elements were available.') }
    $chainIncomplete = @($Report.ChainStatus | Where-Object Code -eq 'PartialChain').Count -gt 0
    $intermediateNumber = 0
    for ($index = 0; $index -lt $chainElements.Count; $index++) {
        $element = $chainElements[$index]
        if ($index -eq 0 -and $chainElements.Count -eq 1) {
            $role = if (-not $chainIncomplete) { 'Leaf / root certificate (chain terminus)' } else { 'Leaf certificate' }
        } elseif ($index -eq 0) {
            $role = 'Leaf certificate'
        } elseif ($index -eq ($chainElements.Count - 1) -and -not $chainIncomplete) {
            $role = 'Root certificate (chain terminus)'
        } else {
            $intermediateNumber++
            $role = "Intermediate certificate $intermediateNumber"
        }
        $lines.Add($role)
        $lines.Add("Subject: $($element.Subject)")
        $lines.Add("  Issuer: $($element.Issuer)")
        $lines.Add("  Thumbprint: $($element.Thumbprint)")
        foreach ($chainStatus in $element.Status) {
            $lines.Add("  $($chainStatus.Code): $($chainStatus.Description)")
        }
    }
    if ($chainIncomplete) {
        $lines.Add('Root certificate: Not present in the reported chain.')
    }
    foreach ($chainStatus in $Report.ChainStatus) {
        $lines.Add("Chain status - $($chainStatus.Code): $($chainStatus.Description)")
    }
    $lines.Add('')
    $lines.Add('RENEWAL CHECKLIST')
    foreach ($guidance in $Report.Guidance) { $lines.Add("- $guidance") }
    return $lines -join "`r`n"
}

function Show-InspectionStatus {
    param(
        [Parameter(Mandatory)] [Collections.IDictionary] $Badges,
        [Parameter(Mandatory)] $Tooltip,
        [AllowNull()] $Report
    )
    foreach ($key in $Badges.Keys) {
        $entry = $Badges[$key]
        if ($null -eq $Report) {
            $result = 'Not checked'
            $explanation = 'Run an inspection to see this result.'
        } else {
            $check = $Report.$key
            $result = $check.Status
            $explanation = $check.Explanation
        }
        $entry.Label.Text = "$($entry.Caption): $result"
        $entry.Label.AccessibleName = "$($entry.Caption): $result"
        $Tooltip.SetToolTip($entry.Label, $explanation)
        if ([Windows.Forms.SystemInformation]::HighContrast) {
            $entry.Label.BackColor = [Drawing.SystemColors]::Control
            $entry.Label.ForeColor = [Drawing.SystemColors]::ControlText
        } else {
            $entry.Label.ForeColor = [Drawing.Color]::FromArgb(30, 30, 30)
            $entry.Label.BackColor = switch ($result) {
                'Success' { [Drawing.Color]::FromArgb(220, 241, 220) }
                'Failure' { [Drawing.Color]::FromArgb(253, 225, 225) }
                'Unknown' { [Drawing.Color]::FromArgb(235, 235, 235) }
                'Not checked' { [Drawing.Color]::FromArgb(235, 235, 235) }
                default { throw "Unexpected inspection status: $result" }
            }
        }
    }
}

function Show-PSCertHelper {
    <#
    .SYNOPSIS
    Opens the Windows Forms certificate inspection interface.
    .DESCRIPTION
    Select a public certificate, PFX/P12, HTTPS endpoint, or Windows certificate store as the source.
    Inspections run in a background runspace. The interface displays checks and chain details and can
    export a report as text, JSON, or CSV. Reports can include sensitive certificate and endpoint details.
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
    $browse = [Windows.Forms.Button]::new()
    $browse.Text = 'Browse...'
    $browse.Location = [Drawing.Point]::new(646, 43)
    $browse.Width = 90
    $form.Controls.Add($browse)
    $portLabel = Add-Label 'Port' 646 49 35
    $port = Add-TextBox 682 45 65
    $port.Text = '443'
    $passwordLabel = Add-Label 'PFX password' 12 82
    $password = Add-TextBox 120 78 200
    $password.UseSystemPasswordChar = $true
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
    $selectCertificate = [Windows.Forms.Button]::new()
    $selectCertificate.Text = 'Choose...'
    $selectCertificate.Location = [Drawing.Point]::new(646, 142)
    $selectCertificate.Width = 90
    $form.Controls.Add($selectCertificate)
    $online = [Windows.Forms.CheckBox]::new()
    $online.Text = 'Online revocation (may contact CAs)'
    $online.Location = [Drawing.Point]::new(120, 177)
    $online.Width = 300
    $form.Controls.Add($online)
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
    $status.Text = 'Reports may contain sensitive details. No certificates or bindings are changed.'
    $status.Location = [Drawing.Point]::new(225, 214)
    $status.Size = [Drawing.Size]::new(610, 30)
    $form.Controls.Add($status)
    $badgePanel = [Windows.Forms.FlowLayoutPanel]::new()
    $badgePanel.Location = [Drawing.Point]::new(12, 245)
    $badgePanel.Size = [Drawing.Size]::new(860, 34)
    $badgePanel.Anchor = 'Top,Left,Right'
    $badgePanel.WrapContents = $false
    $form.Controls.Add($badgePanel)
    $badges = [ordered]@{}
    foreach ($entry in @(
        @{ Key = 'Validity'; Caption = 'Validity' }
        @{ Key = 'Hostname'; Caption = 'Hostname' }
        @{ Key = 'TlsValidation'; Caption = 'TLS validation' }
        @{ Key = 'Chain'; Caption = 'Chain' }
    )) {
        $badge = [Windows.Forms.Label]::new()
        $badge.Size = [Drawing.Size]::new(155, 28)
        $badge.TextAlign = 'MiddleCenter'
        $badge.BorderStyle = 'FixedSingle'
        $badge.Text = "$($entry.Caption): Not checked"
        $badge.BackColor = [Drawing.SystemColors]::Control
        $badge.ForeColor = [Drawing.SystemColors]::ControlText
        $badgePanel.Controls.Add($badge)
        $badges[$entry.Key] = @{ Label = $badge; Caption = $entry.Caption }
    }
    $badgeTooltips = [Windows.Forms.ToolTip]::new()
    $output = [Windows.Forms.TextBox]::new()
    $output.Multiline = $true
    $output.ReadOnly = $true
    $output.ScrollBars = 'Both'
    $output.WordWrap = $false
    $output.Location = [Drawing.Point]::new(12, 285)
    $output.Size = [Drawing.Size]::new(860, 380)
    $output.Anchor = 'Top,Bottom,Left,Right'
    $form.Controls.Add($output)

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
                if ($state.Worker.HadErrors) {
                    throw (($state.Worker.Streams.Error | ForEach-Object { $_.ToString() }) -join "`r`n")
                }
                if ($results.Count -ne 1) { throw 'Inspection did not return exactly one report.' }
                $state.Report = $results[0]
                $output.Text = Format-PSCertDisplay -Report $state.Report
                Show-InspectionStatus -Badges $badges -Tooltip $badgeTooltips -Report $state.Report
                $status.Text = 'Inspection complete. Reports may contain sensitive details.'
                $export.Enabled = $true
            } catch {
                $status.Text = 'Inspection failed.'
                $output.Text = $_.Exception.Message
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
            $output.Clear()
            Show-InspectionStatus -Badges $badges -Tooltip $badgeTooltips -Report $null
            $parameters = @{ OnlineRevocation = $online.Checked }
            switch ($source.SelectedItem) {
                'Public file' { $parameters.Path = $target.Text }
                'PFX/P12' {
                    $parameters.PfxPath = $target.Text
                    $state.Password = [Security.SecureString]::new()
                    foreach ($character in $password.Text.ToCharArray()) { $state.Password.AppendChar($character) }
                    $parameters.Password = $state.Password
                    $password.Clear()
                }
                'HTTPS endpoint' { $parameters.HostName = $target.Text; $parameters.Port = [int] $port.Text }
                'Windows store' {
                    $parameters.StoreLocation = [string] $location.SelectedItem
                    $parameters.StoreName = $storeName.Text
                    $parameters.Thumbprint = $thumbprint.Text
                }
            }
            $status.Text = 'Inspecting in the background...'
            $state.Worker = [PowerShell]::Create()
            $null = $state.Worker.AddScript('param($modulePath, $parameters) Import-Module $modulePath -ErrorAction Stop; Get-PSCertInspection @parameters -ErrorAction Stop')
            $null = $state.Worker.AddArgument($modulePath).AddArgument($parameters)
            $state.Async = $state.Worker.BeginInvoke()
            $timer.Start()
        } catch {
            if ($null -ne $state.Worker) { $state.Worker.Dispose(); $state.Worker = $null }
            if ($null -ne $state.Password) { $state.Password.Dispose(); $state.Password = $null }
            $inspect.Enabled = $true
            $status.Text = 'Inspection failed.'
            $output.Text = $_.Exception.Message
        }
    })
    $export.Add_Click({
        $dialog = [Windows.Forms.SaveFileDialog]::new()
        try {
            $dialog.Filter = 'Text report (*.txt)|*.txt|JSON report (*.json)|*.json|CSV report (*.csv)|*.csv'
            if ($dialog.ShowDialog($form) -eq 'OK') {
                $formats = @('Text', 'Json', 'Csv')
                Export-PSCertReport -InputObject $state.Report -Path $dialog.FileName -Format $formats[$dialog.FilterIndex - 1] -WarningAction SilentlyContinue -ErrorAction Stop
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
        $badgeTooltips.Dispose()
        $form.Dispose()
    }
}
