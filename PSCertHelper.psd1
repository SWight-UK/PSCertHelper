@{
    RootModule           = 'PSCertHelper.psm1'
    ModuleVersion        = '1.0.1'
    GUID                 = '1a93b0e8-470c-4c12-979e-7dc26b98201a'
    Author               = 'Steven Wight'
    Copyright            = '(c) 2026 Steven Wight'
    Description          = 'Read-only certificate inspection and renewal guidance for Windows.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FormatsToProcess     = @('PSCertHelper.format.ps1xml')
    FunctionsToExport    = @('Get-PSCertInspection', 'Export-PSCertReport', 'Show-PSCertHelper')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags         = @('Certificate', 'Windows', 'Security', 'TLS', 'X509', 'PFX', 'PSEdition_Desktop', 'PSEdition_Core')
            ReleaseNotes = 'Read-only certificate inspection with expiry guidance, batch reporting, and a Windows Forms interface.'
            LicenseUri   = 'https://github.com/SWight-UK/PSCertHelper/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/SWight-UK/PSCertHelper'
        }
    }
}
