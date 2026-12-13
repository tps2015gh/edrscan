#requires -Version 5.1
<#
  collect.ps1 - READ-ONLY endpoint security inventory
  ----------------------------------------------------
  SAFETY CONTRACT
  * Only reads: WMI/CIM classes, service/driver state, process list,
    registry values, installed-software keys and hotfix list.
  * NEVER starts, stops, installs, updates, uninstalls, disables or
    reconfigures any service, driver, sensor or antivirus product.
  * No network access. No files are modified on the endpoint.
  The single output is a JSON file written to the path given in -OutFile.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutFile
)

$ErrorActionPreference  = 'SilentlyContinue'
$ProgressPreference     = 'SilentlyContinue'
$WarningPreference      = 'SilentlyContinue'
$VerbosePreference      = 'SilentlyContinue'
$InformationPreference  = 'SilentlyContinue'
$ConfirmPreference      = 'None'

function To-Iso([object]$v) {
    if ($null -eq $v) { return $null }
    try {
        if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        return ([datetime]$v).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    } catch { return [string]$v }
}

function To-Date([object]$v) {
    if ($null -eq $v) { return $null }
    try { return ([datetime]$v).ToString('yyyy-MM-dd') } catch { return [string]$v }
}

function Reg-Value([string]$Path, [string]$Name) {
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Reg-Exists([string]$Path) {
    try { return (Test-Path -LiteralPath $Path) } catch { return $false }
}

$collectedAt = (Get-Date).ToUniversalTime()
$collectErrors = New-Object System.Collections.ArrayList

$isElevated = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

# ---------------------------------------------------------------- system ----
$cv  = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os  = Get-CimInstance -ClassName Win32_OperatingSystem
$cs  = Get-CimInstance -ClassName Win32_ComputerSystem
$bios = Get-CimInstance -ClassName Win32_BIOS

$system = [ordered]@{
    computerName    = [string]$env:COMPUTERNAME
    userName        = [string]$env:USERNAME
    domain          = [string]$env:USERDOMAIN
    osCaption       = [string]$os.Caption
    osVersion       = [string]$os.Version
    build           = [string]$cv.CurrentBuild
    ubr             = [string]$cv.UBR
    displayVersion  = [string]$cv.DisplayVersion
    releaseId       = [string]$cv.ReleaseId
    editionId       = [string]$cv.EditionID
    productName     = [string]$cv.ProductName
    installType     = [string]$cv.InstallationType
    productType     = [int]$os.ProductType
    osArchitecture  = [string]$os.OSArchitecture
    installDate     = To-Iso $os.InstallDate
    lastBoot        = To-Iso $os.LastBootUpTime
    manufacturer    = [string]$cs.Manufacturer
    model           = [string]$cs.Model
    biosVersion     = [string](@($bios.SMBIOSBIOSVersion) -join ' ')
    totalRamBytes   = [int64]$cs.TotalPhysicalMemory
    processors      = [int]$cs.NumberOfProcessors
    locale          = [string](Get-Culture).Name
    timeZone        = [string](Get-TimeZone).Id
}

# ------------------------------------------------------------- defender -----
$defender = $null
$mp = $null
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
} catch {
    [void]$collectErrors.Add("Get-MpComputerStatus: $($_.Exception.Message)")
    try {
        $mp = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpComputerStatus -ErrorAction Stop
    } catch {
        [void]$collectErrors.Add("MSFT_MpComputerStatus: $($_.Exception.Message)")
    }
}
if ($null -ne $mp) {
    $defender = [ordered]@{
        available                      = $true
        amServiceEnabled               = [bool]$mp.AMServiceEnabled
        antivirusEnabled               = [bool]$mp.AntivirusEnabled
        antispywareEnabled             = [bool]$mp.AntispywareEnabled
        behaviorMonitorEnabled         = [bool]$mp.BehaviorMonitorEnabled
        ioavProtectionEnabled          = [bool]$mp.IoavProtectionEnabled
        onAccessProtectionEnabled      = [bool]$mp.OnAccessProtectionEnabled
        realTimeProtectionEnabled      = [bool]$mp.RealTimeProtectionEnabled
        nisEnabled                     = [bool]$mp.NISEnabled
        isTamperProtected              = [bool]$mp.IsTamperProtected
        tamperProtectionSource         = [string]$mp.TamperProtectionSource
        amRunningMode                  = [string]$mp.AMRunningMode
        amProductVersion               = [string]$mp.AMProductVersion
        amEngineVersion                = [string]$mp.AMEngineVersion
        antivirusSignatureVersion      = [string]$mp.AntivirusSignatureVersion
        antivirusSignatureLastUpdated   = To-Iso $mp.AntivirusSignatureLastUpdated
        antispywareSignatureVersion    = [string]$mp.AntispywareSignatureVersion
        antispywareSignatureLastUpdated = To-Iso $mp.AntispywareSignatureLastUpdated
        defenderSignaturesOutOfDate    = [bool]$mp.DefenderSignaturesOutOfDate
        quickScanAge                   = [int64]$mp.QuickScanAge
        fullScanAge                    = [int64]$mp.FullScanAge
        computerState                  = [int64]$mp.ComputerState
    }
}
$prefs = $null
try {
    $p = Get-MpPreference -ErrorAction Stop
    $prefs = [ordered]@{
        available                  = $true
        exclusionPathCount         = @($p.ExclusionPath     | Where-Object { $_ }).Count
        exclusionExtensionCount    = @($p.ExclusionExtension| Where-Object { $_ }).Count
        exclusionProcessCount      = @($p.ExclusionProcess  | Where-Object { $_ }).Count
        exclusionIpCount           = @($p.ExclusionIpAddress| Where-Object { $_ }).Count
        disableRealtimeMonitoring  = [bool]$p.DisableRealtimeMonitoring
        disableBehaviorMonitoring  = [bool]$p.DisableBehaviorMonitoring
        disableIOAVProtection      = [bool]$p.DisableIOAVProtection
        puaProtection              = [int]$p.PUAProtection
        enableControlledFolderAccess = [int]$p.EnableControlledFolderAccess
        mapsReporting              = [int]$p.MAPSReporting
        submitSamplesConsent       = [int]$p.SubmitSamplesConsent
    }
} catch { }

$defenderRegistry = [ordered]@{
    disableAntiSpyware           = [string](Reg-Value 'HKLM:\SOFTWARE\Microsoft\Windows Defender' 'DisableAntiSpyware')
    disableAntiVirus             = [string](Reg-Value 'HKLM:\SOFTWARE\Microsoft\Windows Defender' 'DisableAntiVirus')
    passiveMode                  = [string](Reg-Value 'HKLM:\SOFTWARE\Microsoft\Windows Defender' 'PassiveMode')
    policyDisableAntiSpyware     = [string](Reg-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware')
    policyDisableAntiVirus       = [string](Reg-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiVirus')
    policyDisableRealtime        = [string](Reg-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableRealtimeMonitoring')
    policyDisableBehavior        = [string](Reg-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableBehaviorMonitoring')
}

# --------------------------------------------------- security center (WSC) --
$wsc = New-Object System.Collections.ArrayList
try {
    Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
        [void]$wsc.Add([ordered]@{
            class                    = 'AntiVirus'
            displayName              = [string]$_.displayName
            productState             = [int64]$_.productState
            instanceGuid             = [string]$_.instanceGuid
            pathToSignedProductExe   = [string]$_.pathToSignedProductExe
            pathToSignedReportingExe = [string]$_.pathToSignedReportingExe
            timestamp                = [string]$_.timestamp
        })
    }
} catch { }
try {
    Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiSpywareProduct -ErrorAction Stop | ForEach-Object {
        [void]$wsc.Add([ordered]@{
            class                    = 'AntiSpyware'
            displayName              = [string]$_.displayName
            productState             = [int64]$_.productState
            instanceGuid             = [string]$_.instanceGuid
            pathToSignedProductExe   = [string]$_.pathToSignedProductExe
            pathToSignedReportingExe = [string]$_.pathToSignedReportingExe
            timestamp                = [string]$_.timestamp
        })
    }
} catch { }

# --------------------------------------------------------------- services ---
$services = New-Object System.Collections.ArrayList
try {
    Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | ForEach-Object {
        [void]$services.Add([ordered]@{
            name        = [string]$_.Name
            displayName = [string]$_.DisplayName
            state       = [string]$_.State
            startMode   = [string]$_.StartMode
            pathName    = [string]$_.PathName
            processId   = [int]$_.ProcessId
        })
    }
} catch { }

# ---------------------------------------------------------------- drivers ---
$drivers = New-Object System.Collections.ArrayList
try {
    Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop | ForEach-Object {
        [void]$drivers.Add([ordered]@{
            name        = [string]$_.Name
            displayName = [string]$_.DisplayName
            state       = [string]$_.State
            startMode   = [string]$_.StartMode
            pathName    = [string]$_.PathName
        })
    }
} catch { }

# -------------------------------------------------------------- processes ---
$processes = New-Object System.Collections.ArrayList
try {
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $procPath = ''
        try { $procPath = [string]$_.Path } catch { }
        [void]$processes.Add([ordered]@{
            id   = [int]$_.Id
            name = [string]$_.ProcessName
            path = $procPath
        })
    }
} catch { }

# ------------------------------------------------ installed software (reg) --
$software = New-Object System.Collections.ArrayList
$uninstallRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($root in $uninstallRoots) {
    try {
        Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName } |
            ForEach-Object {
                [void]$software.Add([ordered]@{
                    name            = [string]$_.DisplayName
                    version         = [string]$_.DisplayVersion
                    publisher       = [string]$_.Publisher
                    installDate     = [string]$_.InstallDate
                    installLocation = [string]$_.InstallLocation
                })
            }
    } catch { }
}

# ---------------------------------------------------------------- hotfix ----
$hotfixes = New-Object System.Collections.ArrayList
try {
    Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop | ForEach-Object {
        [void]$hotfixes.Add([ordered]@{
            id          = [string]$_.HotFixID
            description = [string]$_.Description
            installedOn = To-Date $_.InstalledOn
            installedBy = [string]$_.InstalledBy
        })
    }
} catch { }

# ------------------------------------------------------------ patch state ---
$pending = [ordered]@{
    cbsRebootPending  = Reg-Exists 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    wuRebootRequired  = Reg-Exists 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    pendingFileRename = $false
}
try {
    $pfr = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop).PendingFileRenameOperations
    $pending.pendingFileRename = (@($pfr).Count -gt 0)
} catch { }

# ---------------------------------------------------------------- output ----
$result = [ordered]@{
    meta = [ordered]@{
        scriptVersion = '1.0.0'
        collectedAt   = To-Iso $collectedAt
        hostname      = [string]$env:COMPUTERNAME
        user          = [string]$env:USERNAME
        elevated      = [bool]$isElevated
        psVersion     = [string]$PSVersionTable.PSVersion
        psEdition     = [string]$PSVersionTable.PSEdition
        errors        = @($collectErrors)
    }
    system            = $system
    defender          = $defender
    defenderPrefs     = $prefs
    defenderRegistry  = $defenderRegistry
    securityCenter    = $wsc
    services          = $services
    drivers           = $drivers
    processes         = $processes
    software          = $software
    hotfixes          = $hotfixes
    pendingReboot     = $pending
}

$json = $result | ConvertTo-Json -Depth 8 -Compress

if ($OutFile) {
    try {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($OutFile, $json, $utf8)
    } catch {
        [Console]::Error.WriteLine("Failed to write output file: $($_.Exception.Message)")
        exit 1
    }
} else {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [Console]::OutputEncoding = $utf8
    [Console]::Out.Write($json)
}

