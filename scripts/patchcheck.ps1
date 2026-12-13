#requires -Version 5.1
<#
  patchcheck.ps1 - READ-ONLY patch status + missing update inventory
  ------------------------------------------------------------------
  SAFETY CONTRACT
  * Reads installed hotfixes, Windows build, reboot-pending state and
    asks the Windows Update Agent (WU/WSUS) which updates are missing.
  * NEVER installs, downloads, hides, approves or changes any update.
  * Does not touch EDR/XDR/AV services, drivers or sensors.
  * The only network activity is the Windows Update/WSUS metadata search
    performed by the Microsoft.Update.Session COM API. Windows may start
    the Windows Update service (wuauserv) on demand for that search.
  Output is a single JSON file written to -OutFile.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutFile
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$WarningPreference     = 'SilentlyContinue'
$VerbosePreference     = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ConfirmPreference     = 'None'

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
$errors = New-Object System.Collections.ArrayList

$isElevated = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

# ---------------------------------------------------------------- system ----
$cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance -ClassName Win32_OperatingSystem

$system = [ordered]@{
    computerName   = [string]$env:COMPUTERNAME
    userName       = [string]$env:USERNAME
    domain         = [string]$env:USERDOMAIN
    productName    = [string]$cv.ProductName
    osCaption      = [string]$os.Caption
    osVersion      = [string]$os.Version
    build          = [string]$cv.CurrentBuild
    ubr            = [string]$cv.UBR
    displayVersion = [string]$cv.DisplayVersion
    editionId      = [string]$cv.EditionID
    productType    = [int]$os.ProductType
    osArchitecture = [string]$os.OSArchitecture
    installDate    = To-Iso $os.InstallDate
    lastBoot       = To-Iso $os.LastBootUpTime
}

# --------------------------------------------------------------- hotfix ----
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
} catch {
    [void]$errors.Add("Win32_QuickFixEngineering: $($_.Exception.Message)")
}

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

# ------------------------------------------------------- update source ------
$wuPolicy   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$wuServer   = [string](Reg-Value $wuPolicy 'WUServer')
$useWUServer = [string](Reg-Value $wuPolicy 'UseWUServer')
$source = 'Windows Update (default)'
if ($wuServer -and $useWUServer -eq '1') {
    $source = 'WSUS: ' + $wuServer
} elseif ($wuServer) {
    $source = 'WSUS policy: ' + $wuServer + ' (UseWUServer=' + $useWUServer + ')'
}

# ------------------------------------------- Windows Update Agent search ----
$missingUpdates = New-Object System.Collections.ArrayList
$searched = $false
$searchError = ''
$truncated = $false
$totalMissing = 0
$searchSeconds = 0.0
$searchStarted = Get-Date

try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = $true
    # ssDefault: respect the machine's configured source (WSUS or Microsoft Update)
    $searcher.ServerSelection = 0
    $searched = $true

    $result = $searcher.Search('IsInstalled=0 and IsHidden=0')

    try { $totalMissing = [int]$result.Updates.Count } catch { $totalMissing = 0 }

    $index = 0
    foreach ($u in $result.Updates) {
        if ($index -ge 300) { $truncated = $true; break }
        $index++

        $kbs = @()
        try {
            for ($i = 0; $i -lt $u.KBArticleIDs.Count; $i++) {
                $kbs += ('KB' + [string]$u.KBArticleIDs.Item($i))
            }
        } catch { }

        $cats = @()
        try {
            for ($i = 0; $i -lt $u.Categories.Count; $i++) {
                $cats += [string]$u.Categories.Item($i).Name
            }
        } catch { }

        [void]$missingUpdates.Add([ordered]@{
            title          = [string]$u.Title
            kb             = ($kbs -join ', ')
            severity       = [string]$u.MsrcSeverity
            categories     = @($cats)
            sizeBytes      = [int64]$u.MaxDownloadSize
            rebootRequired = [bool]$u.RebootRequired
            downloaded     = [bool]$u.IsDownloaded
            published      = To-Iso $u.LastDeploymentChangeTime
        })
    }
} catch {
    $searchError = $_.Exception.Message
}
$searchSeconds = [math]::Round(((Get-Date) - $searchStarted).TotalSeconds, 1)

if ($searchError) {
    [void]$errors.Add("Windows Update search: $searchError")
}

$missing = [ordered]@{
    searched       = $searched
    error          = $searchError
    source         = $source
    wsusServer     = $wuServer
    count          = $totalMissing
    truncated      = $truncated
    elapsedSeconds = $searchSeconds
    updates        = @($missingUpdates)
}

# ---------------------------------------------------------------- output ----
$result = [ordered]@{
    meta = [ordered]@{
        scriptVersion = '1.0.0'
        collectedAt   = To-Iso $collectedAt
        hostname      = [string]$env:COMPUTERNAME
        user          = [string]$env:USERNAME
        elevated      = [bool]$isElevated
        psVersion     = [string]$PSVersionTable.PSVersion
        errors        = @($errors)
    }
    system        = $system
    installed     = [ordered]@{ hotfixes = @($hotfixes) }
    missing       = $missing
    pendingReboot = $pending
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
