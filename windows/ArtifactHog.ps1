#Requires -Version 5.1
<#
.SYNOPSIS
    ArtifactHog - Windows DFIR triage collector (2.0.0-rc.1).
.DESCRIPTION
    Collects live endpoint artifacts locally, records acquisition outcomes, and
    creates a SHA-256 manifest and a verified ZIP. No upload or source deletion.
    Use only on endpoints for which you have explicit acquisition authorization.
.PARAMETER OutputPath
    Local or approved evidence directory. Each run creates a unique child folder.
.PARAMETER CaseId
    Optional case identifier, stored in acquisition metadata (not in paths).
.PARAMETER SkipArchive
    Leave only the evidence directory and manifest; do not create a ZIP.
.PARAMETER SkipEventLogs
    Skip potentially large EVTX exports.
.PARAMETER IncludeBrowserHistory
    Include current-account browser history snapshots (may contain personal data).
    No credentials, cookies, session data, keys, or browser caches are collected.
.EXAMPLE
    .\ArtifactHog.ps1 -OutputPath E:\Evidence -CaseId IR-1234
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$OutputPath = (Get-Location).Path,
    [ValidateLength(0, 256)][string]$CaseId = '',
    [switch]$SkipArchive,
    [switch]$SkipEventLogs,
    [switch]$IncludeBrowserHistory
)

function Get-ArtifactHogUtc {
    [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
}

function Write-ArtifactHogLog {
    param([string]$Root, [string]$Message)
    Add-Content -LiteralPath (Join-Path $Root 'ArtifactHog.log') -Value ('{0} {1}' -f (Get-ArtifactHogUtc), $Message) -Encoding UTF8 -ErrorAction Stop
}

function New-ArtifactHogRunDirectory {
    param([string]$ParentPath, [string]$ComputerName)
    $parent = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ParentPath)
    [void][IO.Directory]::CreateDirectory($parent)
    $safeName = $ComputerName -replace '[^a-zA-Z0-9._-]', '_'
    if ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = 'unknown' }
    $name = 'DFIR-{0}-{1}-{2}' -f $safeName, [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'), [Guid]::NewGuid().ToString('N')
    $root = Join-Path $parent $name
    if (Test-Path -LiteralPath $root) { throw "Run directory already exists: $root" }
    [void](New-Item -ItemType Directory -Path $root -ErrorAction Stop)
    return $root
}

function Save-ArtifactHogCsv {
    param([string]$Destination, [scriptblock]$Query)
    $rows = @(& $Query)
    if ($rows.Count -gt 0) {
        $rows | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    }
}

function Save-ArtifactHogJson {
    param([string]$Destination, [object]$Data)
    ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath $Destination -Encoding UTF8 -ErrorAction Stop
}

function Invoke-ArtifactHogArtifact {
    param(
        [string]$Root,
        [string]$RelativePath,
        [scriptblock]$Action,
        [string[]]$RequiresCommand = @(),
        [string]$SkipReason = '',
        [string]$Source = ''
    )
    $started = Get-ArtifactHogUtc
    $destination = Join-Path $Root $RelativePath
    $status = 'Failed'
    $detail = ''
    $size = $null
    $ErrorActionPreference = 'Stop'
    try {
        $missing = @($RequiresCommand | Where-Object { -not (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
        if ($SkipReason) {
            $status = 'Skipped'
            $detail = $SkipReason
        } elseif ($missing.Count -gt 0) {
            $status = 'Unavailable'
            $detail = 'Command not available: ' + ($missing -join ', ')
        } else {
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
            if (Test-Path -LiteralPath $destination) { throw "Refusing to overwrite: $destination" }
            & $Action $destination | Out-Null
            if (Test-Path -LiteralPath $destination -PathType Leaf) {
                $size = (Get-Item -LiteralPath $destination -Force).Length
                $status = 'Collected'
            } else {
                $status = 'NoData'
            }
        }
    } catch {
        $detail = $_.Exception.Message
        # A partial output, if present, is retained and included in the manifest.
        if (Test-Path -LiteralPath $destination -PathType Leaf) {
            $size = (Get-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue).Length
        }
    }
    $ended = Get-ArtifactHogUtc
    Write-ArtifactHogLog -Root $Root -Message ('[{0}] {1} {2}' -f $status, $RelativePath, ($detail -replace '[\r\n]+', ' '))
    Write-Host ('[{0}] {1}' -f $status, $RelativePath)
    [pscustomobject][ordered]@{
        Artifact = $RelativePath.Replace('\', '/')
        Source = $Source
        Status = $status
        StartedUtc = $started
        EndedUtc = $ended
        Bytes = $size
        Detail = $detail
    }
}

function Get-ArtifactHogInstalledSoftware {
    # Query uninstall registry entries rather than the MSI provider; no repair calls.
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $root -ErrorAction Stop) {
            $item = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
            if ($item.DisplayName) {
                [pscustomobject][ordered]@{
                    Name = $item.DisplayName
                    Version = $item.DisplayVersion
                    Publisher = $item.Publisher
                    InstallDate = $item.InstallDate
                    RegistryKey = $key.Name
                }
            }
        }
    }
}

function Get-ArtifactHogManifest {
    param([string]$Root)
    $rootItem = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
    if (-not $rootItem.PSIsContainer -or ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Evidence root must be a regular directory, not a reparse point.'
    }
    $prefix = [IO.Path]::GetFullPath($rootItem.FullName).TrimEnd([char[]]@('\', '/')) + [IO.Path]::DirectorySeparatorChar
    # Inspect each entry before descent. Do not rely on provider-specific
    # recursive traversal behavior for junctions or symbolic links.
    $pending = [Collections.Generic.Stack[System.IO.DirectoryInfo]]::new()
    $pending.Push($rootItem)
    $files = [Collections.Generic.List[System.IO.FileInfo]]::new()
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($item in Get-ChildItem -LiteralPath $directory.FullName -Force -ErrorAction Stop) {
            if ($item.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device)) {
                throw "Refusing nonregular evidence entry: $($item.FullName)"
            }
            if ($item.PSIsContainer) { $pending.Push($item) }
            else { $files.Add($item) }
        }
    }
    foreach ($file in $files | Sort-Object FullName) {
        $relative = $file.FullName.Substring($prefix.Length).Replace('\', '/')
        if ($relative -eq 'manifest.sha256.csv') { continue }
        $file.Refresh()
        if (-not $file.Exists -or ($file.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device))) {
            throw "Evidence entry changed before hashing: $relative"
        }
        $size = $file.Length
        $modified = $file.LastWriteTimeUtc
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
        $file.Refresh()
        if (-not $file.Exists -or $file.Length -ne $size -or $file.LastWriteTimeUtc -ne $modified -or
            ($file.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device))) {
            throw "Evidence entry changed while hashing: $relative"
        }
        [pscustomobject][ordered]@{
            Path = $relative
            Bytes = $size
            SHA256 = $hash
        }
    }
}

function Test-ArtifactHogArchive {
    param([string]$Root, [string]$Archive)
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $expected = @{}
    foreach ($row in Get-ArtifactHogManifest -Root $Root) {
        $expected[$row.Path] = $row
    }
    $manifestPath = Join-Path $Root 'manifest.sha256.csv'
    $manifestItem = Get-Item -LiteralPath $manifestPath -ErrorAction Stop
    # Compare against the sealed manifest, not just against a new live snapshot.
    $sealed = @(Import-Csv -LiteralPath $manifestPath -ErrorAction Stop)
    if ($sealed.Count -ne $expected.Count) { throw 'Evidence file count changed after manifest creation.' }
    $sealedPaths = @{}
    foreach ($row in $sealed) {
        if ($sealedPaths.ContainsKey($row.Path) -or -not $expected.ContainsKey($row.Path) -or
            $expected[$row.Path].SHA256 -ne $row.SHA256 -or $expected[$row.Path].Bytes -ne [long]$row.Bytes) {
            throw "Evidence differs from sealed manifest: $($row.Path)"
        }
        $sealedPaths[$row.Path] = $true
    }
    $expected['manifest.sha256.csv'] = [pscustomobject]@{
        SHA256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256 -ErrorAction Stop).Hash
        Bytes = $manifestItem.Length
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    $seen = @{}
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\')) { continue }
            $name = $entry.FullName.Replace('\', '/')
            if (-not $expected.ContainsKey($name) -or $seen.ContainsKey($name)) {
                throw "Unexpected or duplicate archive entry: $name"
            }
            $stream = $entry.Open()
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '')
            } finally {
                $sha.Dispose()
                $stream.Dispose()
            }
            if ($entry.Length -ne [long]$expected[$name].Bytes -or $hash -ne $expected[$name].SHA256) {
                throw "Archive entry verification failed: $name"
            }
            $seen[$name] = $true
        }
        if ($seen.Count -ne $expected.Count) { throw 'Archive is missing evidence files.' }
    } finally {
        $zip.Dispose()
    }
    return $true
}

function New-ArtifactHogArchive {
    param([string]$Root)
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $archive = "$Root.zip"
    $partial = "$archive.partial"
    $sidecar = "$archive.sha256"
    foreach ($path in @($archive, $partial, $sidecar)) {
        if (Test-Path -LiteralPath $path) { throw "Refusing to overwrite: $path" }
    }
    # The source folder is never removed, even on success.
    [IO.Compression.ZipFile]::CreateFromDirectory($Root, $partial, [IO.Compression.CompressionLevel]::Optimal, $false)
    if (-not (Test-ArtifactHogArchive -Root $Root -Archive $partial)) { throw 'Archive verification failed.' }
    $hash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256 -ErrorAction Stop).Hash
    [IO.File]::Move($partial, $archive)
    # CreateNew refuses to replace an existing sidecar.
    $stream = [IO.File]::Open($sidecar, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes(('{0}  {1}' -f $hash, [IO.Path]::GetFileName($archive)) + [Environment]::NewLine)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally {
        $stream.Dispose()
    }
    return $archive
}

function Invoke-ArtifactHogCollection {
    param(
        [string]$ParentPath,
        [string]$Identifier,
        [switch]$NoArchive,
        [switch]$NoEventLogs,
        [switch]$BrowserHistory
    )
    $ErrorActionPreference = 'Stop'
    if ($env:OS -ne 'Windows_NT') { throw 'ArtifactHog requires Windows.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $root = New-ArtifactHogRunDirectory -ParentPath $ParentPath -ComputerName $env:COMPUTERNAME
    $start = Get-ArtifactHogUtc
    Write-Host "ArtifactHog evidence directory: $root"
    Write-ArtifactHogLog -Root $root -Message ('[INFO] Started; elevated={0}' -f $isAdmin)
    $results = [Collections.Generic.List[object]]::new()

    # Start with volatile system/network state. Each collector is isolated.
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Processes.csv' -Source 'Win32_Process' -RequiresCommand Get-CimInstance -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-CimInstance Win32_Process | Select-Object Name, ProcessId, ParentProcessId, CreationDate, ExecutablePath, CommandLine }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Active Connections.csv' -Source 'Get-NetTCPConnection' -RequiresCommand Get-NetTCPConnection -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\DNS Cache.csv' -Source 'Get-DnsClientCache' -RequiresCommand Get-DnsClientCache -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-DnsClientCache | Select-Object Entry, Name, Type, Status, Section, TimeToLive, DataLength, Data }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\ComputerInfo.txt' -Source 'Get-ComputerInfo' -RequiresCommand Get-ComputerInfo -Action {
        param($dest)
        Get-ComputerInfo | Format-List * | Out-File -LiteralPath $dest -Encoding UTF8 -Width 4096
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\IPAddresses.csv' -Source 'Get-NetIPAddress' -RequiresCommand Get-NetIPAddress -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-NetIPAddress | Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, IPAddress, PrefixLength, AddressState, PrefixOrigin, SuffixOrigin }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Network Configuration.txt' -Source 'Get-NetIPConfiguration' -RequiresCommand Get-NetIPConfiguration -Action {
        param($dest)
        Get-NetIPConfiguration -Detailed | Format-List * | Out-File -LiteralPath $dest -Encoding UTF8 -Width 4096
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Firewall Rules.csv' -Source 'Get-NetFirewallRule' -RequiresCommand Get-NetFirewallRule -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-NetFirewallRule | Select-Object Name, DisplayName, Enabled, Profile, Direction, Action, PolicyStoreSource, PolicyStoreSourceType }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Services.csv' -Source 'Win32_Service' -RequiresCommand Get-CimInstance -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, ProcessId, PathName, StartName }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Network Shares.csv' -Source 'HKCU Explorer MountPoints2' -Action {
        param($dest)
        $mounts = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2'
        if (Test-Path -LiteralPath $mounts) {
            Save-ArtifactHogCsv $dest { Get-ChildItem -LiteralPath $mounts | Select-Object Name, PSChildName }
        }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\SMB Shares.csv' -Source 'Get-SmbShare' -RequiresCommand Get-SmbShare -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-SmbShare | Select-Object Name, Path, Description, ScopeName, ShareState, Special }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Installed Programs.csv' -Source 'Uninstall registry' -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-ArtifactHogInstalledSoftware }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Recently Installed Software.csv' -Source 'Application / MsiInstaller 1033 (last 30 days)' -RequiresCommand Get-WinEvent -Action {
        param($dest)
        Save-ArtifactHogCsv $dest {
            try {
                Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='MsiInstaller'; Id=1033; StartTime=(Get-Date).AddDays(-30) } -ErrorAction Stop |
                    Select-Object @{Name='TimeCreatedUtc'; Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}}, Id, RecordId, ProviderName, Message
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            }
        }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Scheduled Tasks.json' -Source 'Get-ScheduledTask' -RequiresCommand Get-ScheduledTask -Action {
        param($dest)
        $tasks = @(Get-ScheduledTask | ForEach-Object {
            [pscustomobject]@{
                TaskName = $_.TaskName; TaskPath = $_.TaskPath; State = [string]$_.State
                Author = $_.Author; Description = $_.Description
                Actions = @($_.Actions | Select-Object Execute, Arguments, WorkingDirectory, ClassId)
                Triggers = @($_.Triggers | Select-Object Enabled, StartBoundary, EndBoundary)
                Principal = $_.Principal | Select-Object UserId, GroupId, LogonType, RunLevel
            }
        })
        Save-ArtifactHogJson -Destination $dest -Data $tasks
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Local Users.csv' -Source 'Get-LocalUser' -RequiresCommand Get-LocalUser -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-LocalUser | Select-Object Name, Enabled, SID, Description, LastLogon, PasswordLastSet }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Administrator Users.csv' -Source 'Built-in Administrators SID S-1-5-32-544' -RequiresCommand Get-LocalGroupMember -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]'S-1-5-32-544') | Select-Object Name, SID, ObjectClass, PrincipalSource }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'System Information\Open Sessions.txt' -Source 'qwinsta' -RequiresCommand 'qwinsta.exe' -Action {
        param($dest)
        & qwinsta.exe /server:localhost | Out-File -LiteralPath $dest -Encoding UTF8 -Width 4096
        if ($LASTEXITCODE -ne 0) { throw "qwinsta exit code: $LASTEXITCODE" }
    }))
    $results.Add((Invoke-ArtifactHogArtifact $root 'Connected Devices\ConnectedDevices.csv' -Source 'Get-PnpDevice' -RequiresCommand Get-PnpDevice -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-PnpDevice | Select-Object Status, Class, FriendlyName, InstanceId, Problem }
    }))

    $channels = @('Application', 'Security', 'System', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-PowerShell/Operational')
    $eventSkip = if ($NoEventLogs) { 'Disabled by operator' } elseif (-not $isAdmin) { 'Elevation required for complete event-log collection' } else { '' }
    $channelList = @()
    $listError = ''
    if (-not $eventSkip) {
        try {
            $channelList = @(& wevtutil.exe el)
            if ($LASTEXITCODE -ne 0) { throw "wevtutil el exit code: $LASTEXITCODE" }
        } catch { $listError = $_.Exception.Message }
    }
    foreach ($channel in $channels) {
        $skip = $eventSkip
        if (-not $skip -and -not $listError -and $channel -notin $channelList) { $skip = 'Channel not installed' }
        $name = $channel.Replace('/', '_') + '.evtx'
        $results.Add((Invoke-ArtifactHogArtifact $root (Join-Path 'Event Viewer' $name) -Source $channel -SkipReason $skip -RequiresCommand 'wevtutil.exe' -Action {
            param($dest)
            if ($listError) { throw "Cannot enumerate channels: $listError" }
            # Export the channel through the Windows event-log service.
            & wevtutil.exe epl $channel $dest '/ow:false'
            if ($LASTEXITCODE -ne 0) { throw "wevtutil epl exit code: $LASTEXITCODE" }
            if (-not (Test-Path -LiteralPath $dest -PathType Leaf)) { throw 'EVTX export did not create an output file.' }
        }))
    }

    # Opt-in and current-account only. History files may be locked or inconsistent
    # while browsers are running; errors are visible rather than silently ignored.
    $browserSkip = if ($BrowserHistory) { '' } else { 'User-artifact acquisition not enabled' }
    $historyFiles = [ordered]@{ Chrome = $null; Edge = $null; Brave = $null; Opera = $null }
    if ($env:LOCALAPPDATA) {
        $historyFiles.Chrome = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data\Default\History'
        $historyFiles.Edge = Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data\Default\History'
        $historyFiles.Brave = Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data\Default\History'
    }
    if ($env:APPDATA) {
        $historyFiles.Opera = Join-Path $env:APPDATA 'Opera Software\Opera Stable\History'
    }
    foreach ($browser in $historyFiles.Keys) {
        $source = $historyFiles[$browser]
        $sourceSkip = if ($browserSkip) { $browserSkip } elseif (-not $source) { 'Current-account profile location unavailable' } else { '' }
        $results.Add((Invoke-ArtifactHogArtifact $root (Join-Path "Browsers\$browser" 'History') -Source $source -SkipReason $sourceSkip -Action {
            param($dest)
            if (Test-Path -LiteralPath $source -PathType Leaf) { Copy-Item -LiteralPath $source -Destination $dest -ErrorAction Stop }
        }))
    }
    $firefoxRoot = if ($env:APPDATA) { Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles' }
    if ($BrowserHistory -and $firefoxRoot) {
        try {
            $profiles = if (Test-Path -LiteralPath $firefoxRoot -PathType Container) { @(Get-ChildItem -LiteralPath $firefoxRoot -Directory -ErrorAction Stop) } else { @() }
            if (@($profiles).Count -eq 0) {
                $results.Add((Invoke-ArtifactHogArtifact $root 'Browsers\Firefox\profiles.txt' -Source $firefoxRoot -Action {}))
            }
            foreach ($profile in $profiles) {
                $source = Join-Path $profile.FullName 'places.sqlite'
                $results.Add((Invoke-ArtifactHogArtifact $root (Join-Path "Browsers\Firefox\$($profile.Name)" 'places.sqlite') -Source $source -Action {
                    param($dest)
                    if (Test-Path -LiteralPath $source -PathType Leaf) { Copy-Item -LiteralPath $source -Destination $dest -ErrorAction Stop }
                }))
            }
        } catch {
            $profileError = $_.Exception.Message
            $results.Add((Invoke-ArtifactHogArtifact $root 'Browsers\Firefox\profiles.txt' -Source $firefoxRoot -Action { throw $profileError }))
        }
    } else {
        $sourceSkip = if ($browserSkip) { $browserSkip } else { 'Current-account profile location unavailable' }
        $results.Add((Invoke-ArtifactHogArtifact $root 'Browsers\Firefox\profiles.txt' -Source $firefoxRoot -SkipReason $sourceSkip -Action {}))
    }

    $results | Export-Csv -LiteralPath (Join-Path $root 'acquisition-status.csv') -NoTypeInformation -Encoding UTF8
    $failures = @($results | Where-Object Status -eq 'Failed').Count
    $architecture = if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }
    $runStatus = if ($failures -gt 0) { 'Partial' } else { 'CompletedWithRecordedOutcomes' }
    $metadata = [ordered]@{
        Version = '2.0.0-rc.3'
        EvidenceSchemaVersion = '1.0.0'
        Platform = 'Windows'
        CaseId = $Identifier
        ComputerName = $env:COMPUTERNAME
        AcquisitionAccount = $identity.Name
        AcquisitionAccountSid = $identity.User.Value
        Elevated = $isAdmin
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        ProcessArchitecture = $architecture
        TimeZone = [TimeZoneInfo]::Local.Id
        StartedUtc = $start
        CollectionEndedUtc = Get-ArtifactHogUtc
        ScriptSHA256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
        Status = $runStatus
        Outcomes = @($results | Group-Object Status | Select-Object Name, Count)
        BrowserHistoryEnabled = [bool]$BrowserHistory
        EventLogsDisabled = [bool]$NoEventLogs
    }
    Save-ArtifactHogJson -Destination (Join-Path $root 'acquisition.json') -Data $metadata
    Write-ArtifactHogLog -Root $root -Message ('[INFO] Collection ended. Failed collectors: {0}. Sealing evidence.' -f $failures)
    # Never modify files in the evidence directory after hashing.
    Get-ArtifactHogManifest -Root $root | Export-Csv -LiteralPath (Join-Path $root 'manifest.sha256.csv') -NoTypeInformation -Encoding UTF8
    if (-not $NoArchive) {
        $archive = New-ArtifactHogArchive -Root $root
        Write-Host "Verified archive: $archive"
        Write-Host "Archive SHA-256: $archive.sha256"
    }
    Write-Host "Evidence directory retained: $root"
    if ($failures -gt 0) {
        Write-Warning "$failures collector(s) failed. Review acquisition-status.csv; partial evidence retained."
        return 2
    }
    return 0
}

# Dot-sourcing defines functions for synthetic tests without collecting host data.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        exit (Invoke-ArtifactHogCollection -ParentPath $OutputPath -Identifier $CaseId -NoArchive:$SkipArchive -NoEventLogs:$SkipEventLogs -BrowserHistory:$IncludeBrowserHistory)
    } catch {
        Write-Error -ErrorRecord $_ -ErrorAction Continue
        Write-Warning 'ArtifactHog did not complete successfully. Any evidence directory or partial archive has been retained.'
        exit 1
    }
}
