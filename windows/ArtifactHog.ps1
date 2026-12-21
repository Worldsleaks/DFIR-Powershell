#Requires -Version 5.1
<#
.SYNOPSIS
    ArtifactHog - Windows DFIR triage collector (2.9.0-rc.1).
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
.PARAMETER IncludeUserArtifactMetadata
    Opt in to current-account LNK/JumpList file metadata and UserAssist value names/types only.
    Filenames can be personal data; no link resolution or raw UserAssist values.
.EXAMPLE
    .\ArtifactHog.ps1 -OutputPath E:\Evidence -CaseId IR-1234
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$OutputPath = (Get-Location).Path,
    [ValidateLength(0, 256)][string]$CaseId = '',
    [Alias('ArtifactsOnly')][switch]$SkipArchive,
    [switch]$SkipEventLogs,
    [switch]$IncludeBrowserHistory,
    [ValidateSet('Quick','Standard','Deep')][string]$Profile = 'Standard',
    [ValidateRange(0,32768)][int]$MaxTotalMiB = 0,
    [ValidateRange(0,4096)][int]$MaxArtifactMiB = 0,
    [ValidateRange(0,86400)][int]$MaxDurationSeconds = 0,
    [ValidateRange(0,720)][int]$EventLogHours = 0,
    [string]$CancelFile = '',
    [switch]$IncludeCommandLines,
    [switch]$IncludePrefetchFiles,
    [switch]$IncludeNativeExecutionFiles,
    [switch]$IncludeUserArtifactMetadata,
    [ValidateSet('General','Cryptomining','Ssh-Intrusion','Web-Compromise','Ransomware','Lateral-Movement','Data-Exfiltration','Insider-Threat','Custom')][string]$IncidentProfile = 'General',
    [string[]]$ArtifactGroups = @()
)

function New-ArtifactHogPolicy {
    param([string]$Profile='Standard',[int]$Total=0,[int]$Artifact=0,[int]$Duration=0,[int]$Hours=0,[string]$CancelFile='')
    $defaults = switch ($Profile) {
        Quick { @(64,16,120,12) }
        Standard { @(512,128,600,48) }
        Deep { @(2048,512,1800,168) }
        default { throw 'Unknown profile.' }
    }
    if ($Total -eq 0) { $Total=$defaults[0] }
    if ($Artifact -eq 0) { $Artifact=$defaults[1] }
    if ($Duration -eq 0) { $Duration=$defaults[2] }
    if ($Hours -eq 0) { $Hours=$defaults[3] }
    if ($Total -lt 1 -or $Artifact -lt 1 -or $Duration -lt 1 -or $Hours -lt 1) { throw 'Invalid policy limit.' }
    return @{Profile=$Profile;MaxTotal=[long]$Total*1MB;MaxArtifact=[long]$Artifact*1MB;Duration=$Duration;Hours=$Hours;CancelFile=$CancelFile;Bytes=[long]0;StopReason='';Clock=[Diagnostics.Stopwatch]::StartNew()}
}

# Incident axes are additive: general acquisition remains enabled.
function Get-ArtifactHogIncidentGroups {
    param([string]$Incident='General',[string[]]$Groups=@())
    if ($Incident -ne 'Custom' -and $Groups.Count) { throw 'ArtifactGroups requires Custom incident profile.' }
    switch ($Incident) {
        General { return @() }
        Cryptomining { return @('filesystem','execution') }
        'Ssh-Intrusion' { return @('sessions','filesystem') }
        'Lateral-Movement' { return @('sessions','filesystem','execution') }
        'Data-Exfiltration' { return @('sessions','filesystem') }
        'Insider-Threat' { return @('sessions','filesystem','execution') }
        'Web-Compromise' { return @('filesystem','web') }
        Ransomware { return @('filesystem','execution') }
        Custom {
            if (-not $Groups.Count) { throw 'Custom profile requires artifact groups.' }
            $selected=@()
            foreach ($group in $Groups) {
                if ($group -notin @('filesystem','execution','sessions','web') -or $group -in $selected) { throw 'Invalid or duplicate artifact group.' }
                $selected += $group.ToLowerInvariant()
            }
            return $selected
        }
        default { throw 'Unknown incident profile.' }
    }
}

# Fixed directories, shallow file metadata only. Never traverse reparse points.
function Assert-ArtifactHogRegularAncestry {
    param([string]$Path)
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    for ($current=$item; $null -ne $current; ) {
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Reparse source or ancestor refused'}
        if ($current.PSIsContainer) {$current=$current.Parent} else {$current=$current.Directory}
    }
}

function Save-ArtifactHogFileInventory {
    param([string]$Directory,[string]$Destination,[string]$Filter='*',[hashtable]$Policy)
    Assert-ArtifactHogRegularAncestry $Directory
    $base=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (-not $base.PSIsContainer -or ($base.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe or unavailable inventory directory.' }
    $rows=[Collections.Generic.List[object]]::new()
    $limited=$false
    foreach ($item in [IO.Directory]::EnumerateFileSystemEntries($base.FullName,$Filter,[IO.SearchOption]::TopDirectoryOnly)) {
        if ($rows.Count -ge 5000 -or (Get-ArtifactHogStopReason $Policy)) { $limited=$true;break }
        try {
            $entry=Get-Item -LiteralPath $item -Force -ErrorAction Stop
            $rows.Add([pscustomobject]@{Name=$entry.Name;Length=if ($entry.PSIsContainer) {$null} else {$entry.Length};LastWriteUtc=$entry.LastWriteTimeUtc.ToString('o');CreationUtc=$entry.CreationTimeUtc.ToString('o');LastAccessUtc=$entry.LastAccessTimeUtc.ToString('o');Attributes=[string]$entry.Attributes})
        } catch { $limited=$true;break }
    }
    if ($rows.Count) {$rows | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding UTF8 -ErrorAction Stop}
    if ($limited) {throw 'Shallow inventory incomplete: record cap, cancellation or unreadable entry.'}
}

# Selected registry value names and types only; no binary payloads, hive
# dumps, command arguments, or registry modifications. Value names can be
# personal paths; this collector is explicitly opt-in.
function Save-ArtifactHogRegistryNameInventory {
    param([hashtable[]]$Sources,[string]$Destination,[hashtable]$Policy,[switch]$CountSubkey)
    $rows=[Collections.Generic.List[object]]::new()
    $remaining=4096;$incomplete=$false;$available=0
    foreach ($source in $Sources) {
        if (Get-ArtifactHogStopReason $Policy) {$incomplete=$true;break}
        if (-not (Test-Path -LiteralPath $source.Path)) {continue}
        $key=$null
        try {
            $key=Get-Item -LiteralPath $source.Path -ErrorAction Stop
            $available++
            if ($key.SubKeyCount -gt 128) {$incomplete=$true;continue}
            foreach ($childName in $key.GetSubKeyNames()) {
                if ($remaining -le 0 -or (Get-ArtifactHogStopReason $Policy)) {$incomplete=$true;break}
                $child=$null;$values=$null
                try {
                    $child=$key.OpenSubKey($childName,$false)
                    if ($null -eq $child) {$incomplete=$true;continue}
                    $values=if ($CountSubkey) {$child.OpenSubKey('Count',$false)} else {$child}
                    if ($null -eq $values) {continue}
                    if ($values.ValueCount -gt $remaining) {$incomplete=$true;continue}
                    foreach ($valueName in $values.GetValueNames()) {
                        if ($remaining -le 0 -or (Get-ArtifactHogStopReason $Policy)) {$incomplete=$true;break}
                        $remaining--
                        $rows.Add([pscustomobject]@{SourceFamily=$source.Label;RegistryGroup=$childName;ValueName=$valueName;ValueType=[string]$values.GetValueKind($valueName)})
                    }
                } catch {$incomplete=$true} finally {
                    if ($CountSubkey -and $null -ne $values) {$values.Dispose()}
                    if ($null -ne $child) {$child.Dispose()}
                }
            }
        } catch {$incomplete=$true} finally {if ($null -ne $key) {$key.Dispose()}}
    }
    if ($rows.Count) {$rows | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding UTF8 -ErrorAction Stop}
    if ($incomplete -or $available -eq 0) {throw 'Registry metadata unavailable, interrupted or exceeds record policy'}
}

function Save-ArtifactHogExecutionAvailability {
    param([string]$Destination)
    # Presence/size/timestamps only: no hives, ESE databases or raw volume access.
    $sources=[ordered]@{
        Amcache=(Join-Path $env:SystemRoot 'AppCompat\Programs\Amcache.hve')
        ShimcacheBackingHive=(Join-Path $env:SystemRoot 'System32\config\SYSTEM')
        SRUM=(Join-Path $env:SystemRoot 'System32\sru\SRUDB.dat')
    }
    $rows=foreach ($key in $sources.Keys) {
        try {
            $item=Get-Item -LiteralPath $sources[$key] -Force -ErrorAction Stop
            $safe=-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and -not $item.PSIsContainer
            [pscustomobject]@{Source=$key;Availability=if($safe){'Present'}else{'NotRegular'};Length=if($safe){$item.Length}else{$null};LastWriteUtc=if($safe){$item.LastWriteTimeUtc.ToString('o')}else{$null}}
        } catch {
            [pscustomobject]@{Source=$key;Availability='UnavailableOrDenied';Length=$null;LastWriteUtc=$null}
        }
    }
    $rows | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
}

# Opt-in bounded copy of regular Prefetch files (not a snapshot; read-only).
# Do not follow reparse entries, traverse other directories, or read raw volumes.
function Copy-ArtifactHogBoundedFile {
    param([string]$Source,[string]$Destination,[hashtable]$Policy,[long]$Limit=16MB)
    Assert-ArtifactHogRegularAncestry $Source
    $item=Get-Item -LiteralPath $Source -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Not a regular source file'}
    $cap=[Math]::Min([long]$Limit,[Math]::Min([long]$Policy.MaxArtifact,[long]($Policy.MaxTotal-$Policy.Bytes)))
    if ($item.Length -le 0 -or $item.Length -gt $cap) {throw 'Source exceeds byte policy or is empty'}
    $length=[long]$item.Length;$modified=$item.LastWriteTimeUtc
    $src=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        if ($src.Length -ne $length) {throw 'Source changed before copy'}
        $out=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $buffer=New-Object byte[] 65536;$remaining=$length
            while ($remaining -gt 0) {
                if (Get-ArtifactHogStopReason $Policy) {throw 'Copy interrupted by policy'}
                $read=$src.Read($buffer,0,[int][Math]::Min($buffer.Length,$remaining))
                if ($read -le 0) {throw 'Source shortened during copy'}
                $out.Write($buffer,0,$read);$remaining-=$read
            }
            if ($src.ReadByte() -ne -1) {throw 'Source grew during copy'}
        } finally {$out.Dispose()}
        $after=Get-Item -LiteralPath $Source -Force -ErrorAction Stop
        if (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $after.Length -ne $length -or $after.LastWriteTimeUtc -ne $modified) {throw 'Live source changed during copy'}
    } finally {$src.Dispose()}
}

function Get-ArtifactHogPrefetchCandidates {
    param([string]$Directory)
    $base=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (-not $base.PSIsContainer -or ($base.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Unsafe Prefetch directory'}
    $candidates=[Collections.Generic.List[object]]::new();$limited=$false;$seen=0
    foreach ($path in [IO.Directory]::EnumerateFiles($base.FullName,'*.pf',[IO.SearchOption]::TopDirectoryOnly)) {
        $seen++
        if ($seen -gt 1024) {$limited=$true;break}
        $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Name -match '^[A-Za-z0-9._-]{1,200}\.pf$') {$candidates.Add($item)} else {$limited=$true}
    }
    if ($candidates.Count -gt 64) {$limited=$true}
    return @{Files=@($candidates | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 64);Limited=$limited}
}

function Get-ArtifactHogStopReason {
    param([hashtable]$Policy)
    if (-not $Policy) { return '' }
    if ($Policy.StopReason) { return $Policy.StopReason }
    if ($Policy.CancelFile -and (Test-Path -LiteralPath $Policy.CancelFile)) { $Policy.StopReason='Operator cancellation requested' }
    elseif ($Policy.Clock.Elapsed.TotalSeconds -ge $Policy.Duration) { $Policy.StopReason='Collection time budget reached' }
    elseif ($Policy.Bytes -ge $Policy.MaxTotal) { $Policy.StopReason='Collection byte budget reached' }
    return $Policy.StopReason
}

function Get-ArtifactHogUtc {
    [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-ArtifactHogUtcTimestamp {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -isnot [DateTime]) { return $null }
    if ($Value.Kind -eq [DateTimeKind]::Utc) { return $Value.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
    # For SDK-returned local or unspecified DateTime, never guess through a DST overlap/gap.
    $wall = [DateTime]::SpecifyKind($Value, [DateTimeKind]::Unspecified)
    $zone = [TimeZoneInfo]::Local
    if ($zone.IsAmbiguousTime($wall) -or $zone.IsInvalidTime($wall)) { return $null }
    return [TimeZoneInfo]::ConvertTimeToUtc($wall, $zone).ToString('o', [Globalization.CultureInfo]::InvariantCulture)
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
        [string]$Source = '',
        [hashtable]$Policy
    )
    $started = Get-ArtifactHogUtc
    $destination = Join-Path $Root $RelativePath
    $status = 'Failed'
    $detail = ''
    $size = $null
    $ErrorActionPreference = 'Stop'
    try {
        $missing = @($RequiresCommand | Where-Object { -not (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
        $stop = Get-ArtifactHogStopReason -Policy $Policy
        if ($stop) {
            $status='Partial'; $detail=$stop
        } elseif ($SkipReason) {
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
    if ($Policy -and $null -ne $size) {
        $Policy.Bytes += [long]$size
        if ($size -gt $Policy.MaxArtifact -or $Policy.Bytes -gt $Policy.MaxTotal) {
            $limitDetail='Output exceeded configured byte target; retained intact'
            if ($Policy.Bytes -ge $Policy.MaxTotal) { $Policy.StopReason=$limitDetail }
            if ($status -ne 'Failed') { $status='Partial' }
            $detail=($detail + '; ' + $limitDetail).Trim([char[]]@(';',' '))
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

function New-ArtifactHogCatalog {
    param([string]$Root, [object[]]$Records, [object[]]$Outcomes)
    $path = Join-Path $Root 'artifact-catalog.json'
    if (Test-Path -LiteralPath $path) { throw 'Refusing to overwrite catalog.' }
    $states = @{}
    foreach ($row in $Outcomes) { $states[$row.Artifact] = $row.Status }
    $artifacts = @(foreach ($row in $Records) {
        $extension = [IO.Path]::GetExtension($row.Path).ToLowerInvariant()
        $format = switch ($extension) {
            '.json' {'json'}; '.jsonl' {'jsonl'}; '.csv' {'csv'}; '.tsv' {'tsv'}; '.gz' {'gzip'}
            '.txt' {'text'}; '.tail' {'text'}; '.log' {'text'}
            '.evtx' {'evtx'}; default {'binary-or-unknown'}
        }
        $category = if ($row.Path.Contains('/')) { $row.Path.Split('/')[0] } else { 'acquisition' }
        $status = if ($states.ContainsKey($row.Path)) { $states[$row.Path] } else { 'Metadata' }
        [ordered]@{path=$row.Path; bytes=[long]$row.Bytes; sha256=$row.SHA256.ToLowerInvariant();
            format=$format; category=$category; status=$status; review_required=$true}
    })
    $catalog = [ordered]@{schema='artifacthog.artifact_catalog/1'; platform='Windows';
        notice='Raw forensic evidence may contain personal data, internal identifiers or secrets. Review and minimize each copy before sending it to an approved AI or third party. No automatic transfer or redaction. Hashes describe the original bytes, not redacted copies.';
        manifest='manifest.sha256.csv'; status_file='acquisition-status.csv'; artifacts=$artifacts}
    Save-ArtifactHogJson -Destination $path -Data $catalog
    [pscustomobject][ordered]@{Path='artifact-catalog.json'; Bytes=(Get-Item -LiteralPath $path).Length;
        SHA256=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash}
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
        [switch]$BrowserHistory,
        [switch]$CommandLines,
        [switch]$PrefetchFiles,
        [switch]$NativeExecutionFiles,
        [switch]$UserArtifactMetadata,
        [string]$Incident='General',
        [string[]]$Groups=@(),
        [hashtable]$Policy
    )
    $ErrorActionPreference = 'Stop'
    if (-not $Policy) { $Policy=New-ArtifactHogPolicy }
    $selectedGroups=@(Get-ArtifactHogIncidentGroups -Incident $Incident -Groups $Groups)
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
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Processes.csv' -Source 'Win32_Process' -RequiresCommand Get-CimInstance -Action {
        param($dest)
        $fields=@('Name','ProcessId','ParentProcessId',@{Name='CreationDate';Expression={ConvertTo-ArtifactHogUtcTimestamp $_.CreationDate}},'ExecutablePath')
        if ($CommandLines) { $fields += 'CommandLine' }
        Save-ArtifactHogCsv $dest { Get-CimInstance Win32_Process | Select-Object -Property $fields }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Active Connections.csv' -Source 'Get-NetTCPConnection' -RequiresCommand Get-NetTCPConnection -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, @{Name='CreationTime';Expression={ConvertTo-ArtifactHogUtcTimestamp $_.CreationTime}} }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\UDP Endpoints.csv' -Source 'Get-NetUDPEndpoint' -RequiresCommand Get-NetUDPEndpoint -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess, @{Name='CreationTime';Expression={ConvertTo-ArtifactHogUtcTimestamp $_.CreationTime}} }
    }))
    $channels = @('Security', 'System', 'Microsoft-Windows-Windows Defender/Operational',
        'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational', 'Application',
        'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-WMI-Activity/Operational',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
        'Microsoft-Windows-WinRM/Operational', 'Microsoft-Windows-CodeIntegrity/Operational',
        'Microsoft-Windows-Bits-Client/Operational', 'Microsoft-Windows-SMBServer/Operational',
        'Microsoft-Windows-SMBClient/Connectivity', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
        'Microsoft-Windows-AppLocker/EXE and DLL', 'Microsoft-Windows-AppLocker/MSI and Script', 'Windows PowerShell',
        'Microsoft-Windows-Ntfs/Operational','Microsoft-Windows-GroupPolicy/Operational','Microsoft-Windows-User Profile Service/Operational')
    $priority = @('Security','System')
    if ('sessions' -in $selectedGroups) {$priority += @('Microsoft-Windows-TerminalServices-LocalSessionManager/Operational','Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational','Microsoft-Windows-WinRM/Operational')}
    if ('execution' -in $selectedGroups) {$priority += @('Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational')}
    if ('web' -in $selectedGroups) {$priority += @('Application','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational')}
    $priority = @($priority | Select-Object -Unique)
    $channels = @($priority + @($channels | Where-Object {$_ -notin $priority}))
    $eventSkip = if ($NoEventLogs) { 'Disabled by operator' } else { '' }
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
        if (-not $skip -and $Policy.Profile -eq 'Quick' -and $channel -notin $channels[0..([Math]::Max(4,$priority.Count-1))]) { $skip='Quick profile: additional channel excluded' }
        if (-not $skip -and -not $listError -and $channel -notin $channelList) { $skip = 'Channel not installed' }
        $name = $channel.Replace('/', '_') + '.evtx'
        $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath (Join-Path 'Event Viewer' $name) -Source $channel -SkipReason $skip -RequiresCommand 'wevtutil.exe' -Action {
            param($dest)
            if ($listError) { throw "Cannot enumerate channels: $listError" }
            # Export the channel through the Windows event-log service.
            $windowMs=[long]$Policy.Hours*3600000
            $query="*[System[TimeCreated[timediff(@SystemTime) <= $windowMs]]]"
            & wevtutil.exe epl $channel $dest '/ow:false' "/q:$query"
            if ($LASTEXITCODE -ne 0) { throw "wevtutil epl exit code: $LASTEXITCODE" }
            if (-not (Test-Path -LiteralPath $dest -PathType Leaf)) { throw 'EVTX export did not create an output file.' }
        }))
    }

    # Per-channel log retention metadata, not proof of continuous coverage.
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Event Log Coverage.csv' -Source 'Selected event log configuration' -RequiresCommand Get-WinEvent -SkipReason $eventSkip -Action {
        param($dest)
        $rows=[Collections.Generic.List[object]]::new();$incomplete=$false
        foreach ($channel in $channels) {
            if (Get-ArtifactHogStopReason $Policy) {$incomplete=$true;break}
            try {
                if (-not $listError -and $channel -notin $channelList) {
                    $rows.Add([pscustomobject]@{LogName=$channel;Availability='NotInstalled';IsEnabled=$null;RecordCount=$null;OldestRecordNumber=$null;FileSize=$null;MaximumSizeInBytes=$null;LogMode=$null;LastWriteUtc=$null})
                    continue
                }
                $entry=Get-WinEvent -ListLog $channel -Force -ErrorAction Stop
                $rows.Add([pscustomobject]@{LogName=$channel;Availability='Present';IsEnabled=$entry.IsEnabled;RecordCount=$entry.RecordCount;OldestRecordNumber=$entry.OldestRecordNumber;FileSize=$entry.FileSize;MaximumSizeInBytes=$entry.MaximumSizeInBytes;LogMode=[string]$entry.LogMode;LastWriteUtc=(ConvertTo-ArtifactHogUtcTimestamp $entry.LastWriteTime)})
            } catch {
                $incomplete=$true
                $rows.Add([pscustomobject]@{LogName=$channel;Availability='UnavailableOrDenied';IsEnabled=$null;RecordCount=$null;OldestRecordNumber=$null;FileSize=$null;MaximumSizeInBytes=$null;LogMode=$null;LastWriteUtc=$null})
            }
        }
        if ($rows.Count) {$rows | Export-Csv -LiteralPath $dest -NoTypeInformation -Encoding UTF8 -ErrorAction Stop}
        if ($incomplete) {throw 'One or more channel configurations were unavailable or interrupted'}
    }))

    # Additional bounded metadata only; no LNK resolution, task XML or JumpList content.
    $inventorySources=@(
        @{Name='Machine Startup Inventory';Path=(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup');Filter='*';User=$false},
        @{Name='Task File Inventory';Path=(Join-Path $env:SystemRoot 'System32\Tasks');Filter='*';User=$false}
    )
    if ($env:APPDATA) {
        $recent=Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
        $inventorySources+=@(
            @{Name='Recent Link Inventory';Path=$recent;Filter='*.lnk';User=$true},
            @{Name='Automatic JumpList Inventory';Path=(Join-Path $recent 'AutomaticDestinations');Filter='*.automaticDestinations-ms';User=$true},
            @{Name='Custom JumpList Inventory';Path=(Join-Path $recent 'CustomDestinations');Filter='*.customDestinations-ms';User=$true}
        )
    } else {
        foreach ($name in @('Recent Link Inventory','Automatic JumpList Inventory','Custom JumpList Inventory')) {
            $inventorySources+=@{Name=$name;Path='';Filter='*';User=$true}
        }
    }
    foreach ($item in $inventorySources) {
        $inventorySkip=if ($item.User -and -not $UserArtifactMetadata) {'Explicit current-account user metadata opt-in required'} elseif (-not $item.Path) {'Current-account directory unavailable'} elseif (-not $item.User -and $Policy.Profile -eq 'Quick') {'Quick excludes supplementary metadata'} else {''}
        $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath ('System Information\'+$item.Name+'.csv') -Source 'Fixed shallow metadata; filenames may contain personal data' -SkipReason $inventorySkip -Action {
            param($dest);Save-ArtifactHogFileInventory -Directory $item.Path -Destination $dest -Filter $item.Filter -Policy $Policy
        }))
    }

    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\BAM DAM Inventory.csv' -Source 'Selected BAM/DAM registry value names and types only' -SkipReason $(if (-not $NativeExecutionFiles) {'Explicit native execution opt-in required'}) -Action {
        param($dest)
        $sources=@(
            @{Label='BAMState';Path='HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'},
            @{Label='BAMLegacy';Path='HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings'},
            @{Label='DAMState';Path='HKLM:\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings'},
            @{Label='DAMLegacy';Path='HKLM:\SYSTEM\CurrentControlSet\Services\dam\UserSettings'}
        )
        Save-ArtifactHogRegistryNameInventory -Sources $sources -Destination $dest -Policy $Policy
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\UserAssist Inventory.csv' -Source 'Current-account UserAssist value names and types only' -SkipReason $(if (-not $UserArtifactMetadata) {'Explicit current-account user metadata opt-in required'}) -Action {
        param($dest)
        Save-ArtifactHogRegistryNameInventory -Sources @(@{Label='UserAssist';Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'}) -Destination $dest -Policy $Policy -CountSubkey
    }))

    $pfCoverage='Native Windows/Prefetch-coverage'
    if ($PrefetchFiles -and -not (Get-ArtifactHogStopReason $Policy)) {
        try {
            $pf=Get-ArtifactHogPrefetchCandidates (Join-Path $env:SystemRoot 'Prefetch')
            foreach ($item in $pf.Files) {
                $current=$item.FullName
                $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath (Join-Path 'Native Windows\Prefetch' $item.Name) -Source 'Selected regular Prefetch file; live copy' -Action {
                    param($dest);Copy-ArtifactHogBoundedFile -Source $current -Destination $dest -Policy $Policy
                }))
            }
            $now=Get-ArtifactHogUtc
            $results.Add([pscustomobject][ordered]@{Artifact=$pfCoverage;Source='Prefetch';Status=if ($pf.Limited) {'Partial'} else {'NoData'};StartedUtc=$now;EndedUtc=$now;Bytes=$null;Detail=('Candidate coverage: {0} selected; at most 1024 enumerated, 64 copied' -f $pf.Files.Count)})
        } catch {
            $now=Get-ArtifactHogUtc
            $results.Add([pscustomobject][ordered]@{Artifact=$pfCoverage;Source='Prefetch';Status='Unavailable';StartedUtc=$now;EndedUtc=$now;Bytes=$null;Detail='Prefetch enumeration unavailable or denied'})
        }
    } else {
        $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath $pfCoverage -Source 'Prefetch' -SkipReason 'Explicit Prefetch files opt-in required' -Action {}))
    }
    # Explicit, bounded native execution artifact acquisition. Never collect the
    # full SYSTEM hive, SAM, SECURITY, credentials, or create a live shadow copy.
    $nativeSkip=if ($NativeExecutionFiles) {''} else {'Explicit native execution files opt-in required'}
    foreach ($native in @(
        @{Name='Native Windows\Amcache.hve';Path=(Join-Path $env:SystemRoot 'AppCompat\Programs\Amcache.hve')},
        @{Name='Native Windows\SRUDB.dat';Path=(Join-Path $env:SystemRoot 'System32\sru\SRUDB.dat')}
    )) {
        $current=$native.Path
        $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath $native.Name -Source 'Allowlisted regular native file; live copy may be locked or dirty' -SkipReason $nativeSkip -Action {
            param($dest);Copy-ArtifactHogBoundedFile -Source $current -Destination $dest -Policy $Policy -Limit 512MB
        }))
    }
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'Native Windows\Shimcache.bin' -Source 'HKLM SYSTEM CurrentControlSet AppCompatCache selected binary value only' -SkipReason $nativeSkip -Action {
        param($dest)
        $key='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache'
        $value=(Get-ItemProperty -LiteralPath $key -Name AppCompatCache -ErrorAction Stop).AppCompatCache
        if ($value -isnot [byte[]] -or $value.Length -le 0 -or $value.Length -gt [Math]::Min(32MB,[Math]::Min($Policy.MaxArtifact,($Policy.MaxTotal-$Policy.Bytes)))) {throw 'AppCompatCache value absent or exceeds policy'}
        if (Get-ArtifactHogStopReason $Policy) {throw 'Collection stopped'}
        $out=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {$out.Write($value,0,$value.Length)} finally {$out.Dispose()}
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Execution Availability.csv' -Source 'Amcache/SYSTEM/SRUM file metadata only' -SkipReason $(if ('execution' -notin $selectedGroups) {'Incident execution group not selected'}) -Action {
        param($dest); Save-ArtifactHogExecutionAvailability -Destination $dest
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Temp Inventory.csv' -Source 'Windows Temp shallow metadata' -SkipReason $(if ('filesystem' -notin $selectedGroups) {'Incident filesystem group not selected'}) -Action {
        param($dest); Save-ArtifactHogFileInventory -Directory (Join-Path $env:SystemRoot 'Temp') -Destination $dest -Policy $Policy
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\IIS Log Inventory.csv' -Source 'Default IIS log directory metadata (no HTTP content)' -SkipReason $(if ('web' -notin $selectedGroups) {'Incident web group not selected'}) -Action {
        param($dest); Save-ArtifactHogFileInventory -Directory (Join-Path $env:SystemDrive 'inetpub\logs\LogFiles') -Destination $dest -Policy $Policy
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\DNS Cache.csv' -Source 'Get-DnsClientCache' -RequiresCommand Get-DnsClientCache -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-DnsClientCache | Select-Object Entry, Name, Type, Status, Section, TimeToLive, DataLength, Data }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Routes.csv' -Source 'Get-NetRoute' -RequiresCommand Get-NetRoute -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-NetRoute | Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric, Protocol }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Neighbours.csv' -Source 'Get-NetNeighbor' -RequiresCommand Get-NetNeighbor -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-NetNeighbor | Select-Object InterfaceIndex, IPAddress, LinkLayerAddress, State }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\SMB Sessions.csv' -Source 'Get-SmbSession' -RequiresCommand Get-SmbSession -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-SmbSession | Select-Object SessionId, ClientComputerName, ClientUserName, NumOpens, Dialect, SecondsExists, SecondsIdle }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Firewall Address Filters.csv' -Source 'Get-NetFirewallAddressFilter' -RequiresCommand Get-NetFirewallAddressFilter -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-NetFirewallAddressFilter | Select-Object InstanceID, @{Name='LocalAddress';Expression={$_.LocalAddress -join ';'}}, @{Name='RemoteAddress';Expression={$_.RemoteAddress -join ';'}} }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Firewall Port Filters.csv' -Source 'Get-NetFirewallPortFilter' -RequiresCommand Get-NetFirewallPortFilter -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-NetFirewallPortFilter | Select-Object InstanceID, Protocol, @{Name='LocalPort';Expression={$_.LocalPort -join ';'}}, @{Name='RemotePort';Expression={$_.RemotePort -join ';'}} }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Startup Entries.csv' -Source 'Win32_StartupCommand metadata' -RequiresCommand Get-CimInstance -Action {
        param($dest)
        $fields=@('Name','Location','User')
        if ($CommandLines) { $fields += 'Command' }
        Save-ArtifactHogCsv $dest { Get-CimInstance Win32_StartupCommand | Select-Object -Property $fields }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\WMI Event Filters.csv' -Source 'root/subscription __EventFilter metadata' -RequiresCommand Get-CimInstance -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Select-Object Name, EventNamespace, QueryLanguage }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\WMI Event Bindings.csv' -Source 'root/subscription __FilterToConsumerBinding metadata' -RequiresCommand Get-CimInstance -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Select-Object Filter, Consumer }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Drivers.csv' -Source 'Win32_SystemDriver metadata' -RequiresCommand Get-CimInstance -Action {
        param($dest); Save-ArtifactHogCsv $dest { Get-CimInstance Win32_SystemDriver | Select-Object Name, State, StartMode, ServiceType, PathName }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Prefetch Inventory.csv' -Source 'Prefetch file metadata only' -SkipReason $(if ($Policy.Profile -eq 'Quick' -and 'execution' -notin $selectedGroups) { 'Quick profile: file inventory excluded' } else { '' }) -Action {
        param($dest)
        $prefetch=Join-Path $env:SystemRoot 'Prefetch'
        if (-not (Test-Path -LiteralPath $prefetch -PathType Container)) { throw 'Prefetch directory unavailable' }
        Save-ArtifactHogFileInventory -Directory $prefetch -Destination $dest -Filter '*.pf' -Policy $Policy
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\ComputerInfo.txt' -Source 'Get-ComputerInfo' -RequiresCommand Get-ComputerInfo -Action {
        param($dest)
        Get-ComputerInfo | Format-List * | Out-File -LiteralPath $dest -Encoding UTF8 -Width 4096
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\IPAddresses.csv' -Source 'Get-NetIPAddress' -RequiresCommand Get-NetIPAddress -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-NetIPAddress | Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, IPAddress, PrefixLength, AddressState, PrefixOrigin, SuffixOrigin }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Network Configuration.txt' -Source 'Get-NetIPConfiguration' -RequiresCommand Get-NetIPConfiguration -Action {
        param($dest)
        Get-NetIPConfiguration -Detailed | Format-List * | Out-File -LiteralPath $dest -Encoding UTF8 -Width 4096
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Firewall Rules.csv' -Source 'Get-NetFirewallRule' -RequiresCommand Get-NetFirewallRule -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-NetFirewallRule | Select-Object Name, DisplayName, Enabled, Profile, Direction, Action, PolicyStoreSource, PolicyStoreSourceType }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Services.csv' -Source 'Win32_Service' -RequiresCommand Get-CimInstance -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, ProcessId, PathName, StartName }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Network Shares.csv' -Source 'HKCU Explorer MountPoints2' -Action {
        param($dest)
        $mounts = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2'
        if (Test-Path -LiteralPath $mounts) {
            Save-ArtifactHogCsv $dest { Get-ChildItem -LiteralPath $mounts | Select-Object Name, PSChildName }
        }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\SMB Shares.csv' -Source 'Get-SmbShare' -RequiresCommand Get-SmbShare -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-SmbShare | Select-Object Name, Path, Description, ScopeName, ShareState, Special }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Installed Programs.csv' -Source 'Uninstall registry' -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-ArtifactHogInstalledSoftware }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Recently Installed Software.csv' -Source 'Application / MsiInstaller 1033 (profile window)' -SkipReason $(if ($NoEventLogs) { 'Disabled by operator' } else { '' }) -RequiresCommand Get-WinEvent -Action {
        param($dest)
        Save-ArtifactHogCsv $dest {
            try {
                Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='MsiInstaller'; Id=1033; StartTime=(Get-Date).AddHours(-$Policy.Hours) } -ErrorAction Stop |
                    Select-Object @{Name='TimeCreatedUtc'; Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}}, Id, RecordId, ProviderName, Message
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            }
        }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Scheduled Tasks.json' -Source 'Get-ScheduledTask' -RequiresCommand Get-ScheduledTask -Action {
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
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Local Users.csv' -Source 'Get-LocalUser' -RequiresCommand Get-LocalUser -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-LocalUser | Select-Object Name, Enabled, SID, Description, LastLogon, PasswordLastSet }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Administrator Users.csv' -Source 'Built-in Administrators SID S-1-5-32-544' -RequiresCommand Get-LocalGroupMember -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]'S-1-5-32-544') | Select-Object Name, SID, ObjectClass, PrincipalSource }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'System Information\Open Sessions.txt' -Source 'qwinsta' -RequiresCommand 'qwinsta.exe' -Action {
        param($dest)
        & qwinsta.exe /server:localhost | Out-File -LiteralPath $dest -Encoding UTF8 -Width 4096
        if ($LASTEXITCODE -ne 0) { throw "qwinsta exit code: $LASTEXITCODE" }
    }))
    $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'Connected Devices\ConnectedDevices.csv' -Source 'Get-PnpDevice' -RequiresCommand Get-PnpDevice -Action {
        param($dest)
        Save-ArtifactHogCsv $dest { Get-PnpDevice | Select-Object Status, Class, FriendlyName, InstanceId, Problem }
    }))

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
        $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath (Join-Path "Browsers\$browser" 'History') -Source $source -SkipReason $sourceSkip -Action {
            param($dest)
            if (Test-Path -LiteralPath $source -PathType Leaf) { Copy-ArtifactHogBoundedFile -Source $source -Destination $dest -Policy $Policy -Limit 512MB }
        }))
    }
    $firefoxRoot = if ($env:APPDATA) { Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles' }
    if ($BrowserHistory -and $firefoxRoot) {
        try {
            $profiles = if (Test-Path -LiteralPath $firefoxRoot -PathType Container) {
                Assert-ArtifactHogRegularAncestry $firefoxRoot
                @([IO.Directory]::EnumerateDirectories($firefoxRoot) | Select-Object -First 65 | ForEach-Object {Get-Item -LiteralPath $_ -Force -ErrorAction Stop})
            } else { @() }
            if (@($profiles).Count -gt 64) {throw 'Firefox profile enumeration exceeds policy (64 profiles)'}
            if (@($profiles).Count -eq 0) {
                $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'Browsers\Firefox\profiles.txt' -Source $firefoxRoot -Action {}))
            }
            foreach ($profile in $profiles) {
                $source = Join-Path $profile.FullName 'places.sqlite'
                $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath (Join-Path "Browsers\Firefox\$($profile.Name)" 'places.sqlite') -Source $source -Action {
                    param($dest)
                    if (Test-Path -LiteralPath $source -PathType Leaf) { Copy-ArtifactHogBoundedFile -Source $source -Destination $dest -Policy $Policy -Limit 512MB }
                }))
            }
        } catch {
            $profileError = $_.Exception.Message
            $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'Browsers\Firefox\profiles.txt' -Source $firefoxRoot -Action { throw $profileError }))
        }
    } else {
        $sourceSkip = if ($browserSkip) { $browserSkip } else { 'Current-account profile location unavailable' }
        $results.Add((Invoke-ArtifactHogArtifact -Root $root -Policy $Policy -RelativePath 'Browsers\Firefox\profiles.txt' -Source $firefoxRoot -SkipReason $sourceSkip -Action {}))
    }

    $stop = Get-ArtifactHogStopReason -Policy $Policy
    if ($stop) {
        $now=Get-ArtifactHogUtc
        $results.Add([pscustomobject][ordered]@{Artifact='acquisition-control';Source='policy';Status='Partial';StartedUtc=$now;EndedUtc=$now;Bytes=$null;Detail=$stop})
    }
    $results | Export-Csv -LiteralPath (Join-Path $root 'acquisition-status.csv') -NoTypeInformation -Encoding UTF8
    $summaryOutcomes=[ordered]@{}
    foreach ($group in ($results | Group-Object Status)) {$summaryOutcomes[$group.Name]=$group.Count}
    Save-ArtifactHogJson -Destination (Join-Path $root 'collection-summary.json') -Data ([ordered]@{
        schema='artifacthog.collection_summary/1';platform='Windows'
        outcomes=$summaryOutcomes
        review_required=@($results | Where-Object Status -ne 'Collected' | Select-Object @{Name='artifact';Expression={$_.Artifact}},@{Name='status';Expression={$_.Status}})
        notice='Live acquisition outcomes only; missing, skipped or empty sources do not establish absence of activity.'
        status_file='acquisition-status.csv';catalog='artifact-catalog.json'
    })
    $failures = @($results | Where-Object { $_.Status -in @('Failed','Partial') }).Count
    $architecture = if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }
    $runStatus = if ($failures -gt 0) { 'Partial' } else { 'CompletedWithRecordedOutcomes' }
    $metadata = [ordered]@{
        Version = '2.9.0-rc.1'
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
        Profile = $Policy.Profile
        IncidentProfile = $Incident
        ArtifactGroups = $selectedGroups
        CommandLinesEnabled = [bool]$CommandLines
        PrefetchFilesEnabled = [bool]$PrefetchFiles
        NativeExecutionFilesEnabled = [bool]$NativeExecutionFiles
        UserArtifactMetadataEnabled = [bool]$UserArtifactMetadata
        CollectionCancelled = [bool]$stop
        Limits = @{MaxArtifactBytes=$Policy.MaxArtifact; MaxTotalBytes=$Policy.MaxTotal; CollectionDurationSeconds=$Policy.Duration; EventLogHours=$Policy.Hours; SoftByteTargets=$true}
        OutputBytes = $Policy.Bytes
    }
    Save-ArtifactHogJson -Destination (Join-Path $root 'acquisition.json') -Data $metadata
    Write-ArtifactHogLog -Root $root -Message ('[INFO] Collection ended. Failed collectors: {0}. Sealing evidence.' -f $failures)
    # Never modify files in the evidence directory after hashing.
    $records = @(Get-ArtifactHogManifest -Root $root)
    $catalogRow = New-ArtifactHogCatalog -Root $root -Records $records -Outcomes @($results.ToArray())
    @($records + $catalogRow) | Sort-Object Path | Export-Csv -LiteralPath (Join-Path $root 'manifest.sha256.csv') -NoTypeInformation -Encoding UTF8
    if (-not $NoArchive) {
        $archive = New-ArtifactHogArchive -Root $root
        Write-Host "Verified archive: $archive"
        Write-Host "Archive SHA-256: $archive.sha256"
    }
    Write-Host "Individual artifact catalog: $(Join-Path $root 'artifact-catalog.json')"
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
        $policy = New-ArtifactHogPolicy -Profile $Profile -Total $MaxTotalMiB -Artifact $MaxArtifactMiB -Duration $MaxDurationSeconds -Hours $EventLogHours -CancelFile $CancelFile
        exit (Invoke-ArtifactHogCollection -ParentPath $OutputPath -Identifier $CaseId -NoArchive:$SkipArchive -NoEventLogs:$SkipEventLogs -BrowserHistory:$IncludeBrowserHistory -CommandLines:$IncludeCommandLines -PrefetchFiles:$IncludePrefetchFiles -NativeExecutionFiles:$IncludeNativeExecutionFiles -UserArtifactMetadata:$IncludeUserArtifactMetadata -Incident $IncidentProfile -Groups $ArtifactGroups -Policy $policy)
    } catch {
        Write-Error -ErrorRecord $_ -ErrorAction Continue
        Write-Warning 'ArtifactHog did not complete successfully. Any evidence directory or partial archive has been retained.'
        exit 1
    }
}
