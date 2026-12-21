#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'ArtifactHog.ps1'
$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ($parseErrors | Out-String) }
. $scriptPath

function Assert-ArtifactHogTest {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Seal-ArtifactHogTestDirectory {
    param([string]$Directory)
    Get-ArtifactHogManifest -Root $Directory | Export-Csv -LiteralPath (Join-Path $Directory 'manifest.sha256.csv') -NoTypeInformation -Encoding UTF8
}

# Synthetic files only: this suite never runs the live endpoint collectors.
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('artifacthog-tests-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($testRoot)
try {
    $one = New-ArtifactHogRunDirectory -ParentPath $testRoot -ComputerName 'TEST'
    $two = New-ArtifactHogRunDirectory -ParentPath $testRoot -ComputerName 'TEST'
    Assert-ArtifactHogTest ($one -ne $two) 'Run directories must be unique.'

    $good = Invoke-ArtifactHogArtifact -Root $one -RelativePath 'Synthetic\ok.txt' -Source 'fixture' -Action { param($p) Set-Content -LiteralPath $p -Value 'test evidence' -Encoding UTF8 }
    Assert-ArtifactHogTest ($good.Status -eq 'Collected' -and $good.Bytes -gt 0) 'Successful collection must record bytes.'
    $empty = Invoke-ArtifactHogArtifact -Root $one -RelativePath 'Synthetic\empty.txt' -Action {}
    Assert-ArtifactHogTest ($empty.Status -eq 'NoData') 'Empty result must be explicit.'
    $skipped = Invoke-ArtifactHogArtifact -Root $one -RelativePath 'Synthetic\skipped.txt' -SkipReason 'test skip' -Action { throw 'must not run' }
    Assert-ArtifactHogTest ($skipped.Status -eq 'Skipped') 'Disabled collector must be skipped.'
    $missing = Invoke-ArtifactHogArtifact -Root $one -RelativePath 'Synthetic\missing.txt' -RequiresCommand 'ArtifactHog-Command-Does-Not-Exist' -Action { throw 'must not run' }
    Assert-ArtifactHogTest ($missing.Status -eq 'Unavailable') 'Missing command must be recorded.'
    $failed = Invoke-ArtifactHogArtifact -Root $one -RelativePath 'Synthetic\partial.txt' -Action {
        param($p)
        Set-Content -LiteralPath $p -Value 'partial'
        throw 'synthetic acquisition failure'
    }
    Assert-ArtifactHogTest ($failed.Status -eq 'Failed' -and $failed.Detail -match 'synthetic acquisition failure') 'Collection failure must retain the error.'
    Assert-ArtifactHogTest (Test-Path -LiteralPath (Join-Path $one 'Synthetic\partial.txt')) 'Partial evidence must not be deleted.'
    $refused = Invoke-ArtifactHogArtifact -Root $one -RelativePath 'Synthetic\ok.txt' -Action { throw 'must not run' }
    Assert-ArtifactHogTest ($refused.Status -eq 'Failed' -and $refused.Detail -match 'Refusing to overwrite') 'Artifact overwrite must be refused.'

    $hiddenPath = Join-Path $one 'Synthetic\hidden.txt'
    Set-Content -LiteralPath $hiddenPath -Value 'hidden fixture'
    (Get-Item -LiteralPath $hiddenPath).Attributes = [IO.FileAttributes]::Hidden
    $catalogRows = @(Get-ArtifactHogManifest -Root $one)
    $catalogRecord = New-ArtifactHogCatalog -Root $one -Records $catalogRows -Outcomes @($good)
    $catalog = Get-Content -LiteralPath (Join-Path $one 'artifact-catalog.json') -Raw | ConvertFrom-Json
    $catalogEntry = @($catalog.artifacts | Where-Object path -eq 'Synthetic/ok.txt')[0]
    Assert-ArtifactHogTest ($catalog.schema -eq 'artifacthog.artifact_catalog/1' -and $catalogEntry.status -eq 'Collected' -and $catalogEntry.review_required) 'Catalog must record outcome and review requirement.'
    Assert-ArtifactHogTest ($catalogEntry.sha256 -eq (Get-FileHash -LiteralPath (Join-Path $one 'Synthetic/ok.txt') -Algorithm SHA256).Hash) 'Catalog hash must match source.'
    Assert-ArtifactHogTest ($catalogRecord.Path -eq 'artifact-catalog.json') 'Catalog row must be manifest-ready.'
    Seal-ArtifactHogTestDirectory $one
    $manifest = @(Import-Csv -LiteralPath (Join-Path $one 'manifest.sha256.csv'))
    Assert-ArtifactHogTest ($manifest.Path -contains 'Synthetic/hidden.txt') 'Hidden file must be hashed.'
    Assert-ArtifactHogTest ($manifest.Path -notcontains 'manifest.sha256.csv') 'Manifest must not hash itself.'
    $archive = New-ArtifactHogArchive -Root $one
    Assert-ArtifactHogTest (Test-Path -LiteralPath $one -PathType Container) 'Original evidence must remain after compression.'
    Assert-ArtifactHogTest (Test-ArtifactHogArchive -Root $one -Archive $archive) 'Archive must match the sealed manifest.'
    $sidecar = (Get-Content -LiteralPath "$archive.sha256" -Raw).Trim()
    Assert-ArtifactHogTest ($sidecar.Split(' ')[0] -eq (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash) 'Archive sidecar must match the ZIP.'
    $duplicateRejected = $false
    try { New-ArtifactHogArchive -Root $one | Out-Null } catch { $duplicateRejected = $true }
    Assert-ArtifactHogTest $duplicateRejected 'Existing archive must not be overwritten.'

    Set-Content -LiteralPath (Join-Path $two 'fixture.txt') -Value 'original'
    Seal-ArtifactHogTestDirectory $two
    Add-Content -LiteralPath (Join-Path $two 'fixture.txt') -Value 'modified'
    $tamperRejected = $false
    try { New-ArtifactHogArchive -Root $two | Out-Null } catch { $tamperRejected = $true }
    Assert-ArtifactHogTest $tamperRejected 'Changes after sealing must prevent archive publication.'
    Assert-ArtifactHogTest (-not (Test-Path -LiteralPath "$two.zip")) 'Unverified archive must not use the final filename.'
    Assert-ArtifactHogTest (Test-Path -LiteralPath (Join-Path $two 'fixture.txt')) 'Evidence must survive archive failure.'

    # A junction must be rejected before traversal (no external or live data).
    $outside = Join-Path $testRoot 'junction-target'
    [void][IO.Directory]::CreateDirectory($outside)
    $outsideFile = Join-Path $outside 'outside.txt'
    Set-Content -LiteralPath $outsideFile -Value 'synthetic outside evidence root'
    $junction = Join-Path $two 'outside-junction'
    [void](New-Item -ItemType Junction -Path $junction -Target $outside -ErrorAction Stop)
    try {
        $junctionRejected = $false
        try { Get-ArtifactHogManifest -Root $two | Out-Null } catch { $junctionRejected = $_.Exception.Message -match 'nonregular evidence entry' }
        Assert-ArtifactHogTest $junctionRejected 'Junctions within evidence must be refused without traversal.'
        $rootRejected = $false
        try { Get-ArtifactHogManifest -Root $junction | Out-Null } catch { $rootRejected = $_.Exception.Message -match 'reparse point' }
        Assert-ArtifactHogTest $rootRejected 'Junction evidence root must be refused.'
    } finally {
        # Delete only the test-owned junction, never its target.
        [IO.Directory]::Delete($junction)
    }
    Assert-ArtifactHogTest (Test-Path -LiteralPath $outsideFile -PathType Leaf) 'Junction target must remain untouched.'
    $inventory=Join-Path $testRoot 'fixture-inventory.csv'
    Save-ArtifactHogFileInventory -Directory (Join-Path $one 'Synthetic') -Destination $inventory
    $rows=@(Import-Csv -LiteralPath $inventory)
    Assert-ArtifactHogTest ($rows.Count -gt 0 -and $rows[0].CreationUtc -and $rows[0].LastAccessUtc) 'Directory metadata must include distinct creation and access timestamps.'
    $utc=[DateTime]::SpecifyKind([DateTime]::new(2026,1,1,10,0,0),[DateTimeKind]::Utc)
    Assert-ArtifactHogTest ((ConvertTo-ArtifactHogUtcTimestamp $utc) -eq '2026-01-01T10:00:00.0000000Z') 'UTC export must be invariant.'
    $offset=[DateTimeOffset]::new(2026,1,1,12,0,0,[TimeSpan]::FromHours(2))
    Assert-ArtifactHogTest ((ConvertTo-ArtifactHogUtcTimestamp $offset) -eq '2026-01-01T10:00:00.0000000Z') 'Offset export must normalize UTC.'
    Assert-ArtifactHogTest ($null -eq (ConvertTo-ArtifactHogUtcTimestamp 'ambiguous local text')) 'Ambiguous string must not be interpreted.'
    $quickPolicy=New-ArtifactHogPolicy -Profile Quick
    Assert-ArtifactHogTest ($quickPolicy.MaxTotal -eq 64MB -and $quickPolicy.Duration -eq 120) 'Quick defaults incorrect.'
    $stopFlag=Join-Path $testRoot 'stop-operator'
    Set-Content -LiteralPath $stopFlag -Value 'stop'
    $stopPolicy=New-ArtifactHogPolicy -Profile Standard -CancelFile $stopFlag
    $stopped=Invoke-ArtifactHogArtifact -Root $two -RelativePath 'stopped.txt' -Policy $stopPolicy -Action { throw 'must not run' }
    Assert-ArtifactHogTest ($stopped.Status -eq 'Partial' -and -not (Test-Path -LiteralPath (Join-Path $two 'stopped.txt'))) 'Cancel must stop collector.'
    $budget=New-ArtifactHogPolicy -Total 1 -Artifact 1
    $over=Invoke-ArtifactHogArtifact -Root $two -RelativePath 'big.txt' -Policy $budget -Action { param($p) [IO.File]::WriteAllBytes($p,(New-Object byte[] (1MB+1))) }
    Assert-ArtifactHogTest ($over.Status -eq 'Partial' -and $budget.StopReason -and (Test-Path -LiteralPath (Join-Path $two 'big.txt'))) 'Oversized evidence must be retained and stop later collectors.'
    $groups=@(Get-ArtifactHogIncidentGroups -Incident Cryptomining)
    Assert-ArtifactHogTest (('filesystem' -in $groups) -and ('execution' -in $groups)) 'Mining incident groups missing.'
    foreach($incidentPreset in @('Lateral-Movement','Data-Exfiltration','Insider-Threat')) {
        $groups=@(Get-ArtifactHogIncidentGroups -Incident $incidentPreset)
        Assert-ArtifactHogTest (('filesystem' -in $groups) -and ('sessions' -in $groups) -and ('web' -notin $groups)) 'Adaptive incident groups incorrect.'
    }
    $invalid=$false
    try { Get-ArtifactHogIncidentGroups -Incident Custom -Groups @('../escape') | Out-Null } catch { $invalid=$true }
    Assert-ArtifactHogTest $invalid 'Unknown group accepted.'
    $testInventory=Join-Path $testRoot 'metadata-test'
    [void](New-Item -ItemType Directory -Path $testInventory)
    Set-Content -LiteralPath (Join-Path $testInventory 'sample.pf') -Value 'NEVER_READ_CONTENT'
    $inventoryOutput=Join-Path $testRoot 'metadata.csv'
    Save-ArtifactHogFileInventory -Directory $testInventory -Destination $inventoryOutput -Filter '*.pf' -Policy (New-ArtifactHogPolicy)
    Assert-ArtifactHogTest (@(Import-Csv $inventoryOutput).Count -eq 1) 'Expected file metadata.'
    Assert-ArtifactHogTest ((Get-Content -LiteralPath $inventoryOutput -Raw) -notmatch 'NEVER_READ_CONTENT') 'File content was acquired.'
    # Synthetic bounded raw Prefetch copy only; never collect live host files here.
    $pfInput=Join-Path $testInventory 'sample.pf'
    $pfOutput=Join-Path $testRoot 'copied.pf'
    Copy-ArtifactHogBoundedFile -Source $pfInput -Destination $pfOutput -Policy (New-ArtifactHogPolicy)
    Assert-ArtifactHogTest ((Get-FileHash $pfInput).Hash -eq (Get-FileHash $pfOutput).Hash) 'Prefetch copy changed bytes.'
    $refused=$false
    try { Copy-ArtifactHogBoundedFile -Source $pfInput -Destination (Join-Path $testRoot 'oversized.pf') -Policy (New-ArtifactHogPolicy) -Limit 1 } catch {$refused=$true}
    Assert-ArtifactHogTest $refused 'Prefetch byte cap ignored.'
    $candidates=Get-ArtifactHogPrefetchCandidates $testInventory
    Assert-ArtifactHogTest ($candidates.Files.Count -eq 1) 'Synthetic Prefetch selection failed.'
    Write-Host 'All ArtifactHog synthetic checks passed.'
} finally {
    # Only the test-owned GUID directory is deleted.
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
