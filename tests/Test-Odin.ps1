#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'Odin.ps1'
$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ($parseErrors | Out-String) }
. $scriptPath

function Assert-OdinTest {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Seal-OdinTestDirectory {
    param([string]$Directory)
    Get-OdinManifest -Root $Directory | Export-Csv -LiteralPath (Join-Path $Directory 'manifest.sha256.csv') -NoTypeInformation -Encoding UTF8
}

# Synthetic files only: this suite never runs the live endpoint collectors.
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('odin-tests-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($testRoot)
try {
    $one = New-OdinRunDirectory -ParentPath $testRoot -ComputerName 'TEST'
    $two = New-OdinRunDirectory -ParentPath $testRoot -ComputerName 'TEST'
    Assert-OdinTest ($one -ne $two) 'Run directories must be unique.'

    $good = Invoke-OdinArtifact -Root $one -RelativePath 'Synthetic\ok.txt' -Source 'fixture' -Action { param($p) Set-Content -LiteralPath $p -Value 'test evidence' -Encoding UTF8 }
    Assert-OdinTest ($good.Status -eq 'Collected' -and $good.Bytes -gt 0) 'Successful collection must record bytes.'
    $empty = Invoke-OdinArtifact -Root $one -RelativePath 'Synthetic\empty.txt' -Action {}
    Assert-OdinTest ($empty.Status -eq 'NoData') 'Empty result must be explicit.'
    $skipped = Invoke-OdinArtifact -Root $one -RelativePath 'Synthetic\skipped.txt' -SkipReason 'test skip' -Action { throw 'must not run' }
    Assert-OdinTest ($skipped.Status -eq 'Skipped') 'Disabled collector must be skipped.'
    $missing = Invoke-OdinArtifact -Root $one -RelativePath 'Synthetic\missing.txt' -RequiresCommand 'ODIN-Command-Does-Not-Exist' -Action { throw 'must not run' }
    Assert-OdinTest ($missing.Status -eq 'Unavailable') 'Missing command must be recorded.'
    $failed = Invoke-OdinArtifact -Root $one -RelativePath 'Synthetic\partial.txt' -Action {
        param($p)
        Set-Content -LiteralPath $p -Value 'partial'
        throw 'synthetic acquisition failure'
    }
    Assert-OdinTest ($failed.Status -eq 'Failed' -and $failed.Detail -match 'synthetic acquisition failure') 'Collection failure must retain the error.'
    Assert-OdinTest (Test-Path -LiteralPath (Join-Path $one 'Synthetic\partial.txt')) 'Partial evidence must not be deleted.'
    $refused = Invoke-OdinArtifact -Root $one -RelativePath 'Synthetic\ok.txt' -Action { throw 'must not run' }
    Assert-OdinTest ($refused.Status -eq 'Failed' -and $refused.Detail -match 'Refusing to overwrite') 'Artifact overwrite must be refused.'

    $hiddenPath = Join-Path $one 'Synthetic\hidden.txt'
    Set-Content -LiteralPath $hiddenPath -Value 'hidden fixture'
    (Get-Item -LiteralPath $hiddenPath).Attributes = [IO.FileAttributes]::Hidden
    Seal-OdinTestDirectory $one
    $manifest = @(Import-Csv -LiteralPath (Join-Path $one 'manifest.sha256.csv'))
    Assert-OdinTest ($manifest.Path -contains 'Synthetic/hidden.txt') 'Hidden file must be hashed.'
    Assert-OdinTest ($manifest.Path -notcontains 'manifest.sha256.csv') 'Manifest must not hash itself.'
    $archive = New-OdinArchive -Root $one
    Assert-OdinTest (Test-Path -LiteralPath $one -PathType Container) 'Original evidence must remain after compression.'
    Assert-OdinTest (Test-OdinArchive -Root $one -Archive $archive) 'Archive must match the sealed manifest.'
    $sidecar = (Get-Content -LiteralPath "$archive.sha256" -Raw).Trim()
    Assert-OdinTest ($sidecar.Split(' ')[0] -eq (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash) 'Archive sidecar must match the ZIP.'
    $duplicateRejected = $false
    try { New-OdinArchive -Root $one | Out-Null } catch { $duplicateRejected = $true }
    Assert-OdinTest $duplicateRejected 'Existing archive must not be overwritten.'

    Set-Content -LiteralPath (Join-Path $two 'fixture.txt') -Value 'original'
    Seal-OdinTestDirectory $two
    Add-Content -LiteralPath (Join-Path $two 'fixture.txt') -Value 'modified'
    $tamperRejected = $false
    try { New-OdinArchive -Root $two | Out-Null } catch { $tamperRejected = $true }
    Assert-OdinTest $tamperRejected 'Changes after sealing must prevent archive publication.'
    Assert-OdinTest (-not (Test-Path -LiteralPath "$two.zip")) 'Unverified archive must not use the final filename.'
    Assert-OdinTest (Test-Path -LiteralPath (Join-Path $two 'fixture.txt')) 'Evidence must survive archive failure.'
    Write-Host 'All ODIN synthetic checks passed.'
} finally {
    # Only the test-owned GUID directory is deleted.
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
