param(
    [switch]$ScanReachableHistory,
    [string]$RepositoryRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($RepositoryRoot) {
    $repoRoot = [System.IO.Path]::GetFullPath($RepositoryRoot)
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot '.git'))) {
        throw 'RepositoryRoot must identify a Git checkout.'
    }
} else {
    $repoRootText = & git rev-parse --show-toplevel
    if ($LASTEXITCODE -ne 0 -or -not $repoRootText) {
        throw 'Run this script from inside a Git checkout or pass -RepositoryRoot.'
    }
    $repoRoot = [System.IO.Path]::GetFullPath($repoRootText.Trim())
}

# This is a deliberately bounded pattern sweep, not a replacement for a
# maintained secret scanner. Never allowlist synthetic-looking values:
# every value matching a selected pattern must be reported.

# These three historical workflow diffs contain the same synthetic AWS-shaped
# test fixture. Exempt only the exact old line at the exact commit/path; never
# exempt the value globally, in current files, or in any other commit/path.
$knownSyntheticHistoryFixtures = @(
    [pscustomobject]@{
        Commit = 'f5028d6df8fa98cbd79c7a244b153c45d4b95b413df532dc9a06aacf3f91755d'
        Path = '.github/workflows/guardian-policy-tests.yml'
        Line = '          Set-Content -NoNewline (Join-Path $temp "fixture.txt") "AKIA' + (('0' * 16) -join '') + '"'
    },
    [pscustomobject]@{
        Commit = 'cc7a0142a9ff926eb8de0a1c12bf74a86e6e9010454405bae414569e020e1855'
        Path = '.github/workflows/guardian-policy-tests.yml'
        Line = '          Set-Content -NoNewline (Join-Path $temp "fixture.txt") "AKIA' + (('0' * 16) -join '') + '"'
    },
    [pscustomobject]@{
        Commit = '1dac9ed72d10d75940342da8e5da6fb458b57ff74b88986537e2d0398e232cc6'
        Path = '.github/workflows/guardian-policy-tests.yml'
        Line = '          Set-Content -NoNewline (Join-Path $temp "fixture.txt") "AKIA' + (('0' * 16) -join '') + '"'
    },
    [pscustomobject]@{
        Commit = '1cb71cbd9ace2097c4448eab96ee597676b5da68b6a15898b8ee0f9379623764'
        Path = 'tools/Scan-JARVIS-Secrets.ps1'
        Line = '        Line = ''Set-Content -NoNewline (Join-Path $temp "fixture.txt") "AKIA' + (('0' * 16) -join '') + '"'''
    },
    [pscustomobject]@{
        Commit = 'ec8a14e333e5eb68006b013fc3f2e05de4a0b166b854fb334b58c14a72d95e0d'
        Path = 'tools/Scan-JARVIS-Secrets.ps1'
        Line = '        Line = ''Set-Content -NoNewline (Join-Path $temp "fixture.txt") "AKIA' + (('0' * 16) -join '') + '"'''
    }
)

$patterns = @(
    [pscustomobject]@{ Name = 'AWS access key'; Regex = '(AKIA|ASIA)[0-9A-Z]{16}' },
    [pscustomobject]@{ Name = 'GitHub token'; Regex = '(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})' },
    [pscustomobject]@{ Name = 'Private key header'; Regex = '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' },
    [pscustomobject]@{ Name = 'Slack token'; Regex = 'xox[baprs]-[A-Za-z0-9-]{10,}' },
    [pscustomobject]@{ Name = 'Google API key'; Regex = 'AIza[0-9A-Za-z\-_]{35}' },
    [pscustomobject]@{ Name = 'OpenAI-style API key'; Regex = 'sk-[A-Za-z0-9_-]{24,}' }
)

$trackedFiles = @(& git -C $repoRoot ls-files)
if ($LASTEXITCODE -ne 0) {
    throw 'Could not enumerate tracked files.'
}

$findingCount = 0
foreach ($pattern in $patterns) {
    $locations = @()
    foreach ($relativePath in $trackedFiles) {
        $absolutePath = Join-Path $repoRoot $relativePath
        if (-not (Test-Path -LiteralPath $absolutePath -PathType Leaf)) {
            continue
        }
        $bytes = [System.IO.File]::ReadAllBytes($absolutePath)
        if ([Array]::IndexOf($bytes, [byte]0) -ge 0) {
            continue
        }
        $lineNumber = 0
        foreach ($line in [System.IO.File]::ReadLines($absolutePath)) {
            $lineNumber++
            if ([regex]::IsMatch($line, $pattern.Regex)) {
                $locations += "$($relativePath):$lineNumber"
            }
        }
    }

    if ($locations.Count -eq 0) {
        Write-Output "Current tracked files - $($pattern.Name): no matches"
    } else {
        $findingCount += $locations.Count
        Write-Output "Current tracked files - $($pattern.Name): $($locations.Count) match(es); values suppressed"
        $locations | Sort-Object -Unique | ForEach-Object { Write-Output "  $_" }
    }
}

if ($ScanReachableHistory) {
    # Inspect added and removed lines so deleted credentials remain detectable.
    $historyLines = @(& git -C $repoRoot log --all --format='commit %H' --no-ext-diff --unified=0 -p)
    if ($LASTEXITCODE -ne 0) {
        throw 'Git history scan failed.'
    }

    $historyFindings = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $currentPath = ''
    $currentCommit = ''
    foreach ($historyLine in $historyLines) {
        if ($historyLine.StartsWith('commit ')) {
            $currentCommit = $historyLine.Substring('commit '.Length).Trim()
            continue
        }
        if ($historyLine.StartsWith('diff --git a/')) {
            $header = $historyLine.Substring('diff --git '.Length)
            $separator = $header.LastIndexOf(' b/')
            if ($separator -gt 2) {
                $currentPath = $header.Substring(2, $separator - 2)
            } else {
                $currentPath = ''
            }
            continue
        }

        $isAdded = $historyLine.StartsWith('+') -and -not $historyLine.StartsWith('+++')
        $isRemoved = $historyLine.StartsWith('-') -and -not $historyLine.StartsWith('---')
        if ($isAdded -or $isRemoved) {
            $changedText = $historyLine.Substring(1)
            foreach ($pattern in $patterns) {
                if ([regex]::IsMatch($changedText, $pattern.Regex) -and $currentPath) {
                    $isExactHistoricalFixture = $false
                    foreach ($fixture in $knownSyntheticHistoryFixtures) {
                        if (
                            $currentCommit -ceq $fixture.Commit -and
                            $currentPath -ceq $fixture.Path -and
                            $changedText.Trim() -ceq $fixture.Line.Trim()
                        ) {
                            $isExactHistoricalFixture = $true
                            break
                        }
                    }
                    if (-not $isExactHistoricalFixture) {
                        [void]$historyFindings.Add("$($pattern.Name):$currentPath@$currentCommit")
                    }
                }
            }
        }
    }

    if ($historyFindings.Count -eq 0) {
        Write-Output 'Reachable Git history - selected credential patterns: no matching changed lines'
    } else {
        $findingCount += $historyFindings.Count
        Write-Output 'Reachable Git history - pattern names and paths only; values suppressed:'
        $historyFindings | Sort-Object | ForEach-Object { Write-Output "  $_" }
    }
}

if ($findingCount -gt 0) {
    Write-Output 'Review matching files and commits locally without pasting credential values into logs or chat.'
    exit 1
}
Write-Output 'No matches for the selected credential patterns. This is not a complete secret/privacy audit.'
