param(
    [switch]$ScanReachableHistory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRootText = & git rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0 -or -not $repoRootText) {
    throw 'Run this script from inside a Git checkout.'
}
$repoRoot = [System.IO.Path]::GetFullPath($repoRootText.Trim())

# This bounded sweep is not a replacement for a maintained secret scanner.
# One exact synthetic fixture is allowlisted so its historical test commit is
# not reported as a credential. The fixture value is constructed, not stored.
$knownSyntheticValues = @('AKIA' + (('0' * 16) -join ''))

$patterns = @(
    [pscustomobject]@{ Name = 'AWS access key'; Regex = '(AKIA|ASIA)[0-9A-Z]{16}' },
    [pscustomobject]@{ Name = 'GitHub token'; Regex = '(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})' },
    [pscustomobject]@{ Name = 'Private key header'; Regex = '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' },
    [pscustomobject]@{ Name = 'Slack token'; Regex = 'xox[baprs]-[A-Za-z0-9-]{10,}' },
    [pscustomobject]@{ Name = 'Google API key'; Regex = 'AIza[0-9A-Za-z\-_]{35}' },
    [pscustomobject]@{ Name = 'OpenAI-style API key'; Regex = 'sk-[A-Za-z0-9_-]{24,}' }
)

Push-Location $repoRoot
try {
    $trackedFiles = @(& git ls-files)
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
                $lineMatches = [regex]::Matches($line, $pattern.Regex)
                $unexpectedMatches = @(
                    $lineMatches | Where-Object { $knownSyntheticValues -notcontains $_.Value }
                )
                if ($unexpectedMatches.Count -gt 0) {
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
        # Inspect changed lines so the exact synthetic fixture can be excluded
        # without allowlisting an entire file path.
        $historyLines = @(& git log --all --format= --no-ext-diff --unified=0 -p)
        if ($LASTEXITCODE -ne 0) {
            throw 'Git history scan failed.'
        }

        $historyPaths = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::OrdinalIgnoreCase
        )
        $currentPath = ''
        foreach ($historyLine in $historyLines) {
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
                    $lineMatches = [regex]::Matches($changedText, $pattern.Regex)
                    foreach ($match in $lineMatches) {
                        if ($knownSyntheticValues -notcontains $match.Value -and $currentPath) {
                            [void]$historyPaths.Add($currentPath)
                        }
                    }
                }
            }
        }

        if ($historyPaths.Count -eq 0) {
            Write-Output 'Reachable Git history - selected credential patterns: no matching changed lines'
        } else {
            $findingCount += $historyPaths.Count
            Write-Output 'Reachable Git history - selected credential patterns matched these paths; values suppressed:'
            $historyPaths | Sort-Object | ForEach-Object { Write-Output "  $_" }
        }
    }

    if ($findingCount -gt 0) {
        Write-Output 'Review matching files and commits locally without pasting credential values into logs or chat.'
        exit 1
    }
    Write-Output 'No matches for the selected credential patterns. This is not a complete secret/privacy audit.'
} finally {
    Pop-Location
}
