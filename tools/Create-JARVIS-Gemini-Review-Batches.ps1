[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE "Desktop\JARVIS-Gemini-Review-Batches")
)

$ErrorActionPreference = "Stop"

$Repository = "thupra0/JARVIS"
$ChatGptBranch = "chatgpt-work"
$ChatGptCommit = "27e015b0624664badffa0177005280c54ad8d96e3b0e36898aae4c334fe6df19"
$ClaudeBranch = "claude-work"
$ClaudeCommit = "482874f9c61972f0fc76303fa09b6f5419cdc8c0c7f3fe2576d9c51d35316e47"

$Batches = @(
    [pscustomobject]@{
        Name = "01-Project-Governance"
        Description = "Project rules, architecture, decisions, owner review, task tracking, security review and continuity."
        Files = @(
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "PROJECT_RULES.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "ARCHITECTURE.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "DECISIONS.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "OWNER_REVIEW.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "TASK_BOARD.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "SECURITY_REVIEW.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "PROJECT_STATUS.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "SESSION_LOG.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "NEXT_ACTIONS.md" }
        )
    },
    [pscustomobject]@{
        Name = "02-Guardian-and-Windows-Supervision"
        Description = "Guardian policy implementation/tests and the process-supervision design and experimental plan."
        Files = @(
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "guardian/state.py" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "guardian/transitions.py" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "tests/__init__.py"; AllowEmpty = $true },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "tests/test_guardian_transitions.py" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "docs/GUARDIAN_PROCESS_SUPERVISION_CONTRACT.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "docs/WINDOWS_PROCESS_SUPERVISION_SPIKE.md" },
            @{ Branch = $ClaudeBranch; Commit = $ClaudeCommit; Path = "docs/WINDOWS_JOB_OBJECT_TEST_HARNESS_PLAN.md" }
        )
    },
    [pscustomobject]@{
        Name = "03-Browser-IPC-and-Independent-Audit"
        Description = "Browser/ERP boundary, Guardian IPC threat model, audit findings, traceability and Gemini's earlier brief."
        Files = @(
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "docs/BROWSER_AUTOMATION_ERP_WORKFLOW_CONTRACT.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "docs/GUARDIAN_IPC_THREAT_MODEL.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "docs/INDEPENDENT_SECURITY_AUDIT_2026-12-08.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "docs/REQUIREMENTS_TRACEABILITY.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "docs/GEMINI_RED_TEAM_BRIEF_2026-12-08.md" },
            @{ Branch = $ChatGptBranch; Commit = $ChatGptCommit; Path = "README.md" }
        )
    }
)

if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

$RunId = Get-Date -Format "yyyyMMdd-HHmmss-fff"
$RunDirectory = Join-Path $OutputDirectory "run-$RunId"
New-Item -ItemType Directory -Path $RunDirectory -Force | Out-Null

try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # Windows PowerShell 5.1/.NET Framework: require TLS 1.2 rather than retaining legacy protocol flags.
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    foreach ($Batch in $Batches) {
        $BatchDirectory = Join-Path $RunDirectory $Batch.Name
        New-Item -ItemType Directory -Path $BatchDirectory -Force | Out-Null

        $ManifestLines = New-Object System.Collections.Generic.List[string]
        $SourceEvidence = @{}
        $ManifestLines.Add("JARVIS Gemini read-only review batch")
        $ManifestLines.Add("Batch: $($Batch.Name)")
        $ManifestLines.Add("Purpose: $($Batch.Description)")
        $ManifestLines.Add("Repository: https://github.com/$Repository")
        $ManifestLines.Add("ChatGPT source: $ChatGptBranch at $ChatGptCommit")
        $ManifestLines.Add("Claude source: $ClaudeBranch at $ClaudeCommit")
        $ManifestLines.Add("Generated UTC: $([DateTime]::UtcNow.ToString('o'))")
        $ManifestLines.Add("")
        $ManifestLines.Add("Files and SHA-256 checksums:")

        foreach ($File in $Batch.Files) {
            $RelativePath = $File.Path
            $Destination = Join-Path $BatchDirectory ($RelativePath -replace '/', '\')
            $Parent = Split-Path -Parent $Destination
            if (-not (Test-Path -LiteralPath $Parent)) {
                New-Item -ItemType Directory -Path $Parent -Force | Out-Null
            }

            # Encode each path segment independently so spaces, %, # and ? remain path data.
            $EncodedSegments = @($RelativePath.Split('/') | ForEach-Object { [Uri]::EscapeDataString($_) })
            $EncodedPath = [string]::Join('/', $EncodedSegments)
            $RawUrl = "https://raw.githubusercontent.com/$Repository/$($File.Commit)/$EncodedPath"
            Invoke-WebRequest -Uri $RawUrl -OutFile $Destination -UseBasicParsing

            if (-not (Test-Path -LiteralPath $Destination -PathType Leaf)) {
                throw "Download missing after request: $RelativePath"
            }

            $DownloadedFile = Get-Item -LiteralPath $Destination
            if ($DownloadedFile.Length -le 0 -and -not $File.AllowEmpty) {
                throw "Downloaded source file is empty but is not marked as an intentional empty file: $RelativePath"
            }

            $Hash = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
            $SourceEvidence[$RelativePath] = [pscustomobject]@{
                Hash = $Hash
                Length = $DownloadedFile.Length
            }
            $ManifestLines.Add("$Hash  $($DownloadedFile.Length) bytes  $RelativePath  [$($File.Branch)@$($File.Commit)]")
        }

        $ManifestPath = Join-Path $BatchDirectory "README-PROVENANCE.txt"
        [System.IO.File]::WriteAllLines($ManifestPath, $ManifestLines.ToArray(), [System.Text.UTF8Encoding]::new($false))

        $ZipPath = Join-Path $RunDirectory ($Batch.Name + ".zip")
        if (Test-Path -LiteralPath $ZipPath) {
            throw "Refusing to overwrite existing archive: $ZipPath"
        }

        Compress-Archive -Path (Join-Path $BatchDirectory '*') -DestinationPath $ZipPath -CompressionLevel Optimal

        $Archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
        try {
            $FileEntries = @($Archive.Entries | Where-Object { -not $_.FullName.EndsWith('/') })
            $ExpectedCount = $Batch.Files.Count + 1
            if ($FileEntries.Count -ne $ExpectedCount) {
                throw "Archive inventory mismatch for $($Batch.Name): expected $ExpectedCount files, found $($FileEntries.Count)"
            }

            $ArchiveNames = @($FileEntries | ForEach-Object { $_.FullName.Replace('\', '/') })
            if (@($ArchiveNames | Sort-Object -Unique).Count -ne $ArchiveNames.Count) {
                throw "Archive contains duplicate file names: $($Batch.Name)"
            }

            foreach ($File in $Batch.Files) {
                # Compress-Archive may emit platform-style separators; compare normalized names.
                $Entry = $FileEntries | Where-Object {
                    $_.FullName.Replace('\', '/') -eq $File.Path
                } | Select-Object -First 1
                if ($null -eq $Entry) {
                    throw "Archive is missing expected file: $($File.Path)"
                }

                $Expected = $SourceEvidence[$File.Path]
                if ($Entry.Length -ne $Expected.Length) {
                    throw "Archive length mismatch for $($File.Path): expected $($Expected.Length), found $($Entry.Length)"
                }

                $EntryStream = $Entry.Open()
                $Sha256 = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $ArchiveHashBytes = $Sha256.ComputeHash($EntryStream)
                    $ArchiveHash = ([System.BitConverter]::ToString($ArchiveHashBytes)).Replace('-', '').ToLowerInvariant()
                }
                finally {
                    $EntryStream.Dispose()
                    $Sha256.Dispose()
                }

                if ($ArchiveHash -ne $Expected.Hash) {
                    throw "Archive SHA-256 read-back mismatch for $($File.Path)"
                }
            }

            $ManifestEntry = $Archive.GetEntry("README-PROVENANCE.txt")
            if ($null -eq $ManifestEntry -or $ManifestEntry.Length -le 0) {
                throw "Archive is missing a non-empty README-PROVENANCE.txt"
            }
        }
        finally {
            $Archive.Dispose()
        }

        Write-Host ("VERIFIED: {0} ({1} source files)" -f $ZipPath, $Batch.Files.Count)
    }

    Write-Host ""
    Write-Host "SUCCESS: all three review archives were downloaded, checksummed, inventory-verified and read-back hash-verified."
    Write-Host "Output directory: $RunDirectory"
    Write-Host "Source snapshots are pinned; the script does not access credentials or modify the JARVIS repository."
}
catch {
    Write-Host ("Batch creation failed. Partial files were left in place for inspection: {0}" -f $RunDirectory) -ForegroundColor Red
    throw
}
