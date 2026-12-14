param([Parameter(Mandatory = $true)][string] $NativeProbePath)

$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $NativeProbePath -PathType Leaf)) { throw "Native AppContainer pipe probe was not found: $NativeProbePath" }
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$pythonPath = (Get-Command python -ErrorAction Stop).Source
$nativePath = (Resolve-Path -LiteralPath $NativeProbePath).Path
$userName = "JarvisStdProbe"
$passwordText = ([guid]::NewGuid().ToString("N") + "aA1!")
$securePassword = ConvertTo-SecureString $passwordText -AsPlainText -Force
$created = $false
try {
    if (Get-LocalUser -Name $userName -ErrorAction SilentlyContinue) { throw "Refusing to reuse an existing local probe account." }
    New-LocalUser -Name $userName -Password $securePassword -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
    $created = $true
    $adminGroup = Get-LocalGroup -SID "S-1-5-32-544"
    $adminMembers = @(Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop)
    if ($adminMembers.Name -contains "$env:COMPUTERNAME\$userName") { throw "Probe account unexpectedly belongs to local Administrators." }
    $credential = [System.Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName", $securePassword)
    $repoLiteral = $repoRoot.Replace("'", "''")
    $pythonLiteral = $pythonPath.Replace("'", "''")
    $nativeLiteral = $nativePath.Replace("'", "''")
    $childScript = "Set-Location -LiteralPath '$repoLiteral'; `$env:JARVIS_REQUIRE_STANDARD_USER = '1'; `$env:JARVIS_APPCONTAINER_PIPE_PROBE = '$nativeLiteral'; & '$pythonLiteral' -m tools.windows_identity_harness.guardian_appcontainer_launch_probe; exit `$LASTEXITCODE"
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($childScript))
    $powerShellPath = (Get-Process -Id $PID).Path
    $stdoutPath = Join-Path $env:RUNNER_TEMP "jarvis-standard-user-probe.stdout.txt"
    $stderrPath = Join-Path $env:RUNNER_TEMP "jarvis-standard-user-probe.stderr.txt"
    $process = Start-Process -FilePath $powerShellPath -Credential $credential -LoadUserProfile -WorkingDirectory $repoRoot -ArgumentList @("-NoProfile", "-EncodedCommand", $encoded) -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -Wait -PassThru
    if (Test-Path -LiteralPath $stdoutPath) { Get-Content -LiteralPath $stdoutPath | Write-Host }
    if (Test-Path -LiteralPath $stderrPath) { Get-Content -LiteralPath $stderrPath | Write-Host }
    if ($process.ExitCode -ne 0) { throw "Standard-user AppContainer probe failed with exit code $($process.ExitCode)." }
    Write-Host "[PASS] AppContainer process/pipe probes completed under a standard-user token."
}
finally {
    if ($created) { Remove-LocalUser -Name $userName -ErrorAction SilentlyContinue }
    $securePassword.Dispose()
    $passwordText = $null
}
