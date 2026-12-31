# Run only in a disposable Linux PowerShell process. Exercise real file operations.
$ErrorActionPreference = 'Stop'
if (!$IsLinux) { throw 'This simulation requires Linux' }
$work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$env:LOCALAPPDATA = Join-Path $work 'local data'
$archive = Join-Path $PSScriptRoot '../dist/koios-windows-amd64.zip'
$installer = Join-Path $work 'install.ps1'
$payload = Join-Path $work 'koios-service.exe'
$installed = Join-Path $env:LOCALAPPDATA 'Koios Sentinel/bin/koios-service.exe'
$backup = Join-Path $env:LOCALAPPDATA 'Koios Sentinel/bin/previous.exe'
$global:koiosTestTask = $null
function Get-ScheduledTask { param($TaskPath) $global:koiosTestTask }
function New-ScheduledTaskAction { param($Execute,$Argument) @{Execute=$Execute; Arguments=$Argument} }
function New-ScheduledTaskTrigger { param([switch]$Daily,$At) @{Daily=$Daily; At=$At} }
function New-ScheduledTaskPrincipal { param($UserId,$LogonType,$RunLevel) @{RunLevel=$RunLevel} }
function New-ScheduledTaskSettingsSet { param([switch]$StartWhenAvailable,$MultipleInstances,$ExecutionTimeLimit) }
function Register-ScheduledTask {
    param($TaskName,$TaskPath,$Action,$Trigger,$Principal,$Settings)
    if ($global:koiosFailRegistration) { throw 'Simulated registration failure' }
    $global:koiosTestTask = [pscustomobject]@{TaskName=$TaskName; Actions=@($Action); Principal=$Principal; State='Ready'}
}
function Unregister-ScheduledTask { param($TaskName,$TaskPath,[switch]$Confirm) $global:koiosTestTask = $null }
function Assert-InstallerFailure($operation,$message) {
    try { & $installer $operation } catch {
        if ($_.Exception.Message -ne $message) { throw }
        return
    }
    throw "Installer should have refused $operation ($message)"
}
try {
    [IO.Compression.ZipFile]::ExtractToDirectory($archive,$work)
    $sourceText = [IO.File]::ReadAllText($installer)
    # Replace only the Windows identity bootstrap. Keep task checks and lifecycle intact.
    $start = $sourceText.IndexOf('if ($env:OS')
    $end = $sourceText.IndexOf('$name = ')
    if ($start -lt 0 -or $end -le $start) { throw 'Unexpected installer format' }
    $fake = '$identity = @{Name="fixture";User=@{Value="fixture"}}'
    [IO.File]::WriteAllText($installer, $sourceText.Substring(0,$start) + $fake + "`n" + $sourceText.Substring($end))
    $global:koiosFailRegistration = $true
    Assert-InstallerFailure install 'Simulated registration failure'
    if (Test-Path $installed) { throw 'Failed registration left the worker installed' }
    $global:koiosFailRegistration = $false
    & $installer install
    $initial = (Get-FileHash $installed).Hash
    $global:koiosTestTask.State = 'Running'
    Assert-InstallerFailure remove 'Wait for the active observation to finish'
    $global:koiosTestTask.State = 'Ready'
    Set-Content $payload 'second version'
    Assert-InstallerFailure install 'Payload checksum mismatch'
    $second = (Get-FileHash $payload).Hash
    Set-Content "$payload.sha256" $second
    & $installer install
    if ((Get-FileHash $installed).Hash -ne $second) { throw 'Upgrade failed' }
    & $installer rollback
    if ((Get-FileHash $installed).Hash -ne $initial) { throw 'Rollback failed' }
    Assert-InstallerFailure rollback 'No previous release'
    & $installer install
    Set-Content $backup 'corrupt'
    Assert-InstallerFailure rollback 'Previous release checksum mismatch'
    if ((Get-FileHash $installed).Hash -ne $second) { throw 'Rejected rollback changed worker' }
    & $installer remove
    if ($global:koiosTestTask -or (Test-Path $installed)) { throw 'Removal incomplete' }
    & $installer install
    $foreign = Join-Path (Split-Path $installed) 'unrelated.txt'
    Set-Content $foreign 'preserve'
    & $installer remove
    if ((Get-Content $foreign) -ne 'preserve') { throw 'Unrelated file changed' }
    Assert-InstallerFailure install 'Existing directory is unmanaged'
    'Packaged PowerShell lifecycle passed with simulated Windows identity and scheduler'
} finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
