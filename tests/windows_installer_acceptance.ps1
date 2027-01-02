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
function New-ScheduledTaskTrigger {
    param([switch]$Daily,[switch]$Weekly,$DaysOfWeek,$At)
    $class = if ($Daily) { 'MSFT_TaskDailyTrigger' } else { 'MSFT_TaskWeeklyTrigger' }
    @{CimClass=@{CimClassName=$class}; At=$At}
}
function Set-ScheduledTask {
    param($TaskName,$TaskPath,$Trigger)
    $global:koiosTestTask.Triggers = @($Trigger)
    $global:koiosTestTask
}
function Start-ScheduledTask { param($TaskName,$TaskPath) $global:startedTask = $TaskName }
function New-ScheduledTaskPrincipal { param($UserId,$LogonType,$RunLevel) @{RunLevel=$RunLevel; UserId=$UserId} }
function New-ScheduledTaskSettingsSet { param([switch]$StartWhenAvailable,$MultipleInstances,$ExecutionTimeLimit) }
function Register-ScheduledTask {
    param($TaskName,$TaskPath,$Action,$Trigger,$Principal,$Settings)
    if ($global:koiosFailRegistration) { throw 'Simulated registration failure' }
    $global:koiosTestTask = [pscustomobject]@{TaskName=$TaskName; Actions=@($Action); Principal=$Principal; Triggers=@($Trigger); State='Ready'}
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
    $fake += @'

$desktop = $work
$shell = [pscustomobject]@{}
$shell | Add-Member ScriptMethod CreateShortcut {
    param($file)
    $entry = [pscustomobject]@{File=$file; TargetPath=''; Arguments=''; Description=''; WorkingDirectory=''}
    if (Test-Path $file) { $entry = Get-Content $file -Raw | ConvertFrom-Json }
    $entry | Add-Member ScriptMethod Save { $this | ConvertTo-Json | Set-Content $this.File }
    return $entry
}
'@
    $sourceText = $sourceText.Replace('Get-Command python.exe','Get-Command python3')
    [IO.File]::WriteAllText($installer, $sourceText.Substring(0,$start) + $fake + "`n" + $sourceText.Substring($end))
    $global:koiosFailRegistration = $true
    Assert-InstallerFailure install 'Simulated registration failure'
    if (Test-Path $installed) { throw 'Failed registration left the worker installed' }
    $global:koiosFailRegistration = $false
    & $installer install
    $link = Join-Path $work 'Koios Sentinel.lnk'
    $viewer = Join-Path (Split-Path $installed) 'viewer/dashboard.py'
    if (!(Test-Path $viewer) -or (Get-Content $link -Raw | ConvertFrom-Json).Arguments -ne ('-B "' + $viewer + '"')) {
        throw 'Missing desktop viewer'
    }
    $scan = Join-Path (Split-Path $viewer) 'scan.ps1'
    $script = [IO.File]::ReadAllText($scan).Replace('[Security.Principal.WindowsIdentity]::GetCurrent()', '@{Name="fixture";User=@{Value="fixture"}}')
    [IO.File]::WriteAllText($scan, $script)
    if ((& $scan status) -ne 'daily') { throw 'Missing daily schedule' }
    if ((& $scan weekly) -ne 'weekly') { throw 'Weekly schedule failed' }
    if ((& $scan start) -ne 'weekly' -or $global:startedTask -ne $global:koiosTestTask.TaskName) {
        throw 'Manual scan failed'
    }
    if ((& $scan daily) -ne 'daily') { throw 'Daily schedule failed' }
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
    if ((Test-Path $link) -or (Test-Path $viewer)) { throw 'Viewer removal failed' }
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
