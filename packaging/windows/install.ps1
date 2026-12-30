[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('install','rollback','remove')][string]$Operation)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from a non-elevated desktop session'
}
$name = 'Koios Sentinel ' + $identity.User.Value
$root = Join-Path $env:LOCALAPPDATA 'Koios Sentinel'
$bin = Join-Path $root 'bin'
$exe = Join-Path $bin 'koios-service.exe'
$previous = Join-Path $bin 'previous.exe'
$marker = Join-Path $bin '.managed'
$task = Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -eq $name
if ($task) {
    if ($task.State -eq 'Running') { throw 'Wait for the active observation to finish' }
    if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $exe -or
        $task.Actions[0].Arguments -ne 'scan' -or $task.Principal.RunLevel -ne 'Limited') {
        throw 'Existing task differs from the managed observation'
    }
}
if ((Test-Path -LiteralPath $bin) -and !(Test-Path -LiteralPath $marker -PathType Leaf)) {
    throw 'Existing directory is unmanaged'
}
if ($Operation -eq 'remove') {
    if ($task) { Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false }
    foreach ($file in @($exe,$previous,$marker)) {
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
    }
    return
}
if ($Operation -eq 'rollback') {
    if (!$task -or !(Test-Path -LiteralPath $previous -PathType Leaf)) { throw 'No previous release' }
    [IO.File]::Replace($previous,$exe,$null)
    return
}
$source = Join-Path $PSScriptRoot 'koios-service.exe'
$expected = (Get-Content -LiteralPath "$source.sha256" -Raw).Trim()
if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $expected) { throw 'Payload checksum mismatch' }
if (!(Test-Path -LiteralPath $bin)) {
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    New-Item -ItemType File -Path $marker | Out-Null
}
$stage = Join-Path $bin ([guid]::NewGuid().ToString() + '.exe')
try {
    Copy-Item -LiteralPath $source -Destination $stage
    if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $expected) { throw 'Staging failed' }
    if (Test-Path -LiteralPath $exe) {
        if (!$task) { throw 'Managed task missing. Inspect the existing release.' }
        [IO.File]::Replace($stage,$exe,$previous)
    } else {
        if ($task) { throw 'Task exists without its executable' }
        $action = New-ScheduledTaskAction -Execute $exe -Argument 'scan'
        $trigger = New-ScheduledTaskTrigger -Daily -At '09:00'
        $owner = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 5)
        Move-Item -LiteralPath $stage -Destination $exe
        try {
            Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger $trigger -Principal $owner -Settings $settings | Out-Null
        } catch {
            Remove-Item -LiteralPath $exe
            throw
        }
    }
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage }
}
