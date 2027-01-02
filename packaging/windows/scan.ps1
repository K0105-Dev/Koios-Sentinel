param([ValidateSet('status','start','daily','weekly')][string]$Action)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$name = 'Koios Sentinel ' + $identity.User.Value
$bin = Join-Path $env:LOCALAPPDATA 'Koios Sentinel\bin'
$exe = Join-Path $bin 'koios-service.exe'
$task = Get-ScheduledTask -TaskPath '\' -TaskName $name
if (!(Test-Path -LiteralPath (Join-Path $bin '.managed') -PathType Leaf) -or
    $task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $exe -or
    $task.Actions[0].Arguments -ne 'scan' -or $task.Principal.RunLevel -ne 'Limited' -or
    $task.Principal.UserId -notin @($identity.Name,$identity.User.Value) -or $task.Triggers.Count -ne 1) {
    throw 'Unexpected observation task'
}
if ($Action -ne 'status' -and (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Koios Sentinel\state\stopped'))) {
    throw 'Observation paused'
}
if ($Action -eq 'start') {
    Start-ScheduledTask -TaskName $name -TaskPath '\'
} elseif ($Action -in 'daily','weekly') {
    $trigger = if ($Action -eq 'weekly') {
        New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At '09:00'
    } else {
        New-ScheduledTaskTrigger -Daily -At '09:00'
    }
    $task = Set-ScheduledTask -TaskName $name -TaskPath '\' -Trigger $trigger
}
switch ($task.Triggers[0].CimClass.CimClassName) {
    'MSFT_TaskDailyTrigger' { 'daily' }
    'MSFT_TaskWeeklyTrigger' { 'weekly' }
    default { throw 'Unknown schedule' }
}
