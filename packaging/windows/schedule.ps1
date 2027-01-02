function Get-KoiosScanFrequency($task, $identity) {
    if (!$task -or $task.State -notin @('Ready','Running') -or $task.Triggers.Count -ne 1 -or
        $task.Principal.UserId -notin @($identity.Name,$identity.User.Value) -or
        $task.Principal.LogonType -ne 'Interactive' -or !$task.Settings.StartWhenAvailable -or
        $task.Settings.MultipleInstances -ne 'IgnoreNew') { throw 'Unexpected scheduled task configuration' }
    $trigger = $task.Triggers[0]
    if (!$trigger.Enabled -or ([datetime]$trigger.StartBoundary).TimeOfDay -ne [timespan]'09:00:00') {
        throw 'Unexpected scan time'
    }
    switch ($trigger.CimClass.CimClassName) {
        'MSFT_TaskDailyTrigger' {
            if ($trigger.DaysInterval -ne 1) { throw 'Unexpected daily interval' }
            'daily'
        }
        'MSFT_TaskWeeklyTrigger' {
            if ($trigger.WeeksInterval -ne 1 -or $trigger.DaysOfWeek -ne 2) { throw 'Unexpected weekly interval' }
            'weekly'
        }
        default { throw 'Unknown scan trigger' }
    }
}
