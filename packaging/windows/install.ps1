[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('install','rollback','remove')][string]$Operation)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from a non-elevated desktop session'
}
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
$shell = New-Object -ComObject WScript.Shell
$name = 'Koios Sentinel ' + $identity.User.Value
$root = Join-Path $env:LOCALAPPDATA 'Koios Sentinel'
$bin = Join-Path $root 'bin'
$exe = Join-Path $bin 'koios-service.exe'
$previous = Join-Path $bin 'previous.exe'
$previousHash = Join-Path $bin 'previous.exe.sha256'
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
$viewer = Join-Path $bin 'viewer'
$link = Join-Path $desktop 'Koios Sentinel.lnk'
$arguments = '-B "' + (Join-Path $viewer 'dashboard.py') + '"'
$owned = $false
if (Test-Path -LiteralPath $link) {
    $existing = $shell.CreateShortcut($link)
    $owned = $existing.Arguments -eq $arguments -and $existing.Description -eq 'Koios Sentinel dashboard'
    if (!$owned -and $Operation -eq 'install') { throw 'Existing desktop shortcut is unmanaged' }
}
$manifest = Join-Path $bin 'viewer-files.txt'
if ((Test-Path -LiteralPath $viewer) -and !(Test-Path -LiteralPath $manifest -PathType Leaf)) {
    throw 'Existing viewer is unmanaged'
}
function Remove-KoiosViewer {
    if (Test-Path -LiteralPath $manifest) {
        foreach ($relative in (Get-Content -LiteralPath $manifest)) {
            if ($relative -notmatch '^[a-zA-Z0-9_.\-/\\]+$' -or $relative.Contains('..') -or [IO.Path]::IsPathRooted($relative)) {
                throw 'Invalid viewer file'
            }
            $file = Join-Path $viewer $relative
            if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
        }
        Remove-Item -LiteralPath $manifest
        foreach ($dir in @('koios_sentinel/web/assets','koios_sentinel/web','koios_sentinel','')) {
            $folder = Join-Path $viewer $dir
            if ((Test-Path -LiteralPath $folder) -and !(Get-ChildItem -LiteralPath $folder -Force)) {
                [IO.Directory]::Delete($folder)
            }
        }
    }
}
if ($Operation -eq 'install') {
    $python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
    & $python -I -S -c "import sys; sys.exit(sys.version_info < (3,14))"
    if ($LASTEXITCODE) { throw 'Install Python 3.14 or later for the dashboard' }
}
if ($Operation -eq 'remove') {
    if ($owned) { Remove-Item -LiteralPath $link }
    Remove-KoiosViewer
    if ($task) { Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false }
    foreach ($file in @($exe,$previous,$previousHash,$marker)) {
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force:($file -eq $marker) }
    }
    if ((Test-Path -LiteralPath $bin) -and !(Get-ChildItem -LiteralPath $bin -Force)) {
        [IO.Directory]::Delete($bin)
    }
    return
}
if ($Operation -eq 'rollback') {
    if (!$task -or !(Test-Path -LiteralPath $previous -PathType Leaf)) { throw 'No previous release' }
    if (!(Test-Path -LiteralPath $previousHash -PathType Leaf)) { throw 'Previous release checksum unavailable' }
    $expected = (Get-Content -LiteralPath $previousHash -Raw).Trim()
    if ((Get-FileHash -LiteralPath $previous -Algorithm SHA256).Hash -ne $expected) {
        throw 'Previous release checksum mismatch'
    }
    $discard = Join-Path $bin ([guid]::NewGuid().ToString() + '.exe')
    [IO.File]::Replace($previous,$exe,$discard)
    Remove-Item -LiteralPath $discard
    Remove-Item -LiteralPath $previousHash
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
        $digest = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        [IO.File]::Replace($stage,$exe,$previous)
        Set-Content -LiteralPath $previousHash -Value $digest -Encoding ASCII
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
Remove-KoiosViewer
$files = @('dashboard.py','popup.py','scan.ps1')
$files += Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'koios_sentinel') -File -Recurse |
    Where-Object { $_.Extension -in '.py','.html','.css','.js','.txt' } |
    ForEach-Object { $_.FullName.Substring($PSScriptRoot.Length + 1) }
New-Item -ItemType File -Path $manifest | Out-Null
foreach ($relative in $files) {
    $destination = Join-Path $viewer $relative
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination)) | Out-Null
    [IO.File]::Copy((Join-Path $PSScriptRoot $relative),$destination)
    Add-Content -LiteralPath $manifest -Value $relative -Encoding UTF8
}
$shortcut = $shell.CreateShortcut($link)
$shortcut.TargetPath = $python
$shortcut.Arguments = $arguments
$shortcut.WorkingDirectory = $viewer
$shortcut.Description = 'Koios Sentinel dashboard'
$shortcut.Save()
