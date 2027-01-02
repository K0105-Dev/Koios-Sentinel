[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('install','rollback','remove','verify')][string]$Operation)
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
$legacy = Join-Path $bin 'viewer-files.txt'
$backupViewer = Join-Path $bin 'previous-viewer'
function Get-KoiosViewerFiles($Directory, [switch]$Verify) {
    $manifest = Join-Path $Directory 'viewer.sha256'
    if (!(Test-Path -LiteralPath $manifest -PathType Leaf)) { throw 'Viewer checksums unavailable' }
    $files = @{}
    foreach ($line in (Get-Content -LiteralPath $manifest)) {
        if ($line -notmatch '^([a-f0-9]{64})  (dashboard\.py|popup\.py|scan\.ps1|schedule\.ps1|koios_sentinel/(?:web/(?:assets/)?)?[a-zA-Z0-9_.-]+)$') {
            throw 'Invalid viewer manifest'
        }
        $relative = $Matches[2]
        $digest = $Matches[1]
        if ($files.ContainsKey($relative) -or $relative.Contains('..')) { throw 'Invalid viewer manifest' }
        $files[$relative] = $digest
        if ($Verify) {
            $file = Join-Path $Directory $relative
            if (!(Test-Path -LiteralPath $file -PathType Leaf) -or
                (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $digest) {
                throw 'Viewer checksum mismatch'
            }
        }
    }
    foreach ($required in @('dashboard.py','popup.py','scan.ps1','koios_sentinel/web/index.html','koios_sentinel/scan_control.py')) {
        if (!$files.ContainsKey($required)) { throw 'Incomplete viewer manifest' }
    }
    return $files
}
function Remove-KoiosViewer($Directory) {
    if (!(Test-Path -LiteralPath $Directory)) { return }
    $files = Get-KoiosViewerFiles $Directory
    foreach ($relative in $files.Keys) {
        $file = Join-Path $Directory $relative
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
    }
    Remove-Item -LiteralPath (Join-Path $Directory 'viewer.sha256')
    foreach ($dir in @('koios_sentinel/web/assets','koios_sentinel/web','koios_sentinel','')) {
        $folder = Join-Path $Directory $dir
        if ((Test-Path -LiteralPath $folder) -and !(Get-ChildItem -LiteralPath $folder -Force)) {
            [IO.Directory]::Delete($folder)
        }
    }
}
if ($Operation -eq 'verify') {
    . (Join-Path $PSScriptRoot 'schedule.ps1')
    $frequency = Get-KoiosScanFrequency $task $identity
    $python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
    if (!$owned -or $existing.TargetPath -ne $python -or $existing.WorkingDirectory -ne $viewer) {
        throw 'Desktop shortcut mismatch'
    }
    $expected = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'koios-service.exe.sha256') -Raw).Trim()
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $expected) {
        throw 'Installed worker checksum mismatch'
    }
    $release = Get-KoiosViewerFiles $PSScriptRoot -Verify
    $active = Get-KoiosViewerFiles $viewer -Verify
    if ($active.Count -ne $release.Count) { throw 'Installed viewer differs from this release' }
    foreach ($file in $release.Keys) {
        if ($active[$file] -ne $release[$file]) { throw 'Installed viewer differs from this release' }
    }
    foreach ($entry in (Get-ChildItem -LiteralPath $viewer -Force -Recurse)) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected viewer link' }
        $relative = $entry.FullName.Substring($viewer.Length + 1).Replace('\','/')
        if (!$entry.PSIsContainer -and $relative -ne 'viewer.sha256' -and !$release.ContainsKey($relative)) {
            throw 'Unexpected installed viewer file'
        }
    }
    & $python -I -B -S (Join-Path $PSScriptRoot 'verify.py') $frequency
    if ($LASTEXITCODE) { throw 'Dashboard verification failed' }
    [pscustomobject]@{ Worker='verified'; Viewer='verified'; Shortcut='verified'; Schedule=$frequency; Dashboard='verified' }
    return
}
if ((Test-Path -LiteralPath $viewer) -and !(Test-Path -LiteralPath (Join-Path $viewer 'viewer.sha256'))) {
    if (!(Test-Path -LiteralPath $legacy -PathType Leaf)) { throw 'Existing viewer is unmanaged' }
    $lines = foreach ($relative in (Get-Content -LiteralPath $legacy)) {
        if ($relative.Contains('..') -or [IO.Path]::IsPathRooted($relative)) { throw 'Invalid viewer file' }
        $digest = (Get-FileHash -LiteralPath (Join-Path $viewer $relative) -Algorithm SHA256).Hash
        $digest + '  ' + $relative.Replace('\','/')
    }
    Set-Content -LiteralPath (Join-Path $viewer 'viewer.sha256') -Value $lines -Encoding ASCII
    $null = Get-KoiosViewerFiles $viewer -Verify
    Remove-Item -LiteralPath $legacy
}
if ($Operation -eq 'install') {
    $python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
    & $python -I -S -c "import sys; sys.exit(sys.version_info < (3,14))"
    if ($LASTEXITCODE) { throw 'Install Python 3.14 or later for the dashboard' }
}
if ($Operation -eq 'remove') {
    if ($owned) { Remove-Item -LiteralPath $link }
    Remove-KoiosViewer $viewer
    Remove-KoiosViewer $backupViewer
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
    $null = Get-KoiosViewerFiles $backupViewer -Verify
    $discardViewer = Join-Path $bin ([guid]::NewGuid().ToString())
    [IO.Directory]::Move($viewer,$discardViewer)
    try {
        [IO.Directory]::Move($backupViewer,$viewer)
        [IO.File]::Replace($previous,$exe,$discard)
    } catch {
        if (Test-Path -LiteralPath $viewer) { [IO.Directory]::Move($viewer,$backupViewer) }
        [IO.Directory]::Move($discardViewer,$viewer)
        throw
    }
    Remove-KoiosViewer $discardViewer
    Remove-Item -LiteralPath $discard
    Remove-Item -LiteralPath $previousHash
    return
}
$source = Join-Path $PSScriptRoot 'koios-service.exe'
$expected = (Get-Content -LiteralPath "$source.sha256" -Raw).Trim()
if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $expected) { throw 'Payload checksum mismatch' }
$files = Get-KoiosViewerFiles $PSScriptRoot -Verify
if (!(Test-Path -LiteralPath $bin)) {
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    New-Item -ItemType File -Path $marker | Out-Null
}
$stage = Join-Path $bin ([guid]::NewGuid().ToString() + '.exe')
$stagedViewer = Join-Path $bin ([guid]::NewGuid().ToString())
$upgrade = Test-Path -LiteralPath $exe
$registered = $false
$moved = $false
$activated = $false
$retired = Join-Path $bin ([guid]::NewGuid().ToString())
$retiredHash = "$retired.sha256"
$writingHash = $false
try {
    Copy-Item -LiteralPath $source -Destination $stage
    if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $expected) { throw 'Staging failed' }
    [IO.Directory]::CreateDirectory($stagedViewer) | Out-Null
    foreach ($relative in @('viewer.sha256') + @($files.Keys)) {
        $destination = Join-Path $stagedViewer $relative
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination)) | Out-Null
        [IO.File]::Copy((Join-Path $PSScriptRoot $relative),$destination)
    }
    $null = Get-KoiosViewerFiles $stagedViewer -Verify
    if ($upgrade) {
        if (!$task) { throw 'Managed task missing. Inspect the existing release.' }
        if (Test-Path -LiteralPath $viewer) { $null = Get-KoiosViewerFiles $viewer -Verify }
        if (Test-Path -LiteralPath $backupViewer) {
            $null = Get-KoiosViewerFiles $backupViewer
            [IO.Directory]::Move($backupViewer,$retired)
        }
        if (Test-Path -LiteralPath $viewer) {
            [IO.Directory]::Move($viewer,$backupViewer)
            $moved = $true
        }
    } elseif ($task) { throw 'Task exists without its executable' }
    [IO.Directory]::Move($stagedViewer,$viewer)
    $activated = $true
    if (!$upgrade) {
        $action = New-ScheduledTaskAction -Execute $exe -Argument 'scan'
        $trigger = New-ScheduledTaskTrigger -Daily -At '09:00'
        $owner = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 5)
        Move-Item -LiteralPath $stage -Destination $exe
        Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger $trigger -Principal $owner -Settings $settings | Out-Null
        $registered = $true
    }
    $shortcut = $shell.CreateShortcut($link)
    $shortcut.TargetPath = $python
    $shortcut.Arguments = $arguments
    $shortcut.WorkingDirectory = $viewer
    $shortcut.Description = 'Koios Sentinel dashboard'
    $shortcut.Save()
    if ($upgrade) {
        $digest = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        if (Test-Path -LiteralPath $previousHash) { [IO.File]::Move($previousHash,$retiredHash) }
        $writingHash = $true
        Set-Content -LiteralPath $previousHash -Value $digest -Encoding ASCII
        [IO.File]::Replace($stage,$exe,$previous)
    }
} catch {
    if ($registered) { Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false }
    if (!$upgrade -and (Test-Path -LiteralPath $exe)) { Remove-Item -LiteralPath $exe }
    if ($activated) { Remove-KoiosViewer $viewer }
    if ($moved) { [IO.Directory]::Move($backupViewer,$viewer) }
    if (Test-Path -LiteralPath $retired) { [IO.Directory]::Move($retired,$backupViewer) }
    if ($writingHash -and (Test-Path -LiteralPath $previousHash)) { Remove-Item -LiteralPath $previousHash }
    if (Test-Path -LiteralPath $retiredHash) { [IO.File]::Move($retiredHash,$previousHash) }
    throw
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage }
    if (Test-Path -LiteralPath $stagedViewer) { [IO.Directory]::Delete($stagedViewer,$true) }
}
Remove-KoiosViewer $retired
if (Test-Path -LiteralPath $retiredHash) { Remove-Item -LiteralPath $retiredHash }
