#Requires -Version 5.1
<#
  Installs the egress-keeper scripts for the current user:
    - copies the three Python scripts to %USERPROFILE%\.local\share\opencode
    - registers the two scheduled tasks (health every 1 min, probe every 10 min)
    - adds hidden Startup launchers for the stall watcher and the budget uncapper
  Safe to re-run; it overwrites the scripts and tasks in place.
#>
$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot '.'
$dest = Join-Path $env:USERPROFILE '.local\share\opencode'
$logDir = Join-Path $dest 'log'
New-Item -ItemType Directory -Force -Path $dest, $logDir | Out-Null

$py = Get-Command python.exe -ErrorAction SilentlyContinue
if (-not $py) {
    throw 'python.exe not found on PATH. Install Python 3.11+ and re-run.'
}
$python = $py.Source
$pythonw = Join-Path (Split-Path $python) 'pythonw.exe'
if (-not (Test-Path -LiteralPath $pythonw)) { $pythonw = $python }

foreach ($name in 'wg-pool-manager.py', 'wg-stall-watch.py', 'auto-resume-uncap.py') {
    Copy-Item -LiteralPath (Join-Path $src $name) -Destination (Join-Path $dest $name) -Force
    Write-Host "copied $name -> $dest"
}

$taskUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

function Register-KeeperTask {
    param([string]$TaskName, [string]$Script, [string]$Arg, [int]$Minutes)
    $action = New-ScheduledTaskAction -Execute $pythonw -Argument ('"{0}" {1}' -f (Join-Path $dest $Script), $Arg)
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes $Minutes)
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -Hidden
    try {
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
            -Settings $settings -User $taskUser -RunLevel Limited -Force | Out-Null
    } catch {
        # fall back to schtasks (works without the ScheduledTasks module)
        $tr = '"{0}" "{1}" {2}' -f $pythonw, (Join-Path $dest $Script), $Arg
        & schtasks.exe /Create /F /SC MINUTE /MO $Minutes /TN $TaskName /TR $tr | Out-Null
    }
    Write-Host "task $TaskName every $Minutes min"
}

Register-KeeperTask -TaskName 'arcodeapp-wg-manager-health' -Script 'wg-pool-manager.py' -Arg 'health' -Minutes 1
Register-KeeperTask -TaskName 'arcodeapp-wg-manager-probe'  -Script 'wg-pool-manager.py' -Arg 'probe'  -Minutes 10

$startup = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
New-Item -ItemType Directory -Force -Path $startup | Out-Null

function Install-Launcher {
    param([string]$FileName, [string]$Script, [string]$Args = '')
    $argPart = if ($Args) { " $Args" } else { '' }
    $line = "CreateObject(`"WScript.Shell`").Run `"`"`"$pythonw`"`" `"`"$(Join-Path $dest $Script)`"`"$argPart`", 0, False"
    Set-Content -LiteralPath (Join-Path $startup $FileName) -Value $line -Encoding ASCII
    Write-Host "startup $FileName"
}

Install-Launcher -FileName 'arcodeapp-wg-stall-watch.vbs' -Script 'wg-stall-watch.py'
Install-Launcher -FileName 'arcodeapp-auto-resume-uncap.vbs' -Script 'auto-resume-uncap.py'

# Start the long-runners now, hidden, if they are not already running.
foreach ($script in 'wg-stall-watch.py', 'auto-resume-uncap.py') {
    $patch = (Join-Path $dest $script).Replace('\', '\\')
    $running = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -like "*$script*" }
    if (-not $running) {
        Start-Process -FilePath $pythonw -ArgumentList ('"{0}"' -f (Join-Path $dest $script)) -WindowStyle Hidden
        Write-Host "started $script"
    } else {
        Write-Host "$script already running"
    }
}

Write-Host ''
Write-Host 'Done. Logs:'
Write-Host "  $(Join-Path $logDir 'wg-pool-manager.log')"
Write-Host "  $(Join-Path $logDir 'wg-stall-watch.log')"
Write-Host "  $(Join-Path $logDir 'auto-resume-uncap.log')"
