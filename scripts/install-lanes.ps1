#Requires -Version 5.1
<#
  Installs the lane-broker + lane-keeper for the current user:
    - copies lane-broker.py and lane-keeper.py to %USERPROFILE%\.local\share\opencode
    - writes lanes.json with the home lane bound to the Wi-Fi adapter's IPv4
    - adds hidden Startup launchers (pythonw, no window)
    - starts both now
    - points the Anton Code egress bridge at the broker (proxy-pool)
  No admin, no scheduled tasks, no VPN is touched. Safe to re-run.
#>
$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot '.'
$dest = Join-Path $env:USERPROFILE '.local\share\opencode'
$logDir = Join-Path $dest 'log'
New-Item -ItemType Directory -Force -Path $dest, $logDir | Out-Null

$py = Get-Command python.exe -ErrorAction SilentlyContinue
if (-not $py) { throw 'python.exe not found on PATH. Install Python 3.11+ and re-run.' }
$python = $py.Source
$pythonw = Join-Path (Split-Path $python) 'pythonw.exe'
if (-not (Test-Path -LiteralPath $pythonw)) { $pythonw = $python }

# --- Wi-Fi IPv4 (the home lane's source address) -----------------------------
$wifi = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -match '^(Wi-Fi|WLAN)' -and $_.IPAddress -notmatch '^169\.254\.' } |
    Sort-Object PrefixLength -Descending | Select-Object -First 1
if (-not $wifi) {
    throw 'No Wi-Fi IPv4 address found. Connect Wi-Fi (or edit bind_ip in lanes.json by hand).'
}
$bindIp = $wifi.IPAddress
Write-Host "home lane source IP: $bindIp ($($wifi.InterfaceAlias))"

foreach ($name in 'lane-broker.py', 'lane-keeper.py') {
    Copy-Item -LiteralPath (Join-Path $src $name) -Destination (Join-Path $dest $name) -Force
    Write-Host "copied $name -> $dest"
}

# --- lanes.json ---------------------------------------------------------------
$lanesFile = Join-Path $dest 'lanes.json'
$writeLanes = $true
if (Test-Path -LiteralPath $lanesFile) {
    try {
        $old = Get-Content -LiteralPath $lanesFile -Raw | ConvertFrom-Json
        $homeLane = $old.lanes | Where-Object { $_.id -eq 'home' } | Select-Object -First 1
        if ($homeLane -and $homeLane.bind_ip -eq $bindIp) { $writeLanes = $false }
    } catch { }
}
if ($writeLanes) {
    $cfg = [ordered]@{
        listen = [ordered]@{ proxy_port = 25888; control_port = 25889 }
        lanes  = @(
    [ordered]@{ id = 'home'; kind = 'bind'; bind_ip = $bindIp; priority = 10; enabled = $true },
    [ordered]@{ id = 'privado'; kind = 'default'; priority = 20; enabled = $true }
  )
    }
    ($cfg | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $lanesFile -Encoding UTF8
    Write-Host "wrote $lanesFile"
} else {
    Write-Host "kept $lanesFile (home lane already on $bindIp)"
}

# --- Startup launchers (hidden) ----------------------------------------------
$startup = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
New-Item -ItemType Directory -Force -Path $startup | Out-Null
function Install-Launcher {
    param([string]$FileName, [string]$Script)
    $line = "CreateObject(`"WScript.Shell`").Run `"`"`"$pythonw`"`" `"`"$(Join-Path $dest $Script)`"`"`", 0, False"
    Set-Content -LiteralPath (Join-Path $startup $FileName) -Value $line -Encoding ASCII
    Write-Host "startup $FileName"
}
Install-Launcher -FileName 'arcodeapp-lane-broker.vbs' -Script 'lane-broker.py'
Install-Launcher -FileName 'arcodeapp-lane-keeper.vbs' -Script 'lane-keeper.py'

# --- start now (hidden) -------------------------------------------------------
foreach ($script in 'lane-broker.py', 'lane-keeper.py') {
    $running = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -like "*$script*" }
    if (-not $running) {
        Start-Process -FilePath $pythonw -ArgumentList ('"{0}"' -f (Join-Path $dest $script)) -WindowStyle Hidden
        Write-Host "started $script"
        Start-Sleep -Milliseconds 800
    } else {
        Write-Host "$script already running"
    }
}

# --- point the app bridge at the broker --------------------------------------
# the bridge port is chosen per app start: read it from bridge.json
$bridgeUrl = 'http://127.0.0.1:54882'
try {
    $bj = Get-Content (Join-Path $env:APPDATA 'ai.arcode.desktop.dev\opencode\bridge.json') -Raw | ConvertFrom-Json
    if ($bj.url) { $bridgeUrl = $bj.url }
} catch {}
try {
    $cfgResp = Invoke-RestMethod -Uri ($bridgeUrl + '/_arcodeapp/egress/config') -TimeoutSec 5 -ErrorAction Stop
    if ($cfgResp.ok) {
        $proxy = [ordered]@{ id = 'home-lane-broker'; label = 'Home lane (lane-broker)'; url = 'http://127.0.0.1:25888'; enabled = $true; source = 'user' }
        $body = @{
            config = @{
                enabled = $true
                mode = 'proxy-pool'
                activeMethod = 'proxy-pool'
                proxies = @($proxy)
                activeProxyIndex = 0
                failoverOrder = @('proxy-pool')
                autoRotateOnLimit = $false
                autoResumeOnRotate = $true
                autoHarvestFreeProxies = $false
                proactiveRotateEvery = 0
                rotateIdentity = $false
                maxRotationsPerHour = 0
            }
        } | ConvertTo-Json -Depth 6
        $r = Invoke-RestMethod -Uri ($bridgeUrl + '/_arcodeapp/egress/config') -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 10
        Write-Host "bridge: mode=$($r.config.mode) activeMethod=$($r.config.activeMethod) proxies=$(@($r.config.proxies).Count)"
    } else {
        Write-Host 'bridge answered but not ok - is Anton Code running?'
    }
} catch {
    Write-Host "could not reach bridge on $bridgeUrl : $($_.Exception.Message)"
    Write-Host 'Start Anton Code, then POST the config again (see README).'
}

Write-Host ''
Write-Host 'Done. Logs:'
Write-Host "  $logDir\lane-broker.log"
Write-Host "  $logDir\lane-keeper.log"
Write-Host 'Status: http://127.0.0.1:25889/status'
