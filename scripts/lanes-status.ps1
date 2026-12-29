$ErrorActionPreference = 'SilentlyContinue'
$root = Join-Path $env:USERPROFILE '.local\share\opencode'
$out = Join-Path $env:TEMP 'lanes-status.txt'
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('LANES  ' + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC')

function Get-LaneTag($lane) {
    if ($lane.parked_left_s -gt 0) { return 'parked, fresh in ' + [int]($lane.parked_left_s/60) + 'm ' + [int]($lane.parked_left_s % 60) + 's' }
    return 'ready'
}

try {
    $s = Invoke-RestMethod -Uri 'http://127.0.0.1:25889/status' -TimeoutSec 5
    $active = if ($s.active) { $s.active } else { 'none (next request falls through to the default route)' }
    $lines.Add('broker active: ' + $active + '   last_route=' + $s.last_route + '   connects=' + $s.connects + '   fallbacks=' + $s.fallbacks)
    foreach ($l in $s.lanes) {
        $lines.Add(('  {0,-8} {1,-8} {2,-24} hits={3} fails={4} exit={5} {6}' -f $l.id, $l.state, (Get-LaneTag $l), $l.hits, $l.fails, $l.exit_ip, $(if ($l.last_err) { 'err=' + $l.last_err } else { '' })))
    }
} catch {
    $lines.Add('lane-broker is not answering on 127.0.0.1:25889 (is it running?)')
}

try {
    $st = Get-Content (Join-Path $root 'lane-keeper-state.json') -Raw | ConvertFrom-Json
    $lct = try { [DateTimeOffset]::FromUnixTimeSeconds([long]$st.last_connect_at).UtcDateTime.ToString('HH:mm:ss') + 'Z' } catch { '?' }
    $lines.Add('keeper: default_ip=' + $st.default_ip + '  last_lane_connect=' + $lct)
} catch { $lines.Add('keeper state unreadable') }

try {
    $bridge = Get-Content (Join-Path $env:APPDATA 'ai.arcode.desktop.dev\opencode\bridge.json') -Raw | ConvertFrom-Json
    $cfg = Invoke-RestMethod -Uri ($bridge.url + '/_arcodeapp/egress/config') -TimeoutSec 5
    $enabled = (($cfg.config.proxies | Where-Object { $_.enabled } | ForEach-Object { $_.url }) -join ', ')
    $lines.Add('')
    $lines.Add('APP EGRESS  mode=' + $cfg.config.mode + ' method=' + $cfg.config.activeMethod + ' proxy=' + $enabled + '   (bridge ' + $bridge.url + ')')
    if ($cfg.config.mode -ne 'proxy-pool') { $lines.Add('  -> app is NOT on the broker. Run set_engine_broker.py to point it at proxy-pool.') }
} catch {
    $lines.Add('')
    $lines.Add('app bridge is not answering (is Anton Code running?)')
}

try {
    $ip = (Invoke-WebRequest -Uri 'https://api.ipify.org' -TimeoutSec 6 -UseBasicParsing).Content
    $lines.Add('default exit ip: ' + $ip)
} catch { $lines.Add('default exit ip: lookup failed') }

$lines.Add('')
$lines.Add('--- lane-keeper.log ---')
if (Test-Path (Join-Path $root 'log\lane-keeper.log')) { $lines.AddRange([string[]](Get-Content (Join-Path $root 'log\lane-keeper.log') -Tail 8)) }
$lines.Add('--- lane-broker.log ---')
if (Test-Path (Join-Path $root 'log\lane-broker.log')) { $lines.AddRange([string[]](Get-Content (Join-Path $root 'log\lane-broker.log') -Tail 6)) }
$lines | Set-Content -LiteralPath $out -Encoding UTF8
notepad.exe $out
