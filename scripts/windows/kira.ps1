<#
 Kira - native Windows control script (no Docker).
   .\scripts\windows\kira.ps1 build      compile the Rust services and the web dashboard
   .\scripts\windows\kira.ps1 init       create the bundled PostgreSQL cluster (once)
   .\scripts\windows\kira.ps1 start      start PostgreSQL, collector and API
   .\scripts\windows\kira.ps1 stop       stop everything
   .\scripts\windows\kira.ps1 status     show what is running and the collector counters
   .\scripts\windows\kira.ps1 doctor     diagnose why logs are not arriving (add -Fix to apply safe fixes)
   .\scripts\windows\kira.ps1 backup     dump the database to .runtime\backups (keeps the newest 14)
   .\scripts\windows\kira.ps1 restore -File <dump>   restore a backup (stops Kira's apps first)
   .\scripts\windows\kira.ps1 import -File <logs>   load old log files (.log / .gz) into the report history
   .\scripts\windows\kira.ps1 size       show disk use by folder and by database table
   .\scripts\windows\kira.ps1 compact    give freed database space back to Windows (stops Kira's apps first)
   .\scripts\windows\kira.ps1 update      [-Check] [-Force]   download and install the latest release (backs up first; -Check only looks)
   .\scripts\windows\kira.ps1 firewall   open 8080 and 5514 on Domain/Private profiles (run as Administrator)
   .\scripts\windows\kira.ps1 autostart  start Kira when this user logs on
   .\scripts\windows\kira.ps1 service    run Kira at boot as SYSTEM (admin shell; -Remove to undo)
 Works in Windows PowerShell 5.1 and PowerShell 7. Settings come from kira.env in the repository root.
#>
param([Parameter(Position = 0)][ValidateSet('build', 'init', 'start', 'stop', 'status', 'doctor', 'backup', 'restore', 'firewall', 'autostart', 'service', 'update', 'rollback', 'import', 'size', 'compact', 'verify', 'backup-schedule')][string]$Command = 'status', [switch]$Fix, [string]$File = '', [switch]$Check, [switch]$Force, [switch]$Remove, [string]$Package = '', [string]$Firewall = '', [string]$At = '')
$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Runtime = Join-Path $Root '.runtime'
$Logs = Join-Path $Runtime 'logs'
$Pids = Join-Path $Runtime 'pids'
$PgData = Join-Path $Runtime 'pgdata'
$EnvFile = Join-Path $Root 'kira.env'
$DbName = 'sfos'
$DbUser = 'kira'

function Read-KiraEnv {
    if (-not (Test-Path $EnvFile)) { throw "kira.env not found. Copy kira.env.example to kira.env and edit it." }
    $map = @{}
    foreach ($line in Get-Content $EnvFile) {
        $t = $line.Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { continue }
        $i = $t.IndexOf('=')
        if ($i -lt 1) { continue }
        $val = $t.Substring($i + 1)
        # Strip trailing inline comments (whitespace + #); a # without leading space stays part of the value.
        $val = ($val -replace '\s+#.*$', '').Trim()
        $map[$t.Substring(0, $i).Trim()] = $val
    }
    return $map
}

function Find-PgBin($cfg) {
    $candidates = @()
    if ($cfg['PG_BIN']) { $candidates += $cfg['PG_BIN'] }
    $onPath = Get-Command pg_ctl.exe -ErrorAction SilentlyContinue
    if ($onPath) { $candidates += (Split-Path $onPath.Source) }
    $globs = @(
        (Join-Path $Runtime 'postgres\*\bin'),
        'C:\Program Files\PostgreSQL\*\bin',
        'C:\Program Files (x86)\PostgreSQL\*\bin',
        'C:\PostgreSQL\*\bin',
        (Join-Path $env:USERPROFILE '*\.runtime\postgres\*\bin'),
        (Join-Path $env:USERPROFILE 'Documents\*\.runtime\postgres\*\bin')
    )
    foreach ($g in $globs) {
        $candidates += (Get-ChildItem -Path $g -Directory -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | ForEach-Object { $_.FullName })
    }
    foreach ($c in $candidates) { if ($c -and (Test-Path (Join-Path $c 'pg_ctl.exe'))) { Write-Host "Using PostgreSQL binaries in $c"; return $c } }
    throw @"
PostgreSQL binaries (pg_ctl.exe, initdb.exe) were not found.
Install PostgreSQL 16 or 17:   winget install PostgreSQL.PostgreSQL.17
then open a NEW PowerShell and run this again. If PostgreSQL is already somewhere else,
set PG_BIN=<folder containing pg_ctl.exe> in kira.env.
"@
}

function Get-DbPassword($cfg) {
    if ($cfg['DB_PASSWORD']) { return $cfg['DB_PASSWORD'] }
    $f = Join-Path $Runtime 'db.pass'
    if (Test-Path $f) { return (Get-Content $f -Raw).Trim() }
    return $null
}

function Test-PgRunning($pgBin) {
    & (Join-Path $pgBin 'pg_ctl.exe') -D $PgData status *> $null
    return ($LASTEXITCODE -eq 0)
}

function Get-KiraVersion {
    $log = Join-Path $Root 'CHANGELOG.md'
    if (Test-Path $log) {
        $m = Select-String -Path $log -Pattern '^## \[(\d+\.\d+\.\d+)\]' | Select-Object -First 1
        if ($m) { return $m.Matches[0].Groups[1].Value }
    }
    return '0.0.0'
}

function Stop-KiraProcess($name) {
    $pidFile = Join-Path $Pids "$name.pid"
    if (Test-Path $pidFile) {
        $p = [int](Get-Content $pidFile -Raw)
        $proc = Get-Process -Id $p -ErrorAction SilentlyContinue
        if ($proc -and $proc.ProcessName -like 'sfos-*') {
            Write-Host "Stopping $name (PID $p)"
            Stop-Process -Id $p -Force
        }
        Remove-Item $pidFile -Force
    }
}

# Keep the logs of the last 5 starts (name.out.log.1 is the newest old one).
function Move-OldLog($path) {
    if (-not (Test-Path $path) -or (Get-Item $path).Length -eq 0) { return }
    Remove-Item "$path.5" -Force -ErrorAction SilentlyContinue
    foreach ($i in 4..1) { if (Test-Path "$path.$i") { Move-Item "$path.$i" "$path.$($i + 1)" -Force } }
    Move-Item $path "$path.1" -Force
}

function Start-KiraProcess($name, $exe, $logBase) {
    $pidFile = Join-Path $Pids "$name.pid"
    if (Test-Path $pidFile) {
        $old = Get-Process -Id ([int](Get-Content $pidFile -Raw)) -ErrorAction SilentlyContinue
        if ($old -and $old.ProcessName -like 'sfos-*') { Write-Host "$name already running (PID $($old.Id))"; return }
    }
    foreach ($kind in 'out', 'err') { Move-OldLog (Join-Path $Logs "$logBase.$kind.log") }
    # Windows refuses the same file for stdout and stderr, so each gets its own log.
    $p = Start-Process -FilePath $exe -WorkingDirectory $Root -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $Logs "$logBase.out.log") `
        -RedirectStandardError (Join-Path $Logs "$logBase.err.log")
    Set-Content -Path $pidFile -Value $p.Id
    Write-Host "Started $name (PID $($p.Id)), logs: .runtime\logs\$logBase.*.log"
}

switch ($Command) {
    'build' {
        Push-Location $Root
        try {
            Write-Host '== cargo build --release' -ForegroundColor Cyan
            cargo build --release --locked
            if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
            Write-Host '== dashboard' -ForegroundColor Cyan
            npm --prefix web ci --no-audit --no-fund
            if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
            npm --prefix web run build
            if ($LASTEXITCODE -ne 0) { throw 'npm run build failed' }
            Write-Host 'Build finished.' -ForegroundColor Green
        } finally { Pop-Location }
    }

    'init' {
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        New-Item -ItemType Directory -Force $Runtime, $Logs, $Pids | Out-Null
        if (Test-Path (Join-Path $PgData 'PG_VERSION')) { Write-Host 'Database cluster already exists.'; break }
        $pw = $cfg['DB_PASSWORD']
        if (-not $pw) {
            $pw = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 28 | ForEach-Object { [char]$_ })
            Set-Content -Path (Join-Path $Runtime 'db.pass') -Value $pw -NoNewline
            Write-Host 'Generated a database password and saved it in .runtime\db.pass'
        }
        $pwFile = Join-Path $Runtime 'initdb.pw'
        Set-Content -Path $pwFile -Value $pw -NoNewline
        try {
            & (Join-Path $pgBin 'initdb.exe') -D $PgData -U $DbUser -A scram-sha-256 --pwfile=$pwFile -E UTF8
            if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }
        } finally { Remove-Item $pwFile -Force -ErrorAction SilentlyContinue }
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
        & (Join-Path $pgBin 'pg_ctl.exe') -D $PgData -l (Join-Path $Logs 'postgres.log') -o "-p $port -c listen_addresses=127.0.0.1" -w start
        $env:PGPASSWORD = $pw
        & (Join-Path $pgBin 'createdb.exe') -h 127.0.0.1 -p $port -U $DbUser $DbName
        & (Join-Path $pgBin 'pg_ctl.exe') -D $PgData -m fast -w stop
        Write-Host "Database initialised. Next: .\scripts\windows\kira.ps1 start" -ForegroundColor Green
    }

    'start' {
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        $pw = Get-DbPassword $cfg
        if (-not $pw -or -not (Test-Path (Join-Path $PgData 'PG_VERSION'))) { throw "Run '.\scripts\windows\kira.ps1 init' first." }
        $api = Join-Path $Root 'target\release\sfos-api.exe'
        $ingest = Join-Path $Root 'target\release\sfos-ingest.exe'
        if (-not (Test-Path $api) -or -not (Test-Path $ingest) -or -not (Test-Path (Join-Path $Root 'web\dist\index.html'))) {
            throw "Not built yet. Run '.\scripts\windows\kira.ps1 build' first."
        }
        New-Item -ItemType Directory -Force $Logs, $Pids | Out-Null
        Get-ChildItem $Logs -Filter 'postgres-*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -Skip 5 | Remove-Item -Force -ErrorAction SilentlyContinue
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }

        # Everything in kira.env becomes an environment variable for the child processes.
        foreach ($k in $cfg.Keys) { if ($cfg[$k] -ne '') { Set-Item -Path "Env:$k" -Value $cfg[$k] } }
        $env:DATABASE_URL = "postgres://${DbUser}@127.0.0.1:${port}/${DbName}"
        $env:DATABASE_PASSWORD = $pw
        $env:WEB_DIR = Join-Path $Root 'web\dist'
        $env:SPILL_DIR = Join-Path $Runtime 'spill'
        $hport = if ($cfg['HEALTH_ADDR']) { ($cfg['HEALTH_ADDR'] -split ':')[-1] } else { '8081' }
        $env:INGEST_METRICS_URL = "http://127.0.0.1:$hport/metrics"
        if (-not $env:RUST_LOG) { $env:RUST_LOG = 'info' }

        if (Test-PgRunning $pgBin) {
            Write-Host 'PostgreSQL already running.'
        } else {
            Write-Host 'Starting PostgreSQL...' -ForegroundColor Cyan
            # A fresh log file name per start avoids "Permission denied" when an old server still holds postgres.log
            $pgLog = Join-Path $Logs ('postgres-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
            & (Join-Path $pgBin 'pg_ctl.exe') -D $PgData -l $pgLog -o "-p $port -c listen_addresses=127.0.0.1" -w start
            if ($LASTEXITCODE -ne 0) {
                # A just-stopped server can still hold files for a moment (or antivirus scans them): retry once.
                Write-Warning 'PostgreSQL did not start; retrying in 5 seconds...'
                Start-Sleep -Seconds 5
                $pgLog = Join-Path $Logs ('postgres-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
                & (Join-Path $pgBin 'pg_ctl.exe') -D $PgData -l $pgLog -o "-p $port -c listen_addresses=127.0.0.1" -w start
                if ($LASTEXITCODE -ne 0) {
                    if (Test-Path $pgLog) { Get-Content $pgLog -Tail 15 | ForEach-Object { Write-Host "  pg: $_" -ForegroundColor Yellow } }
                    throw "PostgreSQL failed to start. See $pgLog. If it says 'Access is denied', run PowerShell as the same user that ran init, and exclude the .runtime folder from antivirus."
                }
            }
        }

        # The collector must really be up (metrics answer), not merely started: retry and show why it died.
        $hp = if ($cfg['HEALTH_ADDR']) { ($cfg['HEALTH_ADDR'] -split ':')[-1] } else { '8081' }
        for ($try = 1; $try -le 3; $try++) {
            Start-KiraProcess 'ingest' $ingest 'ingest'
            $up = $false
            for ($i = 0; $i -lt 180; $i++) {
                Start-Sleep -Milliseconds 500
                try { Invoke-RestMethod "http://127.0.0.1:$hp/metrics" -TimeoutSec 2 | Out-Null; $up = $true; break } catch { }
                $pidFile = Join-Path $Pids 'ingest.pid'
                $alive = (Test-Path $pidFile) -and (Get-Process -Id ([int](Get-Content $pidFile -Raw)) -ErrorAction SilentlyContinue)
                if (-not $alive) { break }
            }
            if ($up) { break }
            Write-Warning "Collector did not come up (attempt $try of 3). Log tails (tracing output is in ingest.out.log, crashes in ingest.err.log):"
            foreach ($lf in 'ingest.out.log', 'ingest.err.log') {
                $lp = Join-Path $Logs $lf
                Write-Host "  --- $lf" -ForegroundColor Yellow
                if (Test-Path $lp) { Get-Content $lp -Tail 12 | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow } }
            }
            $dead = (Test-Path $pidFile) -and -not (Get-Process -Id ([int](Get-Content $pidFile -Raw)) -ErrorAction SilentlyContinue)
            if ($dead) { Write-Host '  The collector process exited by itself (see logs above). If both logs are empty, run it in the foreground: .\target\release\sfos-ingest.exe' -ForegroundColor Yellow }
            else { Write-Host '  The collector was still starting (database busy or migrating) after 90 s; check ingest.out.log.' -ForegroundColor Yellow }
            Stop-KiraProcess 'ingest'
            Start-Sleep -Seconds 3
        }
        if (-not $up) { Write-Warning 'The collector could not be started. Fix the error above, then run start again.' }
        Start-KiraProcess 'api' $api 'api'

        $healthPort = ($env:API_ADDR -split ':')[-1]
        $ready = $false
        for ($i = 0; $i -lt 60; $i++) {
            try { Invoke-RestMethod "http://127.0.0.1:$healthPort/healthz" -TimeoutSec 2 | Out-Null; $ready = $true; break } catch { Start-Sleep -Milliseconds 500 }
        }
        if (-not $ready) { Write-Warning "API did not answer on port $healthPort. Check .runtime\logs\api.err.log"; break }
        $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
        if (-not $ip) { $ip = 'localhost' }
        Write-Host ''
        Write-Host '=== Kira is running ===' -ForegroundColor Green
        Write-Host "Dashboard : http://${ip}:${healthPort}   (sign in as $($cfg['ADMIN_USERNAME']))"
        Write-Host "Syslog    : udp/tcp ${ip}:$(($env:SYSLOG_UDP_ADDR -split ':')[-1])  (Sophos > System > Logging > Syslog servers)"
        Write-Host "Collector : http://${ip}:$(($env:HEALTH_ADDR -split ':')[-1])/metrics"
    }

    'stop' {
        $cfg = Read-KiraEnv
        Stop-KiraProcess 'api'
        Stop-KiraProcess 'ingest'
        $pgBin = Find-PgBin $cfg
        if (Test-PgRunning $pgBin) {
            Write-Host 'Stopping PostgreSQL'
            & (Join-Path $pgBin 'pg_ctl.exe') -D $PgData -m fast -w stop
        }
        Write-Host 'Stopped.' -ForegroundColor Green
    }

    'status' {
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        Write-Host ("PostgreSQL : " + $(if (Test-PgRunning $pgBin) { 'running' } else { 'stopped' }))
        foreach ($n in 'ingest', 'api') {
            $f = Join-Path $Pids "$n.pid"
            $p = if (Test-Path $f) { Get-Process -Id ([int](Get-Content $f -Raw)) -ErrorAction SilentlyContinue } else { $null }
            Write-Host ("{0,-11}: {1}" -f $n, $(if ($p) { "running (PID $($p.Id))" } else { 'stopped' }))
        }
        $hp = if ($cfg['HEALTH_ADDR']) { ($cfg['HEALTH_ADDR'] -split ':')[-1] } else { '8081' }
        try { (Invoke-RestMethod "http://127.0.0.1:$hp/metrics" -TimeoutSec 3) | ConvertTo-Json -Compress | Write-Host } catch { Write-Host 'collector metrics unavailable' }
    }

    'doctor' {
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        $problems = New-Object System.Collections.ArrayList
        function Ok($m) { Write-Host "  [ OK ] $m" -ForegroundColor Green }
        function Bad($m, $fix) { Write-Host "  [FAIL] $m" -ForegroundColor Red; if ($fix) { Write-Host "         -> $fix" -ForegroundColor Yellow }; [void]$problems.Add($m) }
        function Warn($m, $fix) { Write-Host "  [WARN] $m" -ForegroundColor Yellow; if ($fix) { Write-Host "         -> $fix" -ForegroundColor Yellow } }
        $sysPort = if ($cfg['SYSLOG_UDP_ADDR']) { ($cfg['SYSLOG_UDP_ADDR'] -split ':')[-1] } else { '5514' }
        $hp = if ($cfg['HEALTH_ADDR']) { ($cfg['HEALTH_ADDR'] -split ':')[-1] } else { '8081' }

        Write-Host "`n1. Services"
        if (Test-PgRunning $pgBin) { Ok 'PostgreSQL is running' } else { Bad 'PostgreSQL is stopped' "run: .\scripts\windows\kira.ps1 start" }
        foreach ($n in 'ingest', 'api') {
            $f = Join-Path $Pids "$n.pid"
            $p = if (Test-Path $f) { Get-Process -Id ([int](Get-Content $f -Raw)) -ErrorAction SilentlyContinue } else { $null }
            if ($p) { Ok "$n is running (PID $($p.Id))" } else { Bad "$n is not running" "run: .\scripts\windows\kira.ps1 start (details: .runtime\logs\$n*.err.log)" }
        }

        Write-Host "`n2. Ports on this PC"
        # A collector that was just (re)started needs a few seconds before it listens.
        $udp = $null
        for ($w = 0; $w -lt 6 -and -not $udp; $w++) { $udp = Get-NetUDPEndpoint -LocalPort ([int]$sysPort) -ErrorAction SilentlyContinue; if (-not $udp) { Start-Sleep -Seconds 2 } }
        if ($udp) { Ok "UDP $sysPort is listening (PID $(($udp | Select-Object -First 1).OwningProcess))" } else { Bad "UDP $sysPort is not listening" 'start Kira, or another program may own the port: Get-NetUDPEndpoint -LocalPort 5514' }
        $tcp = Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue
        if ($tcp) { Ok 'Dashboard TCP 8080 is listening' } else { Bad 'Dashboard TCP 8080 is not listening' 'start Kira and check .runtime\logs\api.err.log' }

        Write-Host "`n3. Windows Firewall and network profile"
        $prof = Get-NetConnectionProfile -ErrorAction SilentlyContinue
        foreach ($c in $prof) {
            if ($c.NetworkCategory -eq 'Public') { Warn "Network '$($c.Name)' is Public - Kira's rules only apply to Domain/Private" "Settings > Network & internet > set the network profile to Private (or: Set-NetConnectionProfile -InterfaceIndex $($c.InterfaceIndex) -NetworkCategory Private as Administrator)" }
            else { Ok "Network '$($c.Name)' profile: $($c.NetworkCategory)" }
        }
        $rules = Get-NetFirewallRule -DisplayName 'Kira*' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' }
        if ($rules.Count -ge 3) { Ok "$($rules.Count) Kira firewall rules are enabled" } else { Bad 'Kira firewall rules are missing or disabled' "run as Administrator: .\scripts\windows\kira.ps1 firewall (or: kira.ps1 doctor -Fix)" }

        Write-Host "`n4. Is data arriving? (two samples, 10 s apart)"
        $m1 = $null; $m2 = $null
        function Get-UdpErrors { try { $l = netstat -s -p udp 2>$null | Select-String 'Receive Errors'; if ($l) { return [int64](($l.ToString() -split '=')[-1].Trim()) } } catch { }; return $null }
        $u1 = Get-UdpErrors
        try { $m1 = Invoke-RestMethod "http://127.0.0.1:$hp/metrics" -TimeoutSec 3; Start-Sleep -Seconds 10; $m2 = Invoke-RestMethod "http://127.0.0.1:$hp/metrics" -TimeoutSec 3 } catch { Bad 'collector metrics unavailable (collector not running?)' 'run: .\scripts\windows\kira.ps1 start' }
        $u2 = Get-UdpErrors
        if ($m2 -and $null -ne $u1 -and $null -ne $u2) {
            # The Windows counter is cumulative since boot for ALL programs, so only growth during the test matters.
            if (($u2 - $u1) -gt 0) { Bad ("Windows dropped {0} UDP datagrams in the last 10 s (receive buffer full)" -f ($u2 - $u1)) 'raise UDP_RCVBUF_MB in kira.env and restart, or send syslog over TCP from Sophos' } else { Ok 'No UDP datagrams dropped by Windows during the test' }
        }
        if ($m2) {
            Write-Host ("  datagrams={0} parsed={1} rejected={2} denied_sources={3} written={4} db_errors={5} dropped={6} queue={7}%" -f $m2.datagrams, $m2.parsed, $m2.rejected, $m2.denied_sources, $m2.written, $m2.db_errors, $m2.dropped, [math]::Round($m2.queue_utilization_percent))
            if ($m2.datagrams -eq 0 -and $m2.lines -eq 0) { Bad 'Nothing has ever reached the collector' "check firewall rules above, the Sophos syslog server entry (this PC's IP, port $sysPort, UDP, 'Device standard'), and that logging is enabled on the firewall rules" }
            elseif (($m2.datagrams + $m2.lines) -le ($m1.datagrams + $m1.lines)) { Warn 'No new syslog in the last 10 s' 'Sophos may be idle, or sending stopped; generate traffic and re-run' } else { Ok 'Syslog is arriving' }
            if ($m2.denied_sources -gt 0) { Bad "$($m2.denied_sources) datagrams from sources not in ALLOWED_SOURCES" 'edit kira.env: add the Sophos IP to ALLOWED_SOURCES (or leave empty), then stop/start' }
            if ($m2.rejected -gt 0 -and $m2.parsed -eq 0) { Bad 'Logs arrive but none can be parsed' "set Sophos syslog format to 'Device standard'" }
            if ($m2.db_errors -gt 0 -or $m2.dropped -gt 0) { Bad "database errors=$($m2.db_errors), dropped=$($m2.dropped)" 'see section 6 for the error lines; check disk space' }
            elseif ($m2.written -gt $m1.written) { Ok 'Events are being written to the database' }
        }

        Write-Host "`n5. Newest stored event"
        $psql = Join-Path $pgBin 'psql.exe'
        $pw = Get-DbPassword $cfg
        if ((Test-Path $psql) -and $pw) {
            $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
            $env:PGPASSWORD = $pw
            $r = & $psql -h 127.0.0.1 -p $port -U $DbUser -d $DbName -Atc "SELECT now() - max(ts), max(ts) FROM events" 2>&1
            Write-Host "  age / timestamp: $r"
            if ($r -match '^-') { Warn 'Newest event is in the FUTURE: firewall clock or time zone differs from Kira' 'set DEFAULT_TZ_OFFSET_MINUTES in kira.env (e.g. 300 for UTC+5) and fix the firewall time zone' }
            Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
        } else { Warn 'psql or database password not found; skipped' }

        Write-Host "`n6. Recent errors in logs"
        $hits = Get-ChildItem $Logs -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(ingest|api)\.(out|err)\.log$' } | ForEach-Object { Select-String -Path $_.FullName -Pattern 'ERROR|WARN|failed|panick|cannot bind|dropp|retrying' | Select-Object -Last 4 }
        if ($hits) { $hits | ForEach-Object { Write-Host "  $($_.Filename): $($_.Line.Substring(0, [math]::Min(200, $_.Line.Length)))" -ForegroundColor Yellow } } else { Ok 'no recent errors' }
        $cidr = Get-ChildItem $Logs -Filter 'ingest*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 2 | ForEach-Object { Select-String -Path $_.FullName -Pattern 'invalid CIDR' | Select-Object -Last 1 }
        if ($cidr) { Bad 'kira.env has an invalid ALLOWED_SOURCES value, so the collector refuses to start' 'edit kira.env: ALLOWED_SOURCES must be IPs/CIDRs separated by commas (e.g. 172.16.0.210), then run kira.ps1 start' }
        $d = Get-PSDrive -Name ($Root.Substring(0, 1)) -ErrorAction SilentlyContinue
        if ($d -and $d.Free -lt 2GB) { Bad ("only {0:N1} GB free on {1}:" -f ($d.Free / 1GB), $d.Name) 'free disk space; PostgreSQL stops writing when the disk is full' }

        Write-Host ''
        if ($problems.Count -eq 0) { Write-Host 'No blocking problem found.' -ForegroundColor Green }
        else {
            Write-Host "$($problems.Count) problem(s) found." -ForegroundColor Red
            if ($Fix) {
                Write-Host 'Applying safe fixes: start missing services, open firewall (if Administrator)...'
                & $PSCommandPath start
                $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                if ($admin) { & $PSCommandPath firewall } else { Write-Warning 'Not Administrator: firewall rules were not changed. Re-run in an Administrator PowerShell.' }
            } else { Write-Host 'Run again with -Fix to restart services and open the firewall.' }
        }
    }

    'backup' {
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        if (-not (Test-PgRunning $pgBin)) { throw 'PostgreSQL is not running. Run: .\scripts\windows\kira.ps1 start' }
        $dir = Join-Path $Runtime 'backups'
        New-Item -ItemType Directory -Force $dir | Out-Null
        $out = Join-Path $dir ('kira-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.dump')
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
        $env:PGPASSWORD = Get-DbPassword $cfg
        & (Join-Path $pgBin 'pg_dump.exe') -h 127.0.0.1 -p $port -U $DbUser -d $DbName -Fc -f $out
        $code = $LASTEXITCODE
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
        if ($code -ne 0) { Remove-Item $out -ErrorAction SilentlyContinue; throw 'pg_dump failed' }
        Get-ChildItem $dir -Filter 'kira-*.dump' | Sort-Object LastWriteTime -Descending | Select-Object -Skip $(if ($cfg['BACKUP_KEEP'] -match '^\d+$' -and [int]$cfg['BACKUP_KEEP'] -ge 1) { [int]$cfg['BACKUP_KEEP'] } else { 14 }) | Remove-Item -Force
        Write-Host ("Backup written: {0} ({1:N1} MB)" -f $out, ((Get-Item $out).Length / 1MB)) -ForegroundColor Green
        Write-Host 'Copy it to another disk or machine; a backup on the same disk does not survive disk failure.'
    }
    'verify' {
        # Prove the newest backup can really be restored: restore it into a scratch database and count the data.
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        if (-not (Test-PgRunning $pgBin)) { throw 'PostgreSQL is not running. Run: .\scripts\windows\kira.ps1 start' }
        $dump = if ($File) { Get-Item $File } else { Get-ChildItem (Join-Path $Runtime 'backups') -Filter 'kira-*.dump' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 }
        if (-not $dump) { throw 'No backup found. Run: .\scripts\windows\kira.ps1 backup' }
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
        $env:PGPASSWORD = Get-DbPassword $cfg
        try {
            $common = @('-h', '127.0.0.1', '-p', $port, '-U', $DbUser)
            & (Join-Path $pgBin 'dropdb.exe') @common --if-exists kira_verify | Out-Null
            & (Join-Path $pgBin 'createdb.exe') @common kira_verify
            if ($LASTEXITCODE -ne 0) { throw 'cannot create the scratch database' }
            & (Join-Path $pgBin 'pg_restore.exe') @common -d kira_verify --no-owner $dump.FullName 2>&1 | Out-Null
            $tables = (& (Join-Path $pgBin 'psql.exe') @common -d kira_verify -At -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").Trim()
            $tenants = (& (Join-Path $pgBin 'psql.exe') @common -d kira_verify -At -c 'SELECT count(*) FROM tenants').Trim()
            if ([int]$tables -lt 10 -or [int]$tenants -lt 1) { throw "The backup restored but looks empty (tables: $tables, firewalls: $tenants)." }
            Write-Host ("Backup OK: {0} restores cleanly ({1} tables, {2} firewall(s))." -f $dump.Name, $tables, $tenants) -ForegroundColor Green
        } finally {
            & (Join-Path $pgBin 'dropdb.exe') -h 127.0.0.1 -p $port -U $DbUser --if-exists kira_verify 2>&1 | Out-Null
            Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
        }
    }
    'backup-schedule' {
        if ($Remove) { schtasks /Delete /F /TN 'KiraBackup' | Out-Host; Write-Host 'Daily backup removed.'; return }
        if ($At -notmatch '^([01]\d|2[0-3]):[0-5]\d$') { throw 'Usage: .\scripts\windows\kira.ps1 backup-schedule -At 02:00   (remove with -Remove)' }
        $action = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" backup"
        schtasks /Create /F /SC DAILY /ST $At /RL LIMITED /TN 'KiraBackup' /TR $action | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'schtasks could not create the backup task.' }
        Write-Host "A backup runs every day at $At (keeps the newest BACKUP_KEEP files). Run 'verify' now and then to prove one restores." -ForegroundColor Green
    }
    'restore' {
        if (-not $File -or -not (Test-Path $File)) { throw 'Usage: .\scripts\windows\kira.ps1 restore -File .runtime\backups\kira-YYYYMMDD-HHMMSS.dump' }
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        if (-not (Test-PgRunning $pgBin)) { throw 'PostgreSQL is not running. Run: .\scripts\windows\kira.ps1 start, then stop Kira apps and retry' }
        Stop-KiraProcess 'api'
        Stop-KiraProcess 'ingest'
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
        $env:PGPASSWORD = Get-DbPassword $cfg
        & (Join-Path $pgBin 'pg_restore.exe') -h 127.0.0.1 -p $port -U $DbUser -d $DbName --clean --if-exists --no-owner $File
        $code = $LASTEXITCODE
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
        if ($code -gt 1) { throw "pg_restore failed (exit $code)" }
        Write-Host 'Restore finished. Start Kira again: .\scripts\windows\kira.ps1 start' -ForegroundColor Green
    }
    'size' {
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        if (-not (Test-PgRunning $pgBin)) { throw 'PostgreSQL is not running. Run: .\scripts\windows\kira.ps1 start' }
        $folders = @(Get-ChildItem $Runtime -Directory) + @(Get-Item (Join-Path $Root 'kira_reports') -ErrorAction SilentlyContinue)
        foreach ($dir in $folders) {
            $sum = (Get-ChildItem $dir.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
            Write-Host ('{0,10:N0} MB  {1}' -f ($sum / 1MB), $dir.Name)
        }
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
        $env:PGPASSWORD = Get-DbPassword $cfg
        $sql = "SELECT coalesce(p.relname, c.relname) AS table_name, pg_size_pretty(sum(pg_total_relation_size(c.oid))) AS size FROM pg_class c LEFT JOIN pg_inherits i ON i.inhrelid = c.oid LEFT JOIN pg_class p ON p.oid = i.inhparent WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace GROUP BY 1 ORDER BY sum(pg_total_relation_size(c.oid)) DESC LIMIT 12"
        & (Join-Path $pgBin 'psql.exe') -h 127.0.0.1 -p $port -U $DbUser -d $DbName -c $sql
        $code = $LASTEXITCODE
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
        if ($code -ne 0) { throw "psql failed (exit $code)" }
    }
    'compact' {
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        if (-not (Test-PgRunning $pgBin)) { throw 'PostgreSQL is not running. Run: .\scripts\windows\kira.ps1 start' }
        Write-Host 'Stopping Kira while the database is compacted. Logs sent during this time are lost (UDP).'
        Stop-KiraProcess 'api'
        Stop-KiraProcess 'ingest'
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
        $env:PGPASSWORD = Get-DbPassword $cfg
        & (Join-Path $pgBin 'vacuumdb.exe') -h 127.0.0.1 -p $port -U $DbUser -d $DbName --full --analyze
        $code = $LASTEXITCODE
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
        if ($code -ne 0) { throw "vacuumdb failed (exit $code). It needs free disk space about the size of the largest table." }
        Write-Host 'Done. Start Kira again: .\scripts\windows\kira.ps1 start' -ForegroundColor Green
    }
    'import' {
        if (-not $File -or -not (Test-Path $File)) { throw 'Usage: .\scripts\windows\kira.ps1 import -File C:\logs\*.log.gz [-Firewall <name>]' }
        $cfg = Read-KiraEnv
        $pgBin = Find-PgBin $cfg
        if (-not (Test-PgRunning $pgBin)) { throw 'PostgreSQL is not running. Run: .\scripts\windows\kira.ps1 start' }
        $ingest = Join-Path $Root 'target\release\sfos-ingest.exe'
        $files = @(Get-ChildItem -Path $File -File | Sort-Object Name | ForEach-Object { $_.FullName })
        $port = if ($cfg['PG_PORT']) { $cfg['PG_PORT'] } else { '55432' }
        foreach ($k in $cfg.Keys) { if ($cfg[$k] -ne '') { Set-Item -Path "Env:$k" -Value $cfg[$k] } }
        $env:DATABASE_URL = "postgres://${DbUser}@127.0.0.1:${port}/${DbName}"
        $env:DATABASE_PASSWORD = Get-DbPassword $cfg
        $extra = if ($Firewall) { @('--firewall', $Firewall) } else { @() }
        & $ingest import-logs @extra @files
        if ($LASTEXITCODE -ne 0) { throw "Import failed (exit $LASTEXITCODE); nothing was imported" }
    }

    'firewall' {
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $admin) { throw 'Run this in an Administrator PowerShell.' }
        $rules = @(
            @{ n = 'Kira Dashboard 8080'; p = 'TCP'; port = 8080 },
            @{ n = 'Kira Syslog UDP 5514'; p = 'UDP'; port = 5514 },
            @{ n = 'Kira Syslog TCP 5514'; p = 'TCP'; port = 5514 }
        )
        foreach ($r in $rules) {
            Remove-NetFirewallRule -DisplayName $r.n -ErrorAction SilentlyContinue
            # Domain and Private only: never the Public profile.
            New-NetFirewallRule -DisplayName $r.n -Direction Inbound -Action Allow -Protocol $r.p -LocalPort $r.port -Profile Domain, Private | Out-Null
            Write-Host "Opened $($r.p) $($r.port) (Domain, Private)"
        }
        Write-Host 'Tip: restrict the syslog rules to the firewall address with -RemoteAddress in the Windows Firewall console.'
    }

    'update' {
        $cur = Get-KiraVersion
        $work = Join-Path $Runtime 'update'
        if ($Package) {
            # Offline install from a downloaded release zip.
            if (-not (Test-Path $Package)) { throw "Package not found: $Package" }
            $latest = 'from package'
            $zip = (Resolve-Path $Package).Path
            Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
            New-Item -ItemType Directory -Force $work | Out-Null
        } else {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $hdr = @{ 'User-Agent' = 'kira-updater'; 'Accept' = 'application/vnd.github+json' }
            # UPDATE_CHANNEL=stable only offers releases that are at least UPDATE_SOAK_DAYS (default 7) old.
            $chan = [string](Read-KiraEnv)['UPDATE_CHANNEL']; $soak = 7
            if ([int]::TryParse([string](Read-KiraEnv)['UPDATE_SOAK_DAYS'], [ref]$soak) -eq $false) { $soak = 7 }
            try {
                if ($chan -eq 'stable') {
                    $all = Invoke-RestMethod -Uri 'https://api.github.com/repos/testuser406/kira/releases?per_page=30' -Headers $hdr -TimeoutSec 30
                    $rel = $all | Where-Object { -not $_.draft -and -not $_.prerelease -and ([datetime]$_.published_at) -lt (Get-Date).AddDays(-$soak) } | Select-Object -First 1
                    if (-not $rel) { throw "No release is older than $soak days yet." }
                    Write-Host "Channel: stable (releases at least $soak days old)"
                } else {
                    $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/testuser406/kira/releases/latest' -Headers $hdr -TimeoutSec 30
                }
            }
            catch { throw "Could not find an update on GitHub: $($_.Exception.Message)" }
            $latest = ($rel.tag_name -replace '^v', '')
            Write-Host "Installed: $cur   Latest: $latest"
            if ([version]$latest -le [version]$cur) { Write-Host 'Kira is up to date.' -ForegroundColor Green; break }
            Write-Host "Update available: $cur -> $latest" -ForegroundColor Yellow
            if ($Check) { Write-Host 'Run: .\scripts\windows\kira.ps1 update   to install it.'; break }
            if ((Test-Path (Join-Path $Root '.git')) -and -not $Force) {
                throw 'This folder is a git checkout. Update it with git pull and kira.ps1 build, or pass -Force to replace it with the release package.'
            }
            $asset = $rel.assets | Where-Object { $_.name -like '*windows-x64.zip' } | Select-Object -First 1
            if (-not $asset) { throw 'The latest release has no Windows package.' }

            Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
            New-Item -ItemType Directory -Force $work | Out-Null
            $zip = Join-Path $work $asset.name
            Write-Host "Downloading $($asset.name) ($([math]::Round($asset.size / 1MB, 1)) MB) ..." -ForegroundColor Cyan
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -Headers @{ 'User-Agent' = 'kira-updater' } -UseBasicParsing -TimeoutSec 900
            if ((Get-Item $zip).Length -ne $asset.size) { throw 'The download is incomplete (size mismatch). Nothing was changed; run update again.' }
            $sumAsset = $rel.assets | Where-Object { $_.name -eq "$($asset.name).sha256" } | Select-Object -First 1
            if ($sumAsset) {
                $sumFile = Join-Path $work $sumAsset.name
                Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumFile -Headers @{ 'User-Agent' = 'kira-updater' } -UseBasicParsing -TimeoutSec 60
                $want = ((Get-Content $sumFile -Raw).Trim() -split '\s+')[0]
                if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $want) { throw 'The download does not match its published checksum. Nothing was changed.' }
            }
        }
        Expand-Archive -Path $zip -DestinationPath $work -Force
        $pkg = Get-ChildItem $work -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'target\release\sfos-api.exe') } | Select-Object -First 1
        if (-not $pkg) { throw 'The package has an unexpected layout. Nothing was changed.' }

        # Back up the database first; a failed backup stops the update.
        $cfg = Read-KiraEnv
        $pgUp = $false
        try { $pgUp = Test-PgRunning (Find-PgBin $cfg) } catch { $pgUp = $false }
        if ($pgUp) {
            Write-Host '== backup before update' -ForegroundColor Cyan
            & $PSCommandPath backup
        } else {
            Write-Host 'PostgreSQL is not running, skipping the backup.' -ForegroundColor Yellow
        }

        $wasRunning = [bool](Get-Process -Name 'sfos-api' -ErrorAction SilentlyContinue)
        Write-Host '== stopping Kira' -ForegroundColor Cyan
        & $PSCommandPath stop
        Start-Sleep -Seconds 2

        # Keep the old program files so a bad release can be undone by copying them back.
        $prev = Join-Path $Runtime 'previous'
        Remove-Item $prev -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force (Join-Path $prev 'target\release'), (Join-Path $prev 'web'), (Join-Path $prev 'scripts') | Out-Null
        Copy-Item $PSCommandPath (Join-Path $prev 'scripts\kira.ps1') -Force
        foreach ($f in 'sfos-api.exe', 'sfos-ingest.exe') {
            $old = Join-Path $Root "target\release\$f"
            if (Test-Path $old) { Copy-Item $old (Join-Path $prev 'target\release') -Force }
        }
        $dist = Join-Path $Root 'web\dist'
        if (Test-Path $dist) { Copy-Item $dist (Join-Path $prev 'web\dist') -Recurse -Force }

        Write-Host "== installing $latest" -ForegroundColor Cyan
        New-Item -ItemType Directory -Force (Join-Path $Root 'target\release'), (Join-Path $Root 'web') | Out-Null
        Copy-Item (Join-Path $pkg.FullName 'target\release\*.exe') (Join-Path $Root 'target\release') -Force
        Remove-Item $dist -Recurse -Force -ErrorAction SilentlyContinue
        Copy-Item (Join-Path $pkg.FullName 'web\dist') $dist -Recurse
        foreach ($f in 'kira.env.example', 'README.md', 'CHANGELOG.md') {
            $src = Join-Path $pkg.FullName $f
            if (Test-Path $src) { Copy-Item $src $Root -Force }
        }
        if (Test-Path (Join-Path $pkg.FullName 'docs')) {
            Remove-Item (Join-Path $Root 'docs') -Recurse -Force -ErrorAction SilentlyContinue
            Copy-Item (Join-Path $pkg.FullName 'docs') (Join-Path $Root 'docs') -Recurse
        }
        # kira.env and .runtime (database, logs, backups) are never touched. The script goes last
        # because it is the file currently running.
        Copy-Item (Join-Path $pkg.FullName 'scripts\windows\kira.ps1') (Join-Path $Root 'scripts\windows\kira.ps1') -Force
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue

        Write-Host "Kira $latest installed. Database migrations run automatically when it starts." -ForegroundColor Green
        Write-Host 'New settings are listed in kira.env.example and CHANGELOG.md; your kira.env was left as it is.'
        Write-Host 'Previous version kept in .runtime\previous; backup in .runtime\backups.'
        if ($wasRunning) {
            Write-Host '== starting Kira' -ForegroundColor Cyan
            & (Join-Path $Root 'scripts\windows\kira.ps1') start
        } else {
            Write-Host 'Kira was not running; start it with: .\scripts\windows\kira.ps1 start'
        }
    }
    'rollback' {
        # Put back the program files saved by the last update. The database is kept: restore a backup separately if needed.
        $prev = Join-Path $Runtime 'previous'
        if (-not (Test-Path (Join-Path $prev 'target\release\sfos-api.exe'))) { throw 'There is no previous version to go back to.' }
        $wasRunning = [bool](Get-Process -Name 'sfos-api' -ErrorAction SilentlyContinue)
        & $PSCommandPath stop
        Start-Sleep -Seconds 2
        Copy-Item (Join-Path $prev 'target\release\*.exe') (Join-Path $Root 'target\release') -Force
        if (Test-Path (Join-Path $prev 'web\dist')) {
            Remove-Item (Join-Path $Root 'web\dist') -Recurse -Force -ErrorAction SilentlyContinue
            Copy-Item (Join-Path $prev 'web\dist') (Join-Path $Root 'web\dist') -Recurse
        }
        $oldScript = Join-Path $prev 'scripts\kira.ps1'
        if (Test-Path $oldScript) { Copy-Item $oldScript (Join-Path $Root 'scripts\windows\kira.ps1') -Force }
        Write-Host 'Previous version restored.' -ForegroundColor Green
        if ($wasRunning) { & (Join-Path $Root 'scripts\windows\kira.ps1') start }
    }

    'autostart' {
        $script = Join-Path $PSScriptRoot 'kira.ps1'
        $action = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`" start"
        schtasks /Create /F /SC ONLOGON /RL LIMITED /TN 'Kira' /TR $action | Out-Host
        Write-Host "Kira will start when $env:USERNAME logs on. Remove with: schtasks /Delete /TN Kira /F"
    }
    'service' {
        # Boot-time start without anyone logged in: a scheduled task running as SYSTEM (no extra tools needed).
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $admin) { throw 'Run this from an elevated (Administrator) PowerShell.' }
        if ($Remove) {
            schtasks /Delete /F /TN 'KiraService' | Out-Host
            Write-Host 'Kira boot service removed.'
        } else {
            $script = Join-Path $PSScriptRoot 'kira.ps1'
            $action = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`" start"
            schtasks /Create /F /SC ONSTART /RU SYSTEM /RL HIGHEST /TN 'KiraService' /TR $action | Out-Host
            if ($LASTEXITCODE -ne 0) { throw 'schtasks could not create the boot task.' }
            Write-Host 'Kira will start at boot as SYSTEM, before anyone logs on. Remove with: kira.ps1 service -Remove'
        }
    }
}
