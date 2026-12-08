#!/usr/bin/env bash
# Kira on Linux without Docker: own PostgreSQL cluster in .runtime/, collector + API as background processes.
# Same commands as scripts/windows/kira.ps1:
#   build | init | start | stop | status | logs | backup | verify | backup-schedule HH:MM|remove | restore FILE | size | compact | update | service install|remove
# Needs PostgreSQL server binaries (apt install postgresql, or set PG_BIN), curl, and a non-root user.
# Settings live in kira.env next to this repository (copy kira.env.example).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUNTIME="$ROOT/.runtime"
LOGS="$RUNTIME/logs"; PIDS="$RUNTIME/pids"; PGDATA="$RUNTIME/pgdata"
DB_NAME=sfos; DB_USER=kira
BIN="${KIRA_BIN_DIR:-$ROOT/target/release}"   # KIRA_BIN_DIR=target/debug for a debug build
ENV_FILE="$ROOT/kira.env"

die() { echo "ERROR: $*" >&2; exit 1; }
say() { printf '\033[36m%s\033[0m\n' "$*"; }

load_env() {
  [ -f "$ENV_FILE" ] || die "kira.env not found. Copy kira.env.example to kira.env and edit it."
  local line key val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in ''|'#'*) continue ;; esac
    key="${line%%=*}"; val="${line#*=}"
    [ "$key" = "$line" ] && continue
    key="${key%"${key##*[![:space:]]}"}"
    val="$(printf '%s' "$val" | sed -E 's/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//')"   # inline comments
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    [ -n "$val" ] && export "$key=$val"
  done < "$ENV_FILE"
  PG_PORT="${PG_PORT:-55432}"
}

find_pg() {
  local c
  for c in "${PG_BIN:-}" "$(dirname "$(command -v pg_ctl 2>/dev/null || echo /nonexistent/x)")" \
           $(ls -d /usr/lib/postgresql/*/bin /usr/pgsql-*/bin /opt/homebrew/opt/postgresql*/bin /usr/local/opt/postgresql*/bin 2>/dev/null | sort -r); do
    [ -n "$c" ] && [ -x "$c/pg_ctl" ] && { PGBIN="$c"; return; }
  done
  die "PostgreSQL server binaries not found. Install them (Debian/Ubuntu: sudo apt install postgresql; RHEL: dnf install postgresql-server) or set PG_BIN in kira.env."
}

db_password() {
  if [ -n "${DB_PASSWORD:-}" ]; then printf '%s' "$DB_PASSWORD"
  elif [ -f "$RUNTIME/db.pass" ]; then tr -d '\n' < "$RUNTIME/db.pass"; fi
}

pg_running() { "$PGBIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1; }

psql_run() { PGPASSWORD="$(db_password)" "$PGBIN/psql" -h 127.0.0.1 -p "$PG_PORT" -U "$DB_USER" -d "$DB_NAME" "$@"; }

pid_alive() { [ -f "$PIDS/$1.pid" ] && kill -0 "$(cat "$PIDS/$1.pid")" 2>/dev/null; }

stop_proc() {
  local n="$1"
  if pid_alive "$n"; then
    local p; p="$(cat "$PIDS/$n.pid")"; echo "Stopping $n (PID $p)"; kill "$p" 2>/dev/null || true
    for _ in $(seq 1 40); do kill -0 "$p" 2>/dev/null || break; sleep 0.5; done
    kill -9 "$p" 2>/dev/null || true
  fi
  rm -f "$PIDS/$n.pid"
}

rotate_log() {  # keep the last 5 starts
  local f="$1" i; [ -s "$f" ] || return 0
  rm -f "$f.5"; for i in 4 3 2 1; do [ -f "$f.$i" ] && mv "$f.$i" "$f.$((i+1))"; done; mv "$f" "$f.1"
}

start_proc() {
  local n="$1" exe="$2"
  if pid_alive "$n"; then echo "$n already running (PID $(cat "$PIDS/$n.pid"))"; return; fi
  rotate_log "$LOGS/$n.log"
  ( cd "$ROOT" && nohup "$exe" >> "$LOGS/$n.log" 2>&1 </dev/null & echo $! > "$PIDS/$n.pid" )
  echo "Started $n (PID $(cat "$PIDS/$n.pid")), log: .runtime/logs/$n.log"
}

port_of() { echo "${1##*:}"; }

cmd_build() {
  cd "$ROOT"
  say "== cargo build --release"; cargo build --release --locked
  say "== dashboard"; npm --prefix web ci --no-audit --no-fund; npm --prefix web run build
  echo "Build finished."
}

cmd_init() {
  load_env; find_pg
  mkdir -p "$LOGS" "$PIDS" "$RUNTIME/run"
  [ -f "$PGDATA/PG_VERSION" ] && { echo "Database cluster already exists."; return; }
  local pw="${DB_PASSWORD:-}"
  if [ -z "$pw" ]; then
    pw="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
    ( umask 077; printf '%s' "$pw" > "$RUNTIME/db.pass" )
    echo "Generated a database password and saved it in .runtime/db.pass"
  fi
  local pwf="$RUNTIME/initdb.pw"; ( umask 077; printf '%s' "$pw" > "$pwf" )
  "$PGBIN/initdb" -D "$PGDATA" -U "$DB_USER" -A scram-sha-256 --pwfile="$pwf" -E UTF8 >/dev/null || { rm -f "$pwf"; die "initdb failed"; }
  rm -f "$pwf"
  "$PGBIN/pg_ctl" -D "$PGDATA" -l "$LOGS/postgres.log" -o "-p $PG_PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=$RUNTIME/run" -w start >/dev/null 2>&1 </dev/null
  PGPASSWORD="$pw" "$PGBIN/createdb" -h 127.0.0.1 -p "$PG_PORT" -U "$DB_USER" "$DB_NAME"
  "$PGBIN/pg_ctl" -D "$PGDATA" -m fast -w stop >/dev/null
  echo "Database initialised. Next: scripts/linux/kira.sh start"
}

cmd_start() {
  load_env; find_pg
  [ -f "$PGDATA/PG_VERSION" ] || die "Run 'scripts/linux/kira.sh init' first."
  [ -x "$BIN/sfos-api" ] && [ -x "$BIN/sfos-ingest" ] && [ -f "$ROOT/web/dist/index.html" ] || die "Not built yet. Run 'scripts/linux/kira.sh build' first."
  mkdir -p "$LOGS" "$PIDS" "$RUNTIME/run"
  export DATABASE_URL="postgres://${DB_USER}@127.0.0.1:${PG_PORT}/${DB_NAME}"
  export DATABASE_PASSWORD; DATABASE_PASSWORD="$(db_password)"
  export WEB_DIR="$ROOT/web/dist" SPILL_DIR="$RUNTIME/spill"
  export API_ADDR="${API_ADDR:-0.0.0.0:8080}" HEALTH_ADDR="${HEALTH_ADDR:-0.0.0.0:8081}" SYSLOG_UDP_ADDR="${SYSLOG_UDP_ADDR:-0.0.0.0:5514}"
  export INGEST_METRICS_URL="http://127.0.0.1:$(port_of "$HEALTH_ADDR")/metrics" RUST_LOG="${RUST_LOG:-info}"
  if pg_running; then echo "PostgreSQL already running."; else
    say "Starting PostgreSQL..."
    "$PGBIN/pg_ctl" -D "$PGDATA" -l "$LOGS/postgres-$(date +%Y%m%d-%H%M%S).log" \
      -o "-p $PG_PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=$RUNTIME/run" -w start >/dev/null 2>&1 </dev/null \
      || die "PostgreSQL failed to start; see the newest .runtime/logs/postgres-*.log"
    ls -t "$LOGS"/postgres-*.log 2>/dev/null | tail -n +6 | xargs -r rm -f
  fi
  start_proc ingest "$BIN/sfos-ingest"
  for _ in $(seq 1 180); do
    curl -fsS -m 2 "$INGEST_METRICS_URL" >/dev/null 2>&1 && break
    pid_alive ingest || { tail -n 15 "$LOGS/ingest.log" >&2; die "The collector exited; see .runtime/logs/ingest.log"; }
    sleep 0.5
  done
  start_proc api "$BIN/sfos-api"
  local hp; hp="$(port_of "$API_ADDR")"
  for _ in $(seq 1 60); do curl -fsS -m 2 "http://127.0.0.1:$hp/healthz" >/dev/null 2>&1 && ready=1 && break; sleep 0.5; done
  [ "${ready:-0}" = 1 ] || die "API did not answer on port $hp. Check .runtime/logs/api.log"
  local ip; ip="$(hostname -I 2>/dev/null | awk '{print $1}')"; ip="${ip:-localhost}"
  echo; printf '\033[32m=== Kira is running ===\033[0m\n'
  echo "Dashboard : http://$ip:$hp   (sign in as ${ADMIN_USERNAME:-admin})"
  echo "Syslog    : udp/tcp $ip:$(port_of "$SYSLOG_UDP_ADDR")"
  echo "Collector : http://$ip:$(port_of "$HEALTH_ADDR")/metrics"
}

cmd_stop() {
  load_env; find_pg
  stop_proc api; stop_proc ingest
  if pg_running; then "$PGBIN/pg_ctl" -D "$PGDATA" -m fast -w stop >/dev/null && echo "PostgreSQL stopped."; fi
}

cmd_status() {
  load_env; find_pg
  pg_running && echo "postgres : running" || echo "postgres : stopped"
  for n in ingest api; do pid_alive "$n" && echo "$n : running (PID $(cat "$PIDS/$n.pid"))" || echo "$n : stopped"; done
  curl -fsS -m 2 "http://127.0.0.1:$(port_of "${API_ADDR:-0.0.0.0:8080}")/healthz" >/dev/null 2>&1 && echo "dashboard: answering" || echo "dashboard: not answering"
}

cmd_logs() { tail -n 50 -F "$LOGS/ingest.log" "$LOGS/api.log"; }

cmd_backup() {
  load_env; find_pg; pg_running || die "PostgreSQL is not running. Run: scripts/linux/kira.sh start"
  local dir="$RUNTIME/backups" out; mkdir -p "$dir"; out="$dir/kira-$(date +%Y%m%d-%H%M%S).dump"
  PGPASSWORD="$(db_password)" "$PGBIN/pg_dump" -h 127.0.0.1 -p "$PG_PORT" -U "$DB_USER" -d "$DB_NAME" -Fc -f "$out" || { rm -f "$out"; die "pg_dump failed"; }
  local keep="${BACKUP_KEEP:-14}"; [[ "$keep" =~ ^[0-9]+$ ]] && [ "$keep" -ge 1 ] || keep=14
  ls -t "$dir"/kira-*.dump | tail -n +$((keep+1)) | xargs -r rm -f
  echo "Backup written: $out ($(du -h "$out" | cut -f1))"
  echo "Copy it to another disk or machine; a backup on the same disk does not survive disk failure."
}

cmd_restore() {
  local f="${1:-}"; [ -f "$f" ] || die "Usage: scripts/linux/kira.sh restore FILE.dump"
  load_env; find_pg; pg_running || die "PostgreSQL is not running. Run: scripts/linux/kira.sh start"
  stop_proc api; stop_proc ingest
  PGPASSWORD="$(db_password)" "$PGBIN/pg_restore" -h 127.0.0.1 -p "$PG_PORT" -U "$DB_USER" -d "$DB_NAME" --clean --if-exists "$f" || echo "pg_restore reported warnings (often harmless); check the data."
  echo "Restored. Start Kira again: scripts/linux/kira.sh start"
}

cmd_verify() {  # restore the newest backup into a scratch database and count the data
  load_env; find_pg; pg_running || die "PostgreSQL is not running. Run: scripts/linux/kira.sh start"
  local dump="${1:-}"; [ -n "$dump" ] || dump="$(ls -t "$RUNTIME"/backups/kira-*.dump 2>/dev/null | head -n 1 || true)"
  [ -f "$dump" ] || die "No backup found. Run: scripts/linux/kira.sh backup"
  local pw; pw="$(db_password)"; local common=(-h 127.0.0.1 -p "$PG_PORT" -U "$DB_USER")
  PGPASSWORD="$pw" "$PGBIN/dropdb" "${common[@]}" --if-exists kira_verify >/dev/null
  PGPASSWORD="$pw" "$PGBIN/createdb" "${common[@]}" kira_verify
  PGPASSWORD="$pw" "$PGBIN/pg_restore" "${common[@]}" -d kira_verify --no-owner "$dump" >/dev/null 2>&1 || true
  local tables tenants
  tables="$(PGPASSWORD="$pw" "$PGBIN/psql" "${common[@]}" -d kira_verify -At -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'" || echo 0)"
  tenants="$(PGPASSWORD="$pw" "$PGBIN/psql" "${common[@]}" -d kira_verify -At -c "SELECT count(*) FROM tenants" || echo 0)"
  PGPASSWORD="$pw" "$PGBIN/dropdb" "${common[@]}" --if-exists kira_verify >/dev/null
  [ "${tables:-0}" -ge 10 ] && [ "${tenants:-0}" -ge 1 ] || die "The backup restored but looks empty (tables: $tables, firewalls: $tenants)."
  echo "Backup OK: $(basename "$dump") restores cleanly ($tables tables, $tenants firewall(s))."
}

cmd_backup_schedule() {  # daily backup through the user's crontab
  command -v crontab >/dev/null || die "crontab is not installed (apt install cron)."
  local at="${1:-}" tag="# kira-backup" current
  current="$( (crontab -l 2>/dev/null || true) | grep -v "$tag" || true)"
  if [ "$at" = remove ]; then printf '%s\n' "$current" | crontab -; echo "Daily backup removed."; return; fi
  [[ "$at" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "Usage: scripts/linux/kira.sh backup-schedule HH:MM | remove"
  printf '%s\n%s %s * * * %s backup >> %s 2>&1 %s\n' "$current" "${at#*:}" "${at%%:*}" "$ROOT/scripts/linux/kira.sh" "$LOGS/backup.log" "$tag" | sed '/^$/d' | crontab -
  echo "A backup runs every day at $at (keeps the newest BACKUP_KEEP files). Run 'verify' now and then to prove one restores."
}

cmd_size() {
  load_env; find_pg; pg_running || die "PostgreSQL is not running. Run: scripts/linux/kira.sh start"
  for d in "$RUNTIME"/*/ "$ROOT/kira_reports/"; do [ -d "$d" ] && printf '%10s  %s\n' "$(du -sh "$d" | cut -f1)" "$(basename "$d")"; done
  psql_run -c "SELECT coalesce(p.relname, c.relname) AS table_name, pg_size_pretty(sum(pg_total_relation_size(c.oid))) AS size FROM pg_class c LEFT JOIN pg_inherits i ON i.inhrelid = c.oid LEFT JOIN pg_class p ON p.oid = i.inhparent WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace GROUP BY 1 ORDER BY sum(pg_total_relation_size(c.oid)) DESC LIMIT 12"
}

cmd_compact() {
  load_env; find_pg; pg_running || die "PostgreSQL is not running. Run: scripts/linux/kira.sh start"
  echo "Stopping Kira while the database is compacted. Logs sent during this time are lost (UDP)."
  stop_proc api; stop_proc ingest
  PGPASSWORD="$(db_password)" "$PGBIN/vacuumdb" -h 127.0.0.1 -p "$PG_PORT" -U "$DB_USER" -d "$DB_NAME" --full --analyze \
    || die "vacuumdb failed. It needs free disk space about the size of the largest table."
  echo "Done. Start Kira again: scripts/linux/kira.sh start"
}

cmd_update() {  # source install: pull, rebuild, restart if it was running
  cd "$ROOT"; local was=0; pid_alive api && was=1
  # Back up first; a failed backup stops the update. (Skipped when PostgreSQL is not running.)
  load_env; find_pg
  if pg_running; then echo "== backup before update"; cmd_backup || die "Backup failed; update cancelled."; else echo "PostgreSQL is not running, skipping the backup."; fi
  git pull --ff-only
  cmd_build; if [ "$was" = 1 ]; then cmd_stop; cmd_start; else echo "Built. Start with: scripts/linux/kira.sh start"; fi
}

cmd_service() {
  local unit=/etc/systemd/system/kira.service
  case "${1:-}" in
    install)
      [ "$(id -u)" -ne 0 ] || die "Run as the user that owns this folder (not root); sudo is used only to write the unit."
      printf '[Unit]\nDescription=Kira firewall log reporter\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nUser=%s\nWorkingDirectory=%s\nExecStart=%s start\nExecStop=%s stop\nTimeoutStartSec=300\nTimeoutStopSec=120\n\n[Install]\nWantedBy=multi-user.target\n' \
        "$(id -un)" "$ROOT" "$ROOT/scripts/linux/kira.sh" "$ROOT/scripts/linux/kira.sh" | sudo tee "$unit" >/dev/null
      sudo systemctl daemon-reload && sudo systemctl enable --now kira.service
      echo "Installed: Kira now starts at boot (systemctl status kira)." ;;
    remove) sudo systemctl disable --now kira.service || true; sudo rm -f "$unit"; sudo systemctl daemon-reload; echo "Removed." ;;
    *) die "Usage: scripts/linux/kira.sh service install|remove" ;;
  esac
}

[ "$(id -u)" -ne 0 ] || die "Do not run as root: PostgreSQL refuses to start as root. Use a normal user."
case "${1:-status}" in
  build) cmd_build ;; init) cmd_init ;; start) cmd_start ;; stop) cmd_stop ;; status) cmd_status ;; logs) cmd_logs ;;
  backup) cmd_backup ;; verify) shift; cmd_verify "${1:-}" ;; backup-schedule) shift; cmd_backup_schedule "${1:-}" ;; restore) shift; cmd_restore "${1:-}" ;; size) cmd_size ;; compact) cmd_compact ;; update) cmd_update ;;
  service) shift; cmd_service "${1:-}" ;;
  *) die "Usage: scripts/linux/kira.sh build|init|start|stop|status|logs|backup|verify|backup-schedule HH:MM|restore FILE|size|compact|update|service install|remove" ;;
esac
