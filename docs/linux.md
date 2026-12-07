# Running Kira on Linux

Same program and same database as on Windows; only the helper script differs: `scripts/linux/kira.sh`.

```bash
sudo apt install postgresql curl      # server binaries only; Kira runs its own cluster in .runtime/
cp kira.env.example kira.env          # set ADMIN_PASSWORD; paths in DISK_PATH etc. use Linux style
scripts/linux/kira.sh build           # needs Rust (rustup) and Node 22
scripts/linux/kira.sh init            # once
scripts/linux/kira.sh start
```

Run it as a normal user (PostgreSQL refuses root). Ports are above 1024 (syslog 5514, dashboard 8080), so no root is needed.
Commands: `build init start stop status logs backup restore FILE size compact update service`.
`service install` writes a systemd unit so Kira starts at boot; `update` does `git pull`, rebuilds and restarts.
Other distributions: set `PG_BIN` in `kira.env` to the folder with `pg_ctl` (RHEL/Fedora: `/usr/pgsql-16/bin`).
Open the ports in your firewall (`ufw allow 5514/udp`, `ufw allow 5514/tcp`, `ufw allow 8080/tcp`).
Sophos should send syslog to port 5514, or redirect 514 to it: `iptables -t nat -A PREROUTING -p udp --dport 514 -j REDIRECT --to-ports 5514`.
Disk space: see `storage.md` (`size` and `compact` work the same).
