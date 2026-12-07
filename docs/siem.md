# Forward to a SIEM

Set `SIEM_SYSLOG_TARGET=host:port` (and `SIEM_SYSLOG_PROTO=tcp` if you want TCP; the default is UDP) in `kira.env`
and restart. Kira then sends, as CEF over syslog:

- every alert that fires: `CEF:0|Kira|Kira|<version>|alert|<rule name>|<severity 0-10>|msg=... cs1=<rule>`
- every audit-log entry (sign-ins, setting changes, exports): `...|audit|<action>|3|suser=... src=... msg=...`

Sending never blocks Kira: if the SIEM is down the line is dropped and a warning is logged. This is for alerts and the
audit trail, not a copy of every firewall event (the firewall can send its own syslog to the SIEM as well).
Checked with local UDP and TCP receivers; no real SIEM has been tried yet. Test it with
`nc -ul 5514` on the target machine, then trigger an alert or sign in.
