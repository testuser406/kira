# Archive to S3

`ARCHIVE_DIR` writes a compressed CSV of each hour of data just before it expires. With the `S3_*` settings in
`kira.env` the collector also uploads those files to a bucket (AWS S3, MinIO, Wasabi, Backblaze B2 S3 API) and deletes
the local copy after the bucket accepted it. If the upload fails the file stays and is retried on the next pass
(hourly). `S3_KEEP_LOCAL=true` keeps the local file, renamed `.gz.uploaded`.

```
ARCHIVE_DIR=D:\kira-archive
S3_ENDPOINT=https://s3.eu-west-1.amazonaws.com
S3_BUCKET=my-kira-archive
S3_REGION=eu-west-1
S3_ACCESS_KEY=...
S3_SECRET_KEY=...
```
The key only needs `s3:PutObject` on the bucket. Requests are path-style (`ENDPOINT/BUCKET/kira/<file>`), which works
with every S3-compatible service. Signing is checked against the example in the AWS documentation; a real bucket has
not been tried yet. To bring data back, download the files into `ARCHIVE_DIR` and use the archive restore command.

# TLS syslog
`SYSLOG_TLS_ADDR=0.0.0.0:6514` adds an encrypted listener (newline-framed syslog over TLS) next to UDP/TCP. Without
`SYSLOG_TLS_CERT` and `SYSLOG_TLS_KEY` a self-signed certificate is created in `TLS_DIR` as `syslog-selfsigned.crt`;
copy that file to the firewall as the trusted certificate. Whether your Sophos model and firmware can send TLS syslog
has not been checked; the repo tests it with a TLS client.
