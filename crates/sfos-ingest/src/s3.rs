//! Copy archived hourly exports (`ARCHIVE_DIR/*.csv.gz`) to an S3-compatible bucket (AWS, MinIO, Backblaze, Wasabi...).
//! Requests are signed with AWS Signature Version 4, path-style: `<S3_ENDPOINT>/<S3_BUCKET>/<S3_PREFIX><file>`.
//! A file is deleted locally only after the bucket accepted it (unless `S3_KEEP_LOCAL=true`); failures are retried
//! on the next maintenance pass.
use std::path::Path;

use anyhow::{bail, Context, Result};
use ring::{digest, hmac};

#[derive(Debug, Clone)]
pub struct S3 {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub prefix: String,
    pub keep_local: bool,
}

impl S3 {
    pub fn from_env() -> Option<Self> {
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Some(Self {
            endpoint: get("S3_ENDPOINT")?.trim_end_matches('/').to_string(),
            bucket: get("S3_BUCKET")?,
            region: get("S3_REGION").unwrap_or_else(|| "us-east-1".into()),
            access_key: get("S3_ACCESS_KEY")?,
            secret_key: get("S3_SECRET_KEY")?,
            prefix: get("S3_PREFIX").unwrap_or_else(|| "kira/".into()),
            keep_local: get("S3_KEEP_LOCAL")
                .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes")),
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac_sha256(key: &[u8], data: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

/// Percent-encode a path or query value the way SigV4 wants (unreserved characters stay, `/` stays when asked).
fn encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The `Authorization` header value. `headers` are the extra signed headers (name, value); `host`,
/// `x-amz-content-sha256` and `x-amz-date` are added here.
#[allow(clippy::too_many_arguments)]
pub fn authorization(
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    payload_hash: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    amz_date: &str,
) -> String {
    let mut all: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    all.push(("host".into(), host.into()));
    all.push(("x-amz-content-sha256".into(), payload_hash.into()));
    all.push(("x-amz-date".into(), amz_date.into()));
    all.sort();
    let canonical_headers: String = all.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed = all
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "{method}\n{}\n\n{canonical_headers}\n{signed}\n{payload_hash}",
        encode(path, true)
    );
    let day = &amz_date[..8];
    let scope = format!("{day}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), day);
    let k_region = hmac_sha256(k_date.as_ref(), region);
    let k_service = hmac_sha256(k_region.as_ref(), "s3");
    let k_signing = hmac_sha256(k_service.as_ref(), "aws4_request");
    let signature = hex(hmac_sha256(k_signing.as_ref(), &to_sign).as_ref());
    format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={signature}")
}

async fn put(s3: &S3, client: &reqwest::Client, key: &str, body: Vec<u8>) -> Result<()> {
    let url = reqwest::Url::parse(&format!(
        "{}/{}/{}",
        s3.endpoint,
        s3.bucket,
        encode(key, true)
    ))
    .context("S3_ENDPOINT is not a valid URL")?;
    let host = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        _ => bail!("S3_ENDPOINT has no host"),
    };
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let hash = sha256_hex(&body);
    let auth = authorization(
        "PUT",
        &host,
        &format!("/{}/{}", s3.bucket, key),
        &[],
        &hash,
        &s3.access_key,
        &s3.secret_key,
        &s3.region,
        &amz_date,
    );
    let resp = client
        .put(url)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &hash)
        .header("authorization", auth)
        .body(body)
        .send()
        .await
        .context("S3 request failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!(
            "S3 answered {status}: {}",
            text.chars().take(200).collect::<String>()
        );
    }
    Ok(())
}

/// Upload every archived export in `dir`; returns how many went up.
pub async fn upload_pending(s3: &S3, dir: &Path) -> Result<usize> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()?;
    let mut sent = 0;
    for entry in std::fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if !name.starts_with("hourly_activity_") || !name.ends_with(".csv.gz") {
            continue;
        }
        let body = std::fs::read(&path)?;
        put(s3, &client, &format!("{}{name}", s3.prefix), body).await?;
        sent += 1;
        if s3.keep_local {
            std::fs::rename(&path, path.with_extension("gz.uploaded"))?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example from the AWS Signature Version 4 documentation (GET with a Range header).
    #[test]
    fn matches_the_aws_documentation_example() {
        let auth = authorization(
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/test.txt",
            &[("Range", "bytes=0-9")],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "20130524T000000Z",
        );
        assert!(
            auth.ends_with(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{auth}"
        );
        assert!(auth.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
    }

    #[tokio::test]
    async fn uploads_and_removes_local_files_only_after_success() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            for status in ["200 OK", "500 Internal Server Error"] {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap();
                *seen2.lock().unwrap() += &String::from_utf8_lossy(&buf[..n]);
                s.write_all(
                    format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            }
        });
        let dir = std::env::temp_dir().join(format!("kira-s3-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hourly_activity_a.csv.gz"), b"one").unwrap();
        std::fs::write(dir.join("notes.txt"), b"ignored").unwrap();
        let s3 = S3 {
            endpoint: format!("http://127.0.0.1:{port}"),
            bucket: "b".into(),
            region: "r".into(),
            access_key: "k".into(),
            secret_key: "s".into(),
            prefix: "kira/".into(),
            keep_local: false,
        };
        assert_eq!(upload_pending(&s3, &dir).await.unwrap(), 1);
        assert!(!dir.join("hourly_activity_a.csv.gz").exists() && dir.join("notes.txt").exists());
        let request = seen.lock().unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("put /b/kira/hourly_activity_a.csv.gz"),
            "{request}"
        );
        assert!(
            request.contains("authorization: aws4-hmac-sha256 credential=k/"),
            "{request}"
        );
        // A refusing server keeps the file.
        std::fs::write(dir.join("hourly_activity_b.csv.gz"), b"two").unwrap();
        assert!(upload_pending(&s3, &dir).await.is_err());
        assert!(dir.join("hourly_activity_b.csv.gz").exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
