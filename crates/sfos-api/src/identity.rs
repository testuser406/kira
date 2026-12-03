//! Cloud directory sources: Microsoft Entra ID (Graph API) and Google Workspace (Admin SDK Directory API).
//! Parsing is separate from the network calls so it can be tested without a tenant.

use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;

use crate::directory::{normalise_user, DirUser};

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

// ---- Entra ID ------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct EntraConfig {
    pub tenant: String,
    pub client_id: String,
    pub client_secret: String,
    pub sync_minutes: u64,
}

impl EntraConfig {
    pub fn from_env() -> Option<Self> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Some(Self {
            tenant: env("ENTRA_TENANT_ID")?,
            client_id: env("ENTRA_CLIENT_ID")?,
            client_secret: env("ENTRA_CLIENT_SECRET")?,
            sync_minutes: env("ENTRA_SYNC_MINUTES")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        })
    }
}

/// One page of `/users`: the users and the next page link.
pub fn parse_entra_users(page: &Value) -> (Vec<DirUser>, Option<String>) {
    let users = page
        .get("value")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|u| {
                    let username = normalise_user(&text(u, "userPrincipalName"));
                    (!username.is_empty()).then(|| DirUser {
                        username,
                        display_name: text(u, "displayName"),
                        email: text(u, "mail"),
                        department: text(u, "department"),
                        office: text(u, "officeLocation"),
                        groups: vec![],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    (
        users,
        page.get("@odata.nextLink")
            .and_then(Value::as_str)
            .map(String::from),
    )
}

/// One page of `/groups/{id}/members`: member user names and the next page link.
pub fn parse_entra_members(page: &Value) -> (Vec<String>, Option<String>) {
    let m = page
        .get("value")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|u| normalise_user(&text(u, "userPrincipalName")))
                .filter(|u| !u.is_empty())
                .collect()
        })
        .unwrap_or_default();
    (
        m,
        page.get("@odata.nextLink")
            .and_then(Value::as_str)
            .map(String::from),
    )
}

async fn get_json(http: &reqwest::Client, url: &str, token: &str) -> Result<Value, String> {
    let r = http
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if !r.status().is_success() {
        return Err(format!(
            "{} returned {}",
            url.split('?').next().unwrap_or(url),
            r.status()
        ));
    }
    r.json().await.map_err(|e| format!("bad response: {e}"))
}

async fn all_pages(
    http: &reqwest::Client,
    first: String,
    token: &str,
    mut handle: impl FnMut(&Value) -> Option<String>,
) -> Result<(), String> {
    let mut next = Some(first);
    let mut pages = 0;
    while let Some(url) = next {
        let page = get_json(http, &url, token).await?;
        next = handle(&page);
        pages += 1;
        if pages > 500 {
            break;
        }
    }
    Ok(())
}

pub async fn fetch_entra(cfg: &EntraConfig) -> Result<Vec<DirUser>, String> {
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let tok: Value = http
        .post(format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            cfg.tenant
        ))
        .form(&[
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("scope", "https://graph.microsoft.com/.default"),
            ("grant_type", "client_credentials"),
        ])
        .send()
        .await
        .map_err(|e| format!("token request failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("token response: {e}"))?;
    let token = tok
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "no access token: {}",
                tok.get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("check tenant id, client id and secret")
            )
        })?
        .to_string();

    let mut users: HashMap<String, DirUser> = HashMap::new();
    all_pages(
        &http,
        "https://graph.microsoft.com/v1.0/users?$select=userPrincipalName,displayName,mail,department,officeLocation&$top=999".into(),
        &token,
        |p| {
            let (list, next) = parse_entra_users(p);
            for u in list {
                users.insert(u.username.clone(), u);
            }
            next
        },
    )
    .await?;

    let mut groups: Vec<(String, String)> = Vec::new();
    all_pages(
        &http,
        "https://graph.microsoft.com/v1.0/groups?$select=id,displayName&$top=999".into(),
        &token,
        |p| {
            for g in p
                .get("value")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                groups.push((text(g, "id"), text(g, "displayName")));
            }
            p.get("@odata.nextLink")
                .and_then(Value::as_str)
                .map(String::from)
        },
    )
    .await
    .unwrap_or_default();
    // Group membership is best effort: a missing Group.Read.All permission still yields users.
    for (id, name) in groups.into_iter().take(300) {
        let mut members = Vec::new();
        if all_pages(
            &http,
            format!("https://graph.microsoft.com/v1.0/groups/{id}/members/microsoft.graph.user?$select=userPrincipalName&$top=999"),
            &token,
            |p| {
                let (m, next) = parse_entra_members(p);
                members.extend(m);
                next
            },
        )
        .await
        .is_err()
        {
            continue;
        }
        for m in members {
            if let Some(u) = users.get_mut(&m) {
                u.groups.push(name.clone());
            }
        }
    }
    let mut out: Vec<DirUser> = users.into_values().collect();
    for u in &mut out {
        u.groups.sort();
        u.groups.dedup();
    }
    Ok(out)
}

// ---- Google Workspace ----------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct GoogleConfig {
    pub key_file: String,
    pub admin_email: String,
    pub sync_minutes: u64,
}

impl GoogleConfig {
    pub fn from_env() -> Option<Self> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Some(Self {
            key_file: env("GOOGLE_SA_KEY_FILE")?,
            admin_email: env("GOOGLE_ADMIN_EMAIL")?,
            sync_minutes: env("GOOGLE_SYNC_MINUTES")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        })
    }
}

/// One page of the Directory API `users` list.
pub fn parse_google_users(page: &Value) -> (Vec<DirUser>, Option<String>) {
    let users = page
        .get("users")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|u| {
                    let username = normalise_user(&text(u, "primaryEmail"));
                    if username.is_empty()
                        || u.get("suspended").and_then(Value::as_bool) == Some(true)
                    {
                        return None;
                    }
                    let dept = u
                        .get("organizations")
                        .and_then(Value::as_array)
                        .and_then(|o| {
                            o.iter()
                                .map(|x| text(x, "department"))
                                .find(|d| !d.is_empty())
                        })
                        .unwrap_or_default();
                    let office = u
                        .get("locations")
                        .and_then(Value::as_array)
                        .and_then(|o| {
                            o.iter()
                                .map(|x| text(x, "buildingId"))
                                .find(|d| !d.is_empty())
                        })
                        .unwrap_or_default();
                    Some(DirUser {
                        username,
                        display_name: u
                            .get("name")
                            .map(|n| text(n, "fullName"))
                            .unwrap_or_default(),
                        email: text(u, "primaryEmail"),
                        department: dept,
                        office,
                        groups: vec![],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    (
        users,
        page.get("nextPageToken")
            .and_then(Value::as_str)
            .map(String::from),
    )
}

/// One page of group members (`members` list): user names.
pub fn parse_google_members(page: &Value) -> (Vec<String>, Option<String>) {
    let m = page
        .get("members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|x| text(x, "type") == "USER")
                .map(|x| normalise_user(&text(x, "email")))
                .filter(|u| !u.is_empty())
                .collect()
        })
        .unwrap_or_default();
    (
        m,
        page.get("nextPageToken")
            .and_then(Value::as_str)
            .map(String::from),
    )
}

/// Decode a PEM PKCS#8 private key to DER.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD
        .decode(body.trim())
        .map_err(|e| format!("bad private key: {e}"))
}

/// Build the signed JWT assertion for the service account (RS256, domain-wide delegation).
pub fn build_jwt(
    client_email: &str,
    admin_email: &str,
    token_uri: &str,
    key_der: &[u8],
    now: i64,
) -> Result<String, String> {
    build_jwt_scoped(
        client_email,
        admin_email,
        token_uri,
        key_der,
        now,
        "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/admin.directory.group.readonly",
    )
}

pub fn build_jwt_scoped(
    client_email: &str,
    admin_email: &str,
    token_uri: &str,
    key_der: &[u8],
    now: i64,
    scope: &str,
) -> Result<String, String> {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = serde_json::json!({
        "iss": client_email,
        "sub": admin_email,
        "scope": scope,
        "aud": token_uri,
        "iat": now,
        "exp": now + 3600,
    });
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signing_input = format!("{header}.{payload}");
    let key = ring::signature::RsaKeyPair::from_pkcs8(key_der)
        .map_err(|e| format!("unusable private key: {e}"))?;
    let mut sig = vec![0u8; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        signing_input.as_bytes(),
        &mut sig,
    )
    .map_err(|_| "signing failed".to_string())?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

pub async fn fetch_google(cfg: &GoogleConfig) -> Result<Vec<DirUser>, String> {
    let raw = std::fs::read_to_string(&cfg.key_file)
        .map_err(|e| format!("cannot read GOOGLE_SA_KEY_FILE: {e}"))?;
    let key: Value = serde_json::from_str(&raw).map_err(|e| format!("bad key file: {e}"))?;
    let email = text(&key, "client_email");
    let token_uri = {
        let t = text(&key, "token_uri");
        if t.is_empty() {
            "https://oauth2.googleapis.com/token".to_string()
        } else {
            t
        }
    };
    let der = pem_to_der(&text(&key, "private_key"))?;
    let jwt = build_jwt(
        &email,
        &cfg.admin_email,
        &token_uri,
        &der,
        chrono::Utc::now().timestamp(),
    )?;
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let tok: Value = http
        .post(&token_uri)
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", jwt.as_str()),
        ])
        .send()
        .await
        .map_err(|e| format!("token request failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("token response: {e}"))?;
    let token = tok
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "no access token: {}",
                tok.get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("check the service account and domain-wide delegation")
            )
        })?
        .to_string();

    let base = "https://admin.googleapis.com/admin/directory/v1";
    let mut users: HashMap<String, DirUser> = HashMap::new();
    let mut page_token: Option<String> = None;
    for _ in 0..500 {
        let mut url = format!("{base}/users?customer=my_customer&maxResults=500&projection=full");
        if let Some(t) = &page_token {
            url.push_str(&format!("&pageToken={t}"));
        }
        let page = get_json(&http, &url, &token).await?;
        let (list, next) = parse_google_users(&page);
        for u in list {
            users.insert(u.username.clone(), u);
        }
        match next {
            Some(n) => page_token = Some(n),
            None => break,
        }
    }
    // Groups are best effort (needs the group read-only scope).
    let mut group_keys: Vec<(String, String)> = Vec::new();
    if let Ok(page) = get_json(
        &http,
        &format!("{base}/groups?customer=my_customer&maxResults=200"),
        &token,
    )
    .await
    {
        for g in page
            .get("groups")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            group_keys.push((text(g, "id"), text(g, "name")));
        }
    }
    for (id, name) in group_keys.into_iter().take(300) {
        let mut page_token: Option<String> = None;
        for _ in 0..50 {
            let mut url = format!("{base}/groups/{id}/members?maxResults=200");
            if let Some(t) = &page_token {
                url.push_str(&format!("&pageToken={t}"));
            }
            let Ok(page) = get_json(&http, &url, &token).await else {
                break;
            };
            let (m, next) = parse_google_members(&page);
            for member in m {
                if let Some(u) = users.get_mut(&member) {
                    u.groups.push(name.clone());
                }
            }
            match next {
                Some(n) => page_token = Some(n),
                None => break,
            }
        }
    }
    let mut out: Vec<DirUser> = users.into_values().collect();
    for u in &mut out {
        u.groups.sort();
        u.groups.dedup();
    }
    Ok(out)
}

/// Graph access token (client credentials) for the configured Entra app.
pub async fn entra_token(http: &reqwest::Client, cfg: &EntraConfig) -> Result<String, String> {
    let tok: Value = http
        .post(format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            cfg.tenant
        ))
        .form(&[
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("scope", "https://graph.microsoft.com/.default"),
            ("grant_type", "client_credentials"),
        ])
        .send()
        .await
        .map_err(|e| format!("token request failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("token response: {e}"))?;
    tok.get("access_token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "no access token: {}",
                tok.get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("check tenant id, client id and secret")
            )
        })
}

/// Google access token for the service account impersonating the admin, for the given OAuth scope.
pub async fn google_token(
    http: &reqwest::Client,
    cfg: &GoogleConfig,
    scope: &str,
) -> Result<String, String> {
    let raw = std::fs::read_to_string(&cfg.key_file)
        .map_err(|e| format!("cannot read GOOGLE_SA_KEY_FILE: {e}"))?;
    let key: Value = serde_json::from_str(&raw).map_err(|e| format!("bad key file: {e}"))?;
    let token_uri = {
        let t = text(&key, "token_uri");
        if t.is_empty() {
            "https://oauth2.googleapis.com/token".to_string()
        } else {
            t
        }
    };
    let der = pem_to_der(&text(&key, "private_key"))?;
    let jwt = build_jwt_scoped(
        &text(&key, "client_email"),
        &cfg.admin_email,
        &token_uri,
        &der,
        chrono::Utc::now().timestamp(),
        scope,
    )?;
    let tok: Value = http
        .post(&token_uri)
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", jwt.as_str()),
        ])
        .send()
        .await
        .map_err(|e| format!("token request failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("token response: {e}"))?;
    tok.get("access_token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "no access token: {}",
                tok.get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("check the service account and domain-wide delegation")
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn entra_pages_parse() {
        let page = json!({"value": [
            {"userPrincipalName": "Ann@corp.com", "displayName": "Ann", "mail": "ann@corp.com", "department": "Sales", "officeLocation": "Leeds"},
            {"userPrincipalName": "", "displayName": "Ghost"}],
            "@odata.nextLink": "https://graph.microsoft.com/next"});
        let (u, next) = parse_entra_users(&page);
        assert_eq!(u.len(), 1);
        assert_eq!(
            (
                u[0].username.as_str(),
                u[0].department.as_str(),
                u[0].office.as_str()
            ),
            ("ann", "Sales", "Leeds")
        );
        assert_eq!(next.as_deref(), Some("https://graph.microsoft.com/next"));
        let (m, n) =
            parse_entra_members(&json!({"value": [{"userPrincipalName": "BOB@corp.com"}]}));
        assert_eq!(m, vec!["bob"]);
        assert!(n.is_none());
    }

    #[test]
    fn google_pages_parse_and_skip_suspended() {
        let page = json!({"users": [
            {"primaryEmail": "Cy@school.org", "name": {"fullName": "Cy Doe"},
             "organizations": [{"title": "x"}, {"department": "Maths"}], "locations": [{"buildingId": "North"}]},
            {"primaryEmail": "gone@school.org", "suspended": true}],
            "nextPageToken": "abc"});
        let (u, next) = parse_google_users(&page);
        assert_eq!(u.len(), 1);
        assert_eq!(
            (
                u[0].username.as_str(),
                u[0].department.as_str(),
                u[0].office.as_str(),
                u[0].display_name.as_str()
            ),
            ("cy", "Maths", "North", "Cy Doe")
        );
        assert_eq!(next.as_deref(), Some("abc"));
        let (m, _) = parse_google_members(&json!({"members": [
            {"type": "USER", "email": "Cy@school.org"}, {"type": "GROUP", "email": "g@school.org"}]}));
        assert_eq!(m, vec!["cy"]);
    }

    #[test]
    fn jwt_is_signed_with_a_pkcs8_rsa_key() {
        // Throwaway 2048-bit test key (PKCS#8), not used anywhere.
        let pem = include_str!("../tests/fixtures/test_rsa_pkcs8.pem");
        let der = pem_to_der(pem).expect("pem");
        let jwt = build_jwt(
            "sa@x.iam",
            "admin@school.org",
            "https://oauth2.googleapis.com/token",
            &der,
            1_700_000_000,
        )
        .expect("jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("b64")).expect("json");
        assert_eq!(claims["sub"], "admin@school.org");
        assert_eq!(claims["exp"], 1_700_003_600);
        assert_eq!(URL_SAFE_NO_PAD.decode(parts[2]).expect("sig").len(), 256);
        assert!(build_jwt("a", "b", "c", b"not a key", 0).is_err());
    }
}
