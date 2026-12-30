//! Codex account-password + TOTP sign-in and encrypted renewal bindings.
//!
//! The protocol intentionally follows the minimum OpenAI auth flow needed to
//! exchange an authorization code for AT/RT/ID tokens. Passwords, TOTP seeds
//! and proxy credentials never enter auth JSON files or the frontend response.

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use reqwest::{
    header::{HeaderMap, ACCEPT, CONTENT_TYPE, COOKIE, LOCATION, REFERER, SET_COOKIE},
    Client, Method, Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;

const AUTH_BASE: &str = "https://auth.openai.com";
const CALLBACK_URL: &str = "http://localhost:1455/auth/callback";
const CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const SCOPE: &str = "openid profile email offline_access";
const SENTINEL_VERSION: &str = "20260219f9f6";
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const BINDING_FILE: &str = "codex-account-bindings.json";
#[cfg(not(windows))]
const BINDING_KEY_FILE: &str = "codex-account-bindings.key";
const MAX_BINDINGS: usize = 1000;

static BINDING_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodexLoginResult {
    pub email: String,
    pub access_token: String,
    pub refresh_token: String,
    pub id_token: String,
    pub account_id: String,
    pub user_id: String,
    pub plan_type: String,
    pub expires_in: i64,
    pub expires_at: String,
    pub obtained_at: String,
    pub token_type: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodexBindingSummary {
    pub id: String,
    pub scope: String,
    pub name: String,
    pub email: String,
    pub account_id: String,
    pub created_at: String,
    pub last_login_at: String,
    pub last_error: String,
    pub has_secret: bool,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct BindingVault {
    version: u32,
    bindings: Vec<BindingEntry>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct BindingEntry {
    id: String,
    scope: String,
    name: String,
    email: String,
    account_id: String,
    secret: String,
    created_at: String,
    last_login_at: String,
    last_error: String,
}

#[derive(Serialize, Deserialize)]
struct BindingSecret {
    password: String,
    totp_secret: String,
    #[serde(default)]
    proxy: String,
}

impl BindingEntry {
    fn summary(&self) -> CodexBindingSummary {
        CodexBindingSummary {
            id: self.id.clone(),
            scope: self.scope.clone(),
            name: self.name.clone(),
            email: self.email.clone(),
            account_id: self.account_id.clone(),
            created_at: self.created_at.clone(),
            last_login_at: self.last_login_at.clone(),
            last_error: self.last_error.clone(),
            has_secret: !self.secret.is_empty(),
        }
    }
}

fn iso_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn valid_email(value: &str) -> bool {
    let email = value.trim();
    let mut pieces = email.split('@');
    let local = pieces.next().unwrap_or_default();
    let domain = pieces.next().unwrap_or_default();
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !email.chars().any(char::is_whitespace)
        && email.len() <= 320
}

fn valid_scope(value: &str) -> bool {
    let scope = value.trim();
    !scope.is_empty()
        && scope.len() <= 2048
        && scope
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'_' | b'-'))
}

fn valid_binding_name(value: &str) -> bool {
    let name = value.trim();
    !name.is_empty()
        && name.len() <= 255
        && name.to_ascii_lowercase().ends_with(".json")
        && !name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(|c| c as u32 <= 0x1f)
}

fn effective_proxy(explicit: Option<String>, configured: Option<String>) -> Option<String> {
    let value = explicit
        .filter(|value| !value.trim().is_empty())
        .or(configured)
        .unwrap_or_default();
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("direct") {
        return None;
    }
    if value.contains("://") {
        Some(value.to_owned())
    } else {
        Some(format!("http://{value}"))
    }
}

fn http_client(proxy: Option<&str>) -> Result<Client, String> {
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(45))
        .connect_timeout(Duration::from_secs(20));
    if let Some(proxy) = proxy {
        builder = builder
            .proxy(reqwest::Proxy::all(proxy).map_err(|_| "代理地址格式无效".to_string())?);
    }
    builder
        .build()
        .map_err(|_| "无法初始化登录网络连接".to_string())
}

fn random_bytes(length: usize) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0_u8; length];
    getrandom::fill(&mut bytes).map_err(|_| "无法生成安全随机数".to_string())?;
    Ok(bytes)
}

fn random_token(length: usize) -> Result<String, String> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes(length)?))
}

fn random_u8() -> u8 {
    let mut byte = [0_u8; 1];
    let _ = getrandom::fill(&mut byte);
    byte[0]
}

fn pkce_pair() -> Result<(String, String), String> {
    let verifier = random_token(64)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

#[derive(Clone)]
struct BrowserProfile {
    user_agent: String,
    sec_ch_ua: String,
    sec_ch_ua_full_version_list: String,
    sec_ch_ua_platform: String,
    locale: String,
}

fn browser_profile() -> BrowserProfile {
    let major = [143_u16, 144, 145][usize::from(random_u8()) % 3];
    let build = 6000 + u16::from(random_u8()) * 3;
    let patch = 100 + u16::from(random_u8() / 2);
    let locale = ["en-US,en;q=0.9", "en-GB,en;q=0.9", "en-US,en;q=0.9,zh-CN;q=0.8"]
        [usize::from(random_u8()) % 3]
        .to_string();
    BrowserProfile {
        user_agent: format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.{build}.{patch} Safari/537.36"
        ),
        sec_ch_ua: format!(
            "\"Google Chrome\";v=\"{major}\", \"Not?A_Brand\";v=\"8\", \"Chromium\";v=\"{major}\""
        ),
        sec_ch_ua_full_version_list: format!(
            "\"Chromium\";v=\"{major}.0.{build}.{patch}\", \"Not:A-Brand\";v=\"99.0.0.0\", \"Google Chrome\";v=\"{major}.0.{build}.{patch}\""
        ),
        sec_ch_ua_platform: "\"Windows\"".to_string(),
        locale,
    }
}

enum RequestBody {
    Empty,
    Json(Value),
    Form(Vec<(String, String)>),
    Raw(String, &'static str),
}

struct HttpReply {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl HttpReply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn location(&self) -> String {
        self.headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .trim()
            .to_string()
    }
}

struct AuthSession {
    client: Client,
    cookies: HashMap<String, String>,
    profile: BrowserProfile,
    device_id: String,
}

impl AuthSession {
    fn new(proxy: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            client: http_client(proxy)?,
            cookies: HashMap::new(),
            profile: browser_profile(),
            device_id: uuid::Uuid::new_v4().to_string(),
        })
    }

    fn set_cookie(&mut self, name: &str, value: &str) {
        self.cookies.insert(name.to_string(), value.to_string());
    }

    fn cookie_header(&self, url: &str) -> Option<String> {
        let parsed = Url::parse(url).ok()?;
        if parsed.host_str() != Some("auth.openai.com") {
            return None;
        }
        if self.cookies.is_empty() {
            return None;
        }
        Some(
            self.cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    fn absorb_cookies(&mut self, url: &str, response: &Response) {
        let Ok(parsed) = Url::parse(url) else {
            return;
        };
        if parsed.host_str() != Some("auth.openai.com") {
            return;
        }
        for raw in response.headers().get_all(SET_COOKIE) {
            let Ok(raw) = raw.to_str() else {
                continue;
            };
            let first = raw.split(';').next().unwrap_or_default();
            let Some((name, value)) = first.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let expired = raw.to_ascii_lowercase().contains("max-age=0")
                || raw.to_ascii_lowercase().contains("expires=thu, 01 jan 1970");
            if value.is_empty() || expired {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_string(), value.to_string());
            }
        }
    }

    async fn send(
        &mut self,
        method: Method,
        url: &str,
        headers: Vec<(&'static str, String)>,
        body: RequestBody,
    ) -> Result<HttpReply, String> {
        let mut request = self.client.request(method, url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(cookie) = self.cookie_header(url) {
            request = request.header(COOKIE, cookie);
        }
        request = match body {
            RequestBody::Empty => request,
            RequestBody::Json(value) => request
                .header(CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(&value).map_err(|_| "无法编码登录请求".to_string())?),
            RequestBody::Form(value) => request.form(&value),
            RequestBody::Raw(value, content_type) => {
                request.header(CONTENT_TYPE, content_type).body(value)
            }
        };
        let response = request
            .send()
            .await
            .map_err(|_| "登录请求失败，请检查网络或代理".to_string())?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        self.absorb_cookies(url, &response);
        let mut stream = response;
        let mut body = Vec::new();
        while let Some(chunk) = stream
            .chunk()
            .await
            .map_err(|_| "读取登录响应失败".to_string())?
        {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err("登录响应过大".to_string());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpReply {
            status,
            headers,
            body,
        })
    }

    fn json_headers(&self, referer: &str) -> Vec<(&'static str, String)> {
        vec![
            (ACCEPT.as_str(), "application/json".to_string()),
            ("accept-language", self.profile.locale.clone()),
            ("origin", AUTH_BASE.to_string()),
            ("priority", "u=1, i".to_string()),
            (REFERER.as_str(), referer.to_string()),
            ("sec-fetch-dest", "empty".to_string()),
            ("sec-fetch-mode", "cors".to_string()),
            ("sec-fetch-site", "same-origin".to_string()),
            ("oai-device-id", self.device_id.clone()),
            ("sec-ch-ua", self.profile.sec_ch_ua.clone()),
            ("sec-ch-ua-arch", "\"x86_64\"".to_string()),
            ("sec-ch-ua-bitness", "\"64\"".to_string()),
            (
                "sec-ch-ua-full-version-list",
                self.profile.sec_ch_ua_full_version_list.clone(),
            ),
            ("sec-ch-ua-mobile", "?0".to_string()),
            ("sec-ch-ua-model", "\"\"".to_string()),
            ("sec-ch-ua-platform", self.profile.sec_ch_ua_platform.clone()),
            ("sec-ch-ua-platform-version", "\"10.0.0\"".to_string()),
            ("user-agent", self.profile.user_agent.clone()),
        ]
    }

    fn nav_headers(&self, referer: Option<&str>) -> Vec<(&'static str, String)> {
        let mut headers = vec![
            (
                ACCEPT.as_str(),
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
                    .to_string(),
            ),
            ("accept-language", self.profile.locale.clone()),
            ("sec-fetch-dest", "document".to_string()),
            ("sec-fetch-mode", "navigate".to_string()),
            ("sec-fetch-site", "same-origin".to_string()),
            ("sec-fetch-user", "?1".to_string()),
            ("upgrade-insecure-requests", "1".to_string()),
            ("oai-device-id", self.device_id.clone()),
            ("sec-ch-ua", self.profile.sec_ch_ua.clone()),
            ("sec-ch-ua-arch", "\"x86_64\"".to_string()),
            ("sec-ch-ua-bitness", "\"64\"".to_string()),
            (
                "sec-ch-ua-full-version-list",
                self.profile.sec_ch_ua_full_version_list.clone(),
            ),
            ("sec-ch-ua-mobile", "?0".to_string()),
            ("sec-ch-ua-model", "\"\"".to_string()),
            ("sec-ch-ua-platform", self.profile.sec_ch_ua_platform.clone()),
            ("sec-ch-ua-platform-version", "\"10.0.0\"".to_string()),
            ("user-agent", self.profile.user_agent.clone()),
        ];
        if let Some(referer) = referer {
            headers.push((REFERER.as_str(), referer.to_string()));
        }
        headers
    }

    fn cookie_payload(&self, name: &str) -> Value {
        let Some(value) = self.cookies.get(name) else {
            return Value::Null;
        };
        let head = value.split('.').next().unwrap_or_default();
        let decoded = URL_SAFE_NO_PAD
            .decode(head)
            .or_else(|_| URL_SAFE.decode(head))
            .ok();
        decoded
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or(Value::Null)
    }

    fn workspace_id(&self) -> String {
        fn find(value: &Value) -> String {
            if let Some(items) = value.get("workspaces").and_then(Value::as_array) {
                if let Some(id) = items
                    .first()
                    .and_then(|item| item.get("id"))
                    .and_then(Value::as_str)
                {
                    return id.to_string();
                }
            }
            if let Some(session) = value.get("client_auth_session") {
                return find(session);
            }
            String::new()
        }
        find(&self.cookie_payload("oai-client-auth-session"))
    }

    fn login_verifier(&self) -> String {
        self.cookie_payload("login_session")
            .get("login_challenge")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }
}

fn retry_after_seconds(headers: &HeaderMap) -> Option<u64> {
    let raw = headers
        .get("retry-after")
        .and_then(|value| value.to_str().ok())?
        .trim();
    let seconds = raw.parse::<f64>().ok()?;
    if !seconds.is_finite() {
        return Some(30);
    }
    Some(seconds.clamp(1.0, 900.0).ceil() as u64)
}

fn check_status(reply: &HttpReply, stage: &str, redirects: bool) -> Result<(), String> {
    if reply.status == 429 {
        let seconds = retry_after_seconds(&reply.headers).unwrap_or(30);
        return Err(format!("rate_limited:{seconds}"));
    }
    if reply.status == 403 {
        return Err("verification_required".to_string());
    }
    let ok = if redirects {
        matches!(reply.status, 200 | 201 | 204 | 301 | 302 | 303 | 307 | 308)
    } else {
        matches!(reply.status, 200 | 201 | 204)
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{stage}失败（HTTP {}）", reply.status))
    }
}

fn page_type(payload: &Value) -> &str {
    payload
        .get("page")
        .and_then(|page| page.get("type"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn next_url(reply: &HttpReply, payload: &Value, base: &str) -> Result<String, String> {
    let location = reply.location();
    if !location.is_empty() {
        return resolve_url(&location, base);
    }
    for source in [Some(payload), payload.get("data"), payload.get("page")]
        .into_iter()
        .flatten()
    {
        for key in ["continue_url", "redirect_url", "redirectUrl", "continueUrl", "url"] {
            if let Some(value) = source.get(key).and_then(Value::as_str) {
                if !value.trim().is_empty() {
                    return resolve_url(value, base);
                }
            }
        }
    }
    Ok(String::new())
}

fn resolve_url(value: &str, base: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty()
        || value.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}')
        || value.contains('\\')
    {
        return Err("认证响应包含无效跳转地址".to_string());
    }
    let candidate = if value.starts_with("http://") || value.starts_with("https://") {
        Url::parse(value).map_err(|_| "认证响应包含无效跳转地址".to_string())?
    } else {
        Url::parse(base)
            .and_then(|base| base.join(value))
            .map_err(|_| "认证响应包含无效跳转地址".to_string())?
    };
    if candidate.username() != ""
        || candidate.password().is_some()
        || candidate.fragment().is_some()
    {
        return Err("认证响应包含不受信任的跳转地址".to_string());
    }
    let callback = Url::parse(CALLBACK_URL).expect("callback URL");
    let is_callback = candidate.scheme() == callback.scheme()
        && candidate.host_str() == callback.host_str()
        && candidate.port() == callback.port()
        && candidate.path() == callback.path();
    let is_auth = candidate.scheme() == "https" && candidate.host_str() == Some("auth.openai.com");
    if !is_auth && !is_callback {
        return Err("认证响应包含不受信任的跳转地址".to_string());
    }
    Ok(candidate.to_string())
}

fn callback_code(value: &str, expected_state: &str) -> Result<Option<String>, String> {
    let Ok(parsed) = Url::parse(value) else {
        return Ok(None);
    };
    let callback = Url::parse(CALLBACK_URL).expect("callback URL");
    if parsed.scheme() != callback.scheme()
        || parsed.host_str() != callback.host_str()
        || parsed.port() != callback.port()
        || parsed.path() != callback.path()
    {
        return Ok(None);
    }
    let mut state = Vec::new();
    let mut code = Vec::new();
    let mut has_error = false;
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "state" => state.push(value.to_string()),
            "code" => code.push(value.to_string()),
            "error" => has_error = true,
            _ => {}
        }
    }
    if state.len() != 1 || expected_state.is_empty() || state[0] != expected_state {
        return Err("OAuth 回调 state 校验失败".to_string());
    }
    if has_error {
        return Err("OAuth 授权被拒绝或已取消".to_string());
    }
    match code.as_slice() {
        [value] if !value.trim().is_empty() => Ok(Some(value.clone())),
        _ => Err("OAuth 回调缺少有效授权码".to_string()),
    }
}

fn with_query(url: &str, params: &[(String, String)]) -> Result<String, String> {
    let mut parsed = Url::parse(url).map_err(|_| "无法构建授权地址".to_string())?;
    {
        let mut query = parsed.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
    }
    Ok(parsed.to_string())
}

struct Navigation {
    code: Option<String>,
    current: String,
    payload: Value,
}

async fn navigate(
    session: &mut AuthSession,
    start_url: &str,
    expected_state: &str,
    params: Option<&[(String, String)]>,
) -> Result<Navigation, String> {
    let mut current = resolve_url(start_url, AUTH_BASE)?;
    let mut pending = params.map(|value| value.to_vec());
    for _ in 0..16 {
        if let Some(code) = callback_code(&current, expected_state)? {
            return Ok(Navigation {
                code: Some(code),
                current,
                payload: Value::Null,
            });
        }
        let target = if let Some(params) = pending.take() {
            with_query(&current, &params)?
        } else {
            current.clone()
        };
        let headers = session.nav_headers(Some(&format!("{AUTH_BASE}/")));
        let reply = session
            .send(Method::GET, &target, headers, RequestBody::Empty)
            .await?;
        check_status(&reply, "授权跳转", true)?;
        if matches!(reply.status, 301 | 302 | 303 | 307 | 308) {
            let location = reply.location();
            if location.is_empty() {
                return Err("认证跳转缺少 Location".to_string());
            }
            current = resolve_url(&location, &target)?;
            continue;
        }
        return Ok(Navigation {
            code: None,
            current: target,
            payload: reply.json(),
        });
    }
    Err("认证跳转次数超过限制".to_string())
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash = 0x811c9dc5_u32;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x01000193);
    }
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x7feb352d);
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(0x846ca68b);
    hash ^= hash >> 16;
    hash
}

fn compact_b64(value: &Value) -> String {
    STANDARD.encode(
        serde_json::to_vec(value)
            .unwrap_or_else(|_| b"null".to_vec()),
    )
}

impl AuthSession {
    fn sentinel_config(&self, sdk_url: &str) -> Vec<Value> {
        let perf_now = 1000.0 + f64::from(random_u8()) * 200.0;
        let time_origin = Utc::now().timestamp_millis() as f64 - perf_now;
        vec![
            json!(3000),
            json!(Utc::now().format("%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)").to_string()),
            json!(4294705152_u64),
            json!(f64::from(random_u8()) / 255.0),
            json!(self.profile.user_agent),
            json!(sdk_url),
            Value::Null,
            json!("en-US"),
            json!("en-US,en"),
            json!(f64::from(random_u8()) / 255.0),
            json!("vendorSub-undefined"),
            json!("location"),
            json!("Object"),
            json!(perf_now),
            json!(uuid::Uuid::new_v4().to_string()),
            json!(""),
            json!([4, 8, 12, 16][usize::from(random_u8()) % 4]),
            json!(time_origin),
            json!(0),
            json!(0),
            json!(1),
            json!(0),
            json!(0),
            json!(0),
            json!(0),
        ]
    }

    fn requirements_token(&self) -> String {
        let mut data = self.sentinel_config(&format!(
            "https://sentinel.openai.com/backend-api/sentinel/sdk.js"
        ));
        data[3] = json!(1);
        data[9] = json!(20);
        format!("gAAAAAC{}~S", compact_b64(&Value::Array(data)))
    }

    fn solve_pow(&self, seed: &str, difficulty: &str) -> String {
        let difficulty = if difficulty.is_empty() {
            "0"
        } else {
            difficulty
        };
        let sdk = format!("https://sentinel.openai.com/sentinel/{SENTINEL_VERSION}/sdk.js");
        let started = Instant::now();
        let mut data = self.sentinel_config(&sdk);
        for index in 0..500_000_u32 {
            data[3] = json!(index);
            data[9] = json!(started.elapsed().as_millis() as u64);
            let payload = compact_b64(&Value::Array(data.clone()));
            let mut input = Vec::with_capacity(seed.len() + payload.len());
            input.extend_from_slice(seed.as_bytes());
            input.extend_from_slice(payload.as_bytes());
            let hash = format!("{:08x}", fnv1a_32(&input));
            let limit = difficulty.len().min(8);
            if hash[..limit] <= difficulty[..limit] {
                return format!("gAAAAAB{payload}~S");
            }
        }
        format!("gAAAAAB{}{}~S", "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D", compact_b64(&Value::Null))
    }

    fn sentinel_fallback(&self, flow: &str) -> String {
        serde_json::to_string(&json!({
            "p": self.requirements_token(),
            "t": Value::Null,
            "c": "",
            "id": self.device_id,
            "flow": flow,
        }))
        .unwrap_or_else(|_| "{}".to_string())
    }

    async fn sentinel_token(&mut self, flow: &str) -> String {
        let req_token = self.requirements_token();
        let body = serde_json::to_string(&json!({
            "p": req_token,
            "id": self.device_id,
            "flow": flow,
        }))
        .unwrap_or_default();
        let headers = vec![
            (CONTENT_TYPE.as_str(), "text/plain;charset=UTF-8".to_string()),
            (
                REFERER.as_str(),
                format!(
                    "https://sentinel.openai.com/backend-api/sentinel/frame.html?sv={SENTINEL_VERSION}"
                ),
            ),
            ("origin", "https://sentinel.openai.com".to_string()),
            ("user-agent", self.profile.user_agent.clone()),
            ("sec-ch-ua-mobile", "?0".to_string()),
            ("sec-ch-ua-platform", self.profile.sec_ch_ua_platform.clone()),
        ];
        let Ok(reply) = self
            .send(
                Method::POST,
                "https://sentinel.openai.com/backend-api/sentinel/req",
                headers,
                RequestBody::Raw(body, "text/plain;charset=UTF-8"),
            )
            .await
        else {
            return self.sentinel_fallback(flow);
        };
        if reply.status != 200 {
            return self.sentinel_fallback(flow);
        }
        let data = reply.json();
        let token = data
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if token.is_empty() {
            return self.sentinel_fallback(flow);
        }
        let proof = data.get("proofofwork");
        let required = proof
            .and_then(|value| value.get("required"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let p = if required {
            self.solve_pow(
                proof
                    .and_then(|value| value.get("seed"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                proof
                    .and_then(|value| value.get("difficulty"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )
        } else {
            self.requirements_token()
        };
        serde_json::to_string(&json!({
            "p": p,
            "t": Value::Null,
            "c": token,
            "id": self.device_id,
            "flow": flow,
        }))
        .unwrap_or_else(|_| self.sentinel_fallback(flow))
    }

    async fn post_json(
        &mut self,
        path: &str,
        body: Value,
        referer: &str,
        stage: &str,
        sentinel_flow: Option<&str>,
    ) -> Result<(String, Value), String> {
        let mut headers = self.json_headers(referer);
        if let Some(flow) = sentinel_flow {
            let token = self.sentinel_token(flow).await;
            headers.push(("openai-sentinel-token", token));
        }
        let url = format!("{AUTH_BASE}{path}");
        let reply = self
            .send(Method::POST, &url, headers, RequestBody::Json(body))
            .await?;
        check_status(&reply, stage, true)?;
        let payload = reply.json();
        Ok((next_url(&reply, &payload, &url)?, payload))
    }

    async fn validate_mfa(&mut self, challenge_url: &str, code: &str) -> Result<(String, Value), String> {
        let target = resolve_url(challenge_url, AUTH_BASE)?;
        let parsed = Url::parse(&target).map_err(|_| "MFA 地址无效".to_string())?;
        if parsed.host_str() != Some("auth.openai.com")
            || !parsed.path().starts_with("/mfa-challenge/")
        {
            return Err("认证响应包含无效的 MFA 地址".to_string());
        }
        let factor_id = parsed
            .path()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();
        if factor_id.is_empty() {
            return Err("认证响应缺少 MFA 标识".to_string());
        }
        self.post_json(
            "/api/accounts/mfa/verify",
            json!({ "id": factor_id, "type": "totp", "code": code }),
            &target,
            "2FA 验证",
            None,
        )
        .await
    }

    async fn consent_next(&mut self, referer: &str, challenge: &str, state: &str) -> Result<(String, Value), String> {
        let mut workspace = self.workspace_id();
        if workspace.is_empty() {
            let headers = self.nav_headers(None);
            let reply = self
                .send(
                    Method::GET,
                    &format!("{AUTH_BASE}/api/accounts/client_auth_session_dump"),
                    headers,
                    RequestBody::Empty,
                )
                .await?;
            check_status(&reply, "工作区授权", false)?;
            let payload = reply.json();
            workspace = payload
                .get("client_auth_session")
                .and_then(|value| value.get("workspaces"))
                .and_then(Value::as_array)
                .and_then(|items| items.first())
                .and_then(|item| item.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
        }
        if !workspace.is_empty() {
            return self
                .post_json(
                    "/api/accounts/workspace/select",
                    json!({ "workspace_id": workspace }),
                    referer,
                    "工作区授权",
                    None,
                )
                .await;
        }
        let verifier = self.login_verifier();
        let mut params: Vec<(String, String)> = vec![
            ("client_id".to_string(), CLIENT_ID.to_string()),
            ("code_challenge_method".to_string(), "S256".to_string()),
            ("code_challenge".to_string(), challenge.to_string()),
            ("state".to_string(), state.to_string()),
            ("codex_cli_simplified_flow".to_string(), "true".to_string()),
            ("id_token_add_organizations".to_string(), "true".to_string()),
            ("redirect_uri".to_string(), CALLBACK_URL.to_string()),
            ("response_type".to_string(), "code".to_string()),
            ("scope".to_string(), SCOPE.to_string()),
        ];
        if verifier.is_empty() {
            params.push(("prompt".to_string(), "login".to_string()));
        } else {
            params.push(("login_verifier".to_string(), verifier));
        }
        Ok((
            with_query(&format!("{AUTH_BASE}/api/oauth/oauth2/auth"), &params)?,
            Value::Null,
        ))
    }

    async fn organization_next(
        &mut self,
        referer: &str,
        organizations: &[Value],
    ) -> Result<(String, Value), String> {
        let organization = organizations
            .iter()
            .find(|org| {
                org.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("personal"))
            })
            .or_else(|| organizations.first())
            .ok_or_else(|| "工作区未返回可选择的组织".to_string())?;
        let org_id = organization
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if org_id.is_empty() {
            return Err("工作区未返回可选择的组织".to_string());
        }
        let project_id = organization
            .get("projects")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(|item| item.get("id"))
            .and_then(Value::as_str)
            .or_else(|| {
                organization
                    .get("default_project_id")
                    .and_then(Value::as_str)
            })
            .or_else(|| organization.get("project_id").and_then(Value::as_str))
            .unwrap_or_default();
        let mut body = json!({ "org_id": org_id });
        if !project_id.is_empty() {
            body["project_id"] = json!(project_id);
        }
        self.post_json(
            "/api/accounts/organization/select",
            body,
            referer,
            "组织授权",
            None,
        )
        .await
    }
}

fn organizations(payload: &Value) -> Vec<Value> {
    let mut result = Vec::new();
    for source in [Some(payload), payload.get("data")].into_iter().flatten() {
        if let Some(items) = source.get("orgs").and_then(Value::as_array) {
            result.extend(items.iter().filter(|item| item.is_object()).cloned());
        }
    }
    result
}

fn jwt_claims(token: &str) -> Value {
    let Some(payload) = token.split('.').nth(1) else {
        return Value::Null;
    };
    URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or(Value::Null)
}

async fn exchange_code(session: &mut AuthSession, code: &str, verifier: &str) -> Result<Value, String> {
    let form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code.to_string()),
        ("redirect_uri".to_string(), CALLBACK_URL.to_string()),
        ("client_id".to_string(), CLIENT_ID.to_string()),
        ("code_verifier".to_string(), verifier.to_string()),
    ];
    let reply = session
        .send(
            Method::POST,
            &format!("{AUTH_BASE}/oauth/token"),
            vec![
                (ACCEPT.as_str(), "application/json".to_string()),
                (
                    CONTENT_TYPE.as_str(),
                    "application/x-www-form-urlencoded".to_string(),
                ),
            ],
            RequestBody::Form(form),
        )
        .await?;
    check_status(&reply, "Token 兑换", false)?;
    let payload = reply.json();
    for key in ["access_token", "refresh_token", "id_token"] {
        if payload
            .get(key)
            .and_then(Value::as_str)
            .is_none_or(|value| value.trim().is_empty())
        {
            return Err(format!("Token 兑换响应缺少有效的 {key}"));
        }
    }
    Ok(payload)
}

fn totp_now(secret: &str) -> Result<String, String> {
    let normalized = normalize_totp_secret(secret)?;
    let key = base32_decode(&normalized)?;
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "系统时间无效".to_string())?
        .as_secs();
    let counter = seconds / 30;
    let digest = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset]) & 0x7f) << 24
        | u32::from(digest[offset + 1]) << 16
        | u32::from(digest[offset + 2]) << 8
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", binary % 1_000_000))
}

fn totp_seconds_remaining() -> u64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default();
    30 - seconds % 30
}

fn normalize_totp_secret(value: &str) -> Result<String, String> {
    let mut secret = value.trim().to_string();
    if secret.to_ascii_lowercase().starts_with("otpauth://") {
        let uri = Url::parse(&secret).map_err(|_| "2FA URI 无效".to_string())?;
        if uri.scheme() != "otpauth" || uri.host_str() != Some("totp") {
            return Err("仅支持 TOTP 类型的 otpauth URI".to_string());
        }
        let mut algorithm = "SHA1".to_string();
        let mut digits = "6".to_string();
        let mut period = "30".to_string();
        let mut found_secret = String::new();
        for (key, value) in uri.query_pairs() {
            match key.as_ref() {
                "secret" => found_secret = value.to_string(),
                "algorithm" => algorithm = value.to_ascii_uppercase(),
                "digits" => digits = value.to_string(),
                "period" => period = value.to_string(),
                _ => {}
            }
        }
        if algorithm != "SHA1" || digits != "6" || period != "30" {
            return Err("仅支持 SHA1、6 位、30 秒的 TOTP".to_string());
        }
        secret = found_secret;
    }
    let normalized: String = secret
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .collect::<String>()
        .to_ascii_uppercase()
        .trim_end_matches('=')
        .to_string();
    if normalized.is_empty() {
        return Err("2FA 密钥为空".to_string());
    }
    if normalized
        .bytes()
        .any(|byte| !matches!(byte, b'A'..=b'Z' | b'2'..=b'7'))
    {
        return Err("2FA 密钥不是有效的 Base32".to_string());
    }
    if base32_decode(&normalized)?.is_empty() {
        return Err("2FA 密钥为空".to_string());
    }
    Ok(normalized)
}

fn base32_decode(value: &str) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(value.len() * 5 / 8);
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in value.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err("2FA 密钥不是有效的 Base32".to_string()),
        };
        buffer = (buffer << 5) | u32::from(digit);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1_u32 << bits) - 1;
        }
    }
    Ok(output)
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut block = [0_u8; 64];
    if key.len() > block.len() {
        let digest = Sha1::digest(key);
        block[..digest.len()].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

async fn login_inner(
    email: &str,
    password: &str,
    totp_secret: &str,
    proxy: Option<&str>,
) -> Result<CodexLoginResult, String> {
    let email = email.trim();
    if !valid_email(email) {
        return Err("请输入有效的账号邮箱".to_string());
    }
    if password.is_empty() {
        return Err("账号密码不能为空".to_string());
    }
    let totp_secret = if totp_secret.trim().is_empty() {
        String::new()
    } else {
        normalize_totp_secret(totp_secret)?
    };
    let (verifier, challenge) = pkce_pair()?;
    let state = random_token(32)?;
    let nonce = random_token(32)?;
    let mut session = AuthSession::new(proxy)?;
    let device_id = session.device_id.clone();
    session.set_cookie("oai-did", &device_id);

    let params: Vec<(String, String)> = vec![
        ("issuer".to_string(), AUTH_BASE.to_string()),
        ("client_id".to_string(), CLIENT_ID.to_string()),
        (
            "audience".to_string(),
            "https://api.openai.com/v1".to_string(),
        ),
        ("redirect_uri".to_string(), CALLBACK_URL.to_string()),
        ("device_id".to_string(), device_id),
        ("screen_hint".to_string(), "login".to_string()),
        ("login_hint".to_string(), email.to_string()),
        ("scope".to_string(), SCOPE.to_string()),
        ("response_type".to_string(), "code".to_string()),
        ("response_mode".to_string(), "query".to_string()),
        ("state".to_string(), state.clone()),
        ("nonce".to_string(), nonce),
        ("code_challenge".to_string(), challenge.clone()),
        ("code_challenge_method".to_string(), "S256".to_string()),
        ("prompt".to_string(), "login".to_string()),
        ("max_age".to_string(), "0".to_string()),
    ];
    let navigation = navigate(
        &mut session,
        &format!("{AUTH_BASE}/api/accounts/authorize"),
        &state,
        Some(&params),
    )
    .await?;
    let mut code = navigation.code;
    let mut current = navigation.current;
    let mut payload = navigation.payload;
    let mut verified_password = false;
    let mut verified_totp = false;
    let mut consent_done = false;
    let mut orgs: Vec<Value> = Vec::new();

    for _ in 0..20 {
        if code.is_some() {
            break;
        }
        code = callback_code(&current, &state)?;
        if code.is_some() {
            break;
        }
        let page = page_type(&payload).to_string();
        if page == "mfa_challenge" {
            if let Some(next) = payload
                .get("page")
                .and_then(|page| page.get("continue_url"))
                .and_then(Value::as_str)
            {
                if !next.is_empty() {
                    current = resolve_url(next, &current)?;
                }
            }
        }
        let path = Url::parse(&current)
            .map(|url| url.path().trim_end_matches('/').to_string())
            .unwrap_or_default();
        let next_url = if matches!(
            page.as_str(),
            "add_phone" | "phone_verification" | "phone_otp"
        ) || matches!(
            path.as_str(),
            "/add-phone" | "/phone-verification" | "/phone-otp"
        ) {
            return Err("phone_verification_required".to_string());
        } else if page == "mfa_challenge" || path.starts_with("/mfa-challenge/") {
            if verified_totp {
                return Err("2FA 验证后仍返回相同验证步骤".to_string());
            }
            if totp_secret.is_empty() {
                return Err("totp_required".to_string());
            }
            if totp_seconds_remaining() <= 4 {
                tokio::time::sleep(Duration::from_secs(totp_seconds_remaining() + 1)).await;
            }
            let code = totp_now(&totp_secret)?;
            let (next, body) = session.validate_mfa(&current, &code).await?;
            verified_totp = true;
            payload = body;
            next
        } else if matches!(
            page.as_str(),
            "email_otp_verification" | "otp_verification"
        ) || matches!(path.as_str(), "/email-verification" | "/email-otp")
        {
            return Err("email_verification_required".to_string());
        } else if matches!(path.as_str(), "/log-in/password" | "/log-in")
            || matches!(page.as_str(), "password" | "login_password")
        {
            if verified_password {
                return Err("密码验证后仍返回登录页".to_string());
            }
            let (next, body) = session
                .post_json(
                    "/api/accounts/password/verify",
                    json!({ "password": password }),
                    &format!("{AUTH_BASE}/log-in/password"),
                    "密码验证",
                    Some("password_verify"),
                )
                .await?;
            verified_password = true;
            payload = body;
            next
        } else if path.contains("/codex/organization") {
            let (next, body) = session.organization_next(&current, &orgs).await?;
            payload = body;
            next
        } else if path.contains("/sign-in-with-chatgpt/") {
            if consent_done {
                return Err("授权确认后仍停留在确认页面".to_string());
            }
            let (next, body) = session.consent_next(&current, &challenge, &state).await?;
            consent_done = true;
            payload = body;
            next
        } else {
            let next = next_url(
                &HttpReply {
                    status: 200,
                    headers: HeaderMap::new(),
                    body: Vec::new(),
                },
                &payload,
                &current,
            )?;
            if next.is_empty() {
                return Err("登录遇到暂不支持的认证步骤".to_string());
            }
            next
        };

        let collected = organizations(&payload);
        if !collected.is_empty() {
            orgs = collected;
        }
        if next_url.is_empty() {
            if matches!(
                page.as_str(),
                "add_phone" | "phone_verification" | "phone_otp"
            ) {
                return Err("phone_verification_required".to_string());
            }
            if matches!(
                page.as_str(),
                "email_otp_verification" | "otp_verification"
            ) {
                return Err("email_verification_required".to_string());
            }
            return Err("认证响应缺少下一步地址".to_string());
        }
        current = resolve_url(&next_url, &current)?;
        code = callback_code(&current, &state)?;
        if code.is_some() {
            break;
        }
        let next_path = Url::parse(&current)
            .map(|url| url.path().trim_end_matches('/').to_string())
            .unwrap_or_default();
        let next_page = page_type(&payload).to_string();
        let is_challenge = matches!(
            next_page.as_str(),
            "mfa_challenge"
                | "email_otp_verification"
                | "otp_verification"
                | "add_phone"
                | "phone_verification"
                | "phone_otp"
                | "password"
                | "login_password"
        ) || matches!(
            next_path.as_str(),
            "/log-in/password"
                | "/log-in"
                | "/email-verification"
                | "/email-otp"
                | "/add-phone"
                | "/phone-verification"
                | "/phone-otp"
        ) || next_path.starts_with("/mfa-challenge/");
        if !is_challenge {
            let page_navigation = navigate(
                &mut session,
                &current,
                &state,
                None,
            )
            .await?;
            payload = page_navigation.payload;
            current = page_navigation.current;
            if let Some(value) = page_navigation.code {
                code = Some(value);
                break;
            }
            let collected = organizations(&payload);
            if !collected.is_empty() {
                orgs = collected;
            }
        }
    }
    let code = code.ok_or_else(|| "认证步骤超过限制，未获得授权码".to_string())?;
    let tokens = exchange_code(&mut session, &code, &verifier).await?;
    let access_token = tokens
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let refresh_token = tokens
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let id_token = tokens
        .get("id_token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let expires_in = tokens
        .get("expires_in")
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .unwrap_or(0)
        .max(0);
    let claims = jwt_claims(&access_token);
    let auth = claims
        .get("https://api.openai.com/auth")
        .cloned()
        .unwrap_or(Value::Null);
    let account_id = auth
        .get("chatgpt_account_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let user_id = auth
        .get("chatgpt_user_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let plan_type = auth
        .get("chatgpt_plan_type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let obtained = Utc::now();
    let expires_at = obtained + ChronoDuration::seconds(expires_in);
    Ok(CodexLoginResult {
        email: email.to_string(),
        access_token,
        refresh_token,
        id_token,
        account_id,
        user_id,
        plan_type,
        expires_in,
        expires_at: expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        obtained_at: obtained.to_rfc3339_opts(SecondsFormat::Secs, true),
        token_type: tokens
            .get("token_type")
            .and_then(Value::as_str)
            .unwrap_or("Bearer")
            .to_string(),
    })
}

pub async fn login_codex_account(
    email: &str,
    password: &str,
    totp_secret: &str,
    proxy: Option<&str>,
    timeout: Duration,
) -> Result<CodexLoginResult, String> {
    tokio::time::timeout(timeout, login_inner(email, password, totp_secret, proxy))
        .await
        .map_err(|_| "登录超时；未保存 Token，可检查网络后重试".to_string())?
}

fn binding_dir(app: &crate::runtime::AppHandle) -> Result<PathBuf, String> {
    if let Ok(dir) = app.host().app_data_dir() {
        if fs::create_dir_all(&dir).is_ok() {
            let probe = dir.join(format!(".write-test-{}", uuid::Uuid::new_v4()));
            if fs::write(&probe, b"").is_ok() {
                let _ = fs::remove_file(probe);
                return Ok(dir);
            }
        }
    }
    let fallback = crate::core_runtime::core_base_dir()?
        .join("data")
        .join("codex-bindings");
    fs::create_dir_all(&fallback).map_err(|error| format!("无法创建绑定目录：{error}"))?;
    Ok(fallback)
}

fn binding_path(app: &crate::runtime::AppHandle) -> Result<PathBuf, String> {
    Ok(binding_dir(app)?.join(BINDING_FILE))
}

fn binding_path_in_dir(dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|error| format!("无法创建绑定目录：{error}"))?;
    Ok(dir.join(BINDING_FILE))
}

fn load_vault(path: &Path) -> Result<BindingVault, String> {
    if !path.exists() {
        return Ok(BindingVault {
            version: 1,
            bindings: Vec::new(),
        });
    }
    let bytes = fs::read(path).map_err(|_| "无法读取自动续期绑定".to_string())?;
    let mut vault: BindingVault =
        serde_json::from_slice(&bytes).map_err(|_| "自动续期绑定文件格式无效".to_string())?;
    if vault.version == 0 {
        vault.version = 1;
    }
    vault.bindings.retain(|entry| !entry.id.is_empty());
    vault.bindings.truncate(MAX_BINDINGS);
    Ok(vault)
}

fn write_vault(path: &Path, vault: &BindingVault) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(vault).map_err(|_| "无法编码自动续期绑定".to_string())?;
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    fs::write(&temp, bytes).map_err(|error| format!("无法保存自动续期绑定：{error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o600));
    }
    if path.exists() {
        fs::remove_file(path).map_err(|error| format!("无法替换自动续期绑定：{error}"))?;
    }
    fs::rename(&temp, path).map_err(|error| format!("无法写入自动续期绑定：{error}"))
}

#[cfg(windows)]
fn protect_secret(bytes: &[u8]) -> Result<String, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| "无法加密登录信息".to_string())?;
    }
    let encrypted = unsafe {
        std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
    }
    Ok(format!("dpapi:{}", STANDARD.encode(encrypted)))
}

#[cfg(windows)]
fn unprotect_secret(value: &str) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let encoded = value
        .strip_prefix("dpapi:")
        .ok_or_else(|| "自动续期绑定加密格式无效".to_string())?;
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| "自动续期绑定加密格式无效".to_string())?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| "无法解密登录信息".to_string())?;
    }
    let plain = unsafe {
        std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
    }
    Ok(plain)
}

#[cfg(not(windows))]
fn protect_secret(bytes: &[u8]) -> Result<String, String> {
    use aes_gcm::{
        aead::{Aead, KeyInit, Nonce},
        Aes256Gcm,
    };
    let key = fallback_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "无法初始化绑定加密".to_string())?;
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| "无法生成绑定随机数".to_string())?;
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce), bytes)
        .map_err(|_| "无法加密登录信息".to_string())?;
    Ok(format!(
        "aes:{}:{}",
        STANDARD.encode(nonce),
        STANDARD.encode(encrypted)
    ))
}

#[cfg(not(windows))]
fn fallback_key() -> Result<Vec<u8>, String> {
    use std::io::Write;
    let path = crate::runtime::default_app_data_dir()?.join(BINDING_KEY_FILE);
    if path.exists() {
        let key = fs::read(&path).map_err(|_| "无法读取绑定加密密钥".to_string())?;
        if key.len() == 32 {
            return Ok(key);
        }
        return Err("绑定加密密钥格式无效".to_string());
    }
    let key = random_bytes(32)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|_| "无法创建绑定加密密钥".to_string())?;
    file.write_all(&key)
        .map_err(|_| "无法保存绑定加密密钥".to_string())?;
    Ok(key)
}

#[cfg(not(windows))]
fn unprotect_secret(value: &str) -> Result<Vec<u8>, String> {
    use aes_gcm::{
        aead::{Aead, KeyInit, Nonce},
        Aes256Gcm,
    };
    let mut pieces = value.split(':');
    if pieces.next() != Some("aes") {
        return Err("自动续期绑定加密格式无效".to_string());
    }
    let nonce = pieces
        .next()
        .and_then(|value| STANDARD.decode(value).ok())
        .ok_or_else(|| "自动续期绑定加密格式无效".to_string())?;
    let encrypted = pieces
        .next()
        .and_then(|value| STANDARD.decode(value).ok())
        .ok_or_else(|| "自动续期绑定加密格式无效".to_string())?;
    let key = fallback_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "无法初始化绑定解密".to_string())?;
    cipher
        .decrypt(Nonce::from_slice(&nonce), encrypted.as_ref())
        .map_err(|_| "无法解密登录信息".to_string())
}

fn encrypt_binding(secret: &BindingSecret) -> Result<String, String> {
    let bytes = serde_json::to_vec(secret).map_err(|_| "无法编码登录信息".to_string())?;
    protect_secret(&bytes)
}

fn decrypt_binding(value: &str) -> Result<BindingSecret, String> {
    let bytes = unprotect_secret(value)?;
    serde_json::from_slice(&bytes).map_err(|_| "自动续期登录信息格式无效".to_string())
}

fn find_binding<'a>(
    vault: &'a BindingVault,
    scope: &str,
    name: &str,
    email: &str,
    account_id: &str,
) -> Option<&'a BindingEntry> {
    let scope = scope.trim();
    let name = name.trim();
    let email = email.trim().to_ascii_lowercase();
    let account_id = account_id.trim();
    let candidates = vault.bindings.iter().filter(|entry| entry.scope == scope);
    if let Some(entry) = candidates
        .clone()
        .find(|entry| !name.is_empty() && entry.name.eq_ignore_ascii_case(name))
    {
        return Some(entry);
    }
    if let Some(entry) = candidates.clone().find(|entry| {
        !account_id.is_empty()
            && entry.account_id == account_id
            && (email.is_empty() || entry.email.eq_ignore_ascii_case(&email))
    }) {
        return Some(entry);
    }
    if !email.is_empty() {
        return candidates
            .clone()
            .find(|entry| entry.email.eq_ignore_ascii_case(&email));
    }
    None
}

fn binding_summary_from_entry(entry: &BindingEntry) -> CodexBindingSummary {
    entry.summary()
}

fn save_binding_in_dir(
    dir: &Path,
    scope: &str,
    name: &str,
    email: &str,
    account_id: &str,
    password: String,
    totp_secret: String,
    proxy: Option<String>,
    allow_update: bool,
) -> Result<CodexBindingSummary, String> {
    if !valid_scope(scope) {
        return Err("自动续期绑定范围无效".to_string());
    }
    if !valid_binding_name(name) {
        return Err("凭证文件名无效".to_string());
    }
    if !valid_email(email) {
        return Err("请输入有效的账号邮箱".to_string());
    }
    if password.is_empty() {
        return Err("账号密码不能为空".to_string());
    }
    let totp_secret = if totp_secret.trim().is_empty() {
        String::new()
    } else {
        normalize_totp_secret(&totp_secret)?
    };
    let proxy = proxy.unwrap_or_default().trim().to_string();
    let _guard = BINDING_LOCK
        .lock()
        .map_err(|_| "自动续期绑定存储不可用".to_string())?;
    let path = binding_path_in_dir(dir)?;
    let mut vault = load_vault(&path)?;
    let now = iso_now();
    let existing = find_binding(&vault, scope, name, email, account_id)
        .map(|entry| (entry.id.clone(), entry.name.clone()));
    if let Some((_, existing_name)) = &existing {
        if !allow_update && !existing_name.eq_ignore_ascii_case(name) {
            return Err(format!("already_bound:{existing_name}"));
        }
    }
    let secret = encrypt_binding(&BindingSecret {
        password,
        totp_secret,
        proxy,
    })?;
    let entry = if let Some((id, _)) = existing {
        let entry = vault
            .bindings
            .iter_mut()
            .find(|entry| entry.id == id)
            .ok_or_else(|| "自动续期绑定不存在".to_string())?;
        entry.name = name.to_string();
        entry.email = email.to_string();
        entry.account_id = account_id.to_string();
        entry.secret = secret;
        entry.last_error.clear();
        entry.clone()
    } else {
        let entry = BindingEntry {
            id: uuid::Uuid::new_v4().to_string(),
            scope: scope.to_string(),
            name: name.to_string(),
            email: email.to_string(),
            account_id: account_id.to_string(),
            secret,
            created_at: now,
            last_login_at: String::new(),
            last_error: String::new(),
        };
        vault.bindings.push(entry.clone());
        if vault.bindings.len() > MAX_BINDINGS {
            vault.bindings.remove(0);
        }
        entry
    };
    vault.version = 1;
    write_vault(&path, &vault)?;
    Ok(binding_summary_from_entry(&entry))
}

pub fn save_codex_binding_for_dir(
    dir: &Path,
    scope: &str,
    name: &str,
    email: &str,
    account_id: &str,
    password: &str,
    totp_secret: &str,
    proxy: Option<&str>,
) -> Result<CodexBindingSummary, String> {
    save_binding_in_dir(
        dir,
        scope,
        name,
        email,
        account_id,
        password.to_string(),
        totp_secret.to_string(),
        proxy.map(str::to_string),
        true,
    )
}

#[ecpa_macros::ecpa_command]
pub async fn codex_account_login(
    gui_config_state: crate::runtime::State<'_, crate::GuiConfigState>,
    email: String,
    password: String,
    totp_secret: String,
    proxy: Option<String>,
) -> Result<CodexLoginResult, String> {
    let configured = gui_config_state
        .snapshot()
        .ok()
        .map(|config| config.proxy_url);
    let proxy = effective_proxy(proxy, configured);
    login_codex_account(
        &email,
        &password,
        &totp_secret,
        proxy.as_deref(),
        Duration::from_secs(180),
    )
    .await
}

#[ecpa_macros::ecpa_command]
pub fn codex_binding_save(
    app: crate::runtime::AppHandle,
    scope: String,
    name: String,
    email: String,
    account_id: String,
    password: String,
    totp_secret: String,
    proxy: Option<String>,
    allow_update: Option<bool>,
) -> Result<CodexBindingSummary, String> {
    let dir = binding_dir(&app)?;
    save_binding_in_dir(
        &dir,
        &scope,
        &name,
        &email,
        &account_id,
        password,
        totp_secret,
        proxy,
        allow_update.unwrap_or(false),
    )
}

#[ecpa_macros::ecpa_command]
pub fn codex_binding_list(
    app: crate::runtime::AppHandle,
    scope: String,
) -> Result<Vec<CodexBindingSummary>, String> {
    let all_scopes = scope.trim().is_empty();
    if !all_scopes && !valid_scope(&scope) {
        return Ok(Vec::new());
    }
    let path = binding_path(&app)?;
    let vault = load_vault(&path)?;
    Ok(vault
        .bindings
        .iter()
        .filter(|entry| all_scopes || entry.scope == scope)
        .map(binding_summary_from_entry)
        .collect())
}

#[ecpa_macros::ecpa_command]
pub fn codex_binding_delete(
    app: crate::runtime::AppHandle,
    scope: String,
    id: String,
) -> Result<bool, String> {
    if !valid_scope(&scope) || id.trim().is_empty() {
        return Ok(false);
    }
    let _guard = BINDING_LOCK
        .lock()
        .map_err(|_| "自动续期绑定存储不可用".to_string())?;
    let path = binding_path(&app)?;
    let mut vault = load_vault(&path)?;
    let before = vault.bindings.len();
    vault
        .bindings
        .retain(|entry| !(entry.scope == scope && entry.id == id));
    if vault.bindings.len() == before {
        return Ok(false);
    }
    write_vault(&path, &vault)?;
    Ok(true)
}

#[ecpa_macros::ecpa_command]
pub async fn codex_binding_login(
    app: crate::runtime::AppHandle,
    gui_config_state: crate::runtime::State<'_, crate::GuiConfigState>,
    scope: String,
    id: String,
) -> Result<CodexLoginResult, String> {
    let dir = binding_dir(&app)?;
    let configured = gui_config_state
        .snapshot()
        .ok()
        .map(|config| config.proxy_url);
    login_codex_binding_for_dir(&dir, &scope, &id, configured.as_deref()).await
}

pub async fn login_codex_binding_for_dir(
    dir: &Path,
    scope: &str,
    id: &str,
    configured_proxy: Option<&str>,
) -> Result<CodexLoginResult, String> {
    if !valid_scope(scope) || id.trim().is_empty() {
        return Err("自动续期绑定不存在".to_string());
    }
    let path = binding_path_in_dir(dir)?;
    let entry = {
        let vault = load_vault(&path)?;
        vault
            .bindings
            .iter()
            .find(|entry| entry.scope == scope && entry.id == id)
            .cloned()
            .ok_or_else(|| "自动续期绑定不存在".to_string())?
    };
    let secret = decrypt_binding(&entry.secret)?;
    let proxy = effective_proxy(
        if secret.proxy.trim().is_empty() {
            None
        } else {
            Some(secret.proxy.clone())
        },
        configured_proxy.map(str::to_string),
    );
    let result = login_codex_account(
        &entry.email,
        &secret.password,
        &secret.totp_secret,
        proxy.as_deref(),
        Duration::from_secs(180),
    )
    .await;
    let _guard = BINDING_LOCK
        .lock()
        .map_err(|_| "自动续期绑定存储不可用".to_string())?;
    let mut vault = load_vault(&path)?;
    if let Some(saved) = vault
        .bindings
        .iter_mut()
        .find(|saved| saved.scope == scope && saved.id == entry.id)
    {
        match &result {
            Ok(_) => {
                saved.last_login_at = iso_now();
                saved.last_error.clear();
            }
            Err(error) => saved.last_error = safe_binding_error(error),
        }
    }
    write_vault(&path, &vault)?;
    result
}

fn safe_binding_error(error: &str) -> String {
    if error.starts_with("rate_limited:") || error == "verification_required" {
        return error.to_string();
    }
    let text = error.trim();
    if text.len() > 180 {
        return "自动续期登录失败".to_string();
    }
    text.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_matches_rfc6238_sha1_vector() {
        assert_eq!(
            normalize_totp_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let key = base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(key.as_slice(), b"12345678901234567890");
        let digest = hmac_sha1(&key, &1_u64.to_be_bytes());
        let offset = usize::from(digest[19] & 0x0f);
        let binary = (u32::from(digest[offset]) & 0x7f) << 24
            | u32::from(digest[offset + 1]) << 16
            | u32::from(digest[offset + 2]) << 8
            | u32::from(digest[offset + 3]);
        assert_eq!(binary % 100_000_000, 94_287_082);
    }

    #[test]
    fn otpauth_uri_is_restricted_to_supported_profile() {
        assert!(normalize_totp_secret(
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30"
        )
        .is_ok());
        assert!(normalize_totp_secret(
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256"
        )
        .is_err());
    }

    #[test]
    fn binding_names_and_scopes_reject_paths() {
        assert!(valid_binding_name("codex-a@example.com-plus.json"));
        assert!(!valid_binding_name("../codex.json"));
        assert!(valid_scope("remote:https://cpa.example.com"));
        assert!(!valid_scope("remote scope"));
    }

    #[test]
    fn duplicate_save_is_rejected_but_explicit_update_is_allowed() {
        let dir = std::env::temp_dir().join(format!("codex-binding-test-{}", uuid::Uuid::new_v4()));
        let first = save_binding_in_dir(
            &dir,
            "local",
            "codex-one.json",
            "same@example.com",
            "account-1",
            "password".to_string(),
            String::new(),
            None,
            false,
        )
        .unwrap();
        let duplicate = save_binding_in_dir(
            &dir,
            "local",
            "codex-two.json",
            "same@example.com",
            "account-1",
            "password".to_string(),
            String::new(),
            None,
            false,
        );
        assert!(duplicate.unwrap_err().starts_with("already_bound:"));
        let updated = save_binding_in_dir(
            &dir,
            "local",
            "codex-one.json",
            "same@example.com",
            "account-1",
            "password-2".to_string(),
            String::new(),
            None,
            true,
        )
        .unwrap();
        assert_eq!(updated.id, first.id);
        let _ = fs::remove_dir_all(dir);
    }
}
