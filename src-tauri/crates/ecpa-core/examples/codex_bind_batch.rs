use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::{fs, path::{Path, PathBuf}, time::Duration};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Account {
    email: String,
    password: String,
    #[serde(default)]
    totp_secret: String,
    name: String,
}

fn merge_auth(existing: Option<Value>, result: &ecpa_core::codex_account::CodexLoginResult) -> Value {
    let mut object = existing
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_else(Map::new);
    object.insert("type".into(), Value::String("codex".into()));
    object.insert("email".into(), Value::String(result.email.clone()));
    object.insert("access_token".into(), Value::String(result.access_token.clone()));
    object.insert("refresh_token".into(), Value::String(result.refresh_token.clone()));
    object.insert("id_token".into(), Value::String(result.id_token.clone()));
    object.insert("account_id".into(), Value::String(result.account_id.clone()));
    object.insert("plan_type".into(), Value::String(result.plan_type.clone()));
    object.insert("expired".into(), Value::String(result.expires_at.clone()));
    object.insert("last_refresh".into(), Value::String(result.obtained_at.clone()));
    for key in [
        "requires_sign_in",
        "renewal_state",
        "status_message",
        "last_error",
        "access_token_expires_at",
        "unavailable",
    ] {
        object.remove(key);
    }
    Value::Object(object)
}

fn backup(path: &Path, backup_dir: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    fs::create_dir_all(backup_dir).map_err(|error| error.to_string())?;
    let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("credential.json");
    fs::copy(path, backup_dir.join(name)).map_err(|error| error.to_string())?;
    Ok(())
}

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    fs::write(&temp, serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    if path.exists() {
        fs::remove_file(path).map_err(|error| error.to_string())?;
    }
    fs::rename(temp, path).map_err(|error| error.to_string())
}

#[tokio::main]
async fn main() {
    let batch = std::env::var("CODEX_BATCH_FILE").expect("CODEX_BATCH_FILE");
    let oauth_dir = PathBuf::from(std::env::var("CODEX_OAUTH_DIR").expect("CODEX_OAUTH_DIR"));
    let app_data = PathBuf::from(std::env::var("CODEX_APP_DATA_DIR").expect("CODEX_APP_DATA_DIR"));
    let scope = std::env::var("CODEX_SCOPE").unwrap_or_else(|_| "local".to_string());
    let proxy = std::env::var("CODEX_PROXY").ok();
    let raw = fs::read_to_string(&batch).expect("read batch file");
    let accounts: Vec<Account> = serde_json::from_str(&raw).expect("parse batch file");
    let backup_dir = oauth_dir.join(format!("backups-account-2fa-{}", Utc::now().format("%Y%m%d-%H%M%S")));
    for account in accounts {
        match ecpa_core::codex_account::login_codex_account(
            &account.email,
            &account.password,
            &account.totp_secret,
            proxy.as_deref(),
            Duration::from_secs(180),
        )
        .await
        {
            Ok(result) => {
                let path = oauth_dir.join(&account.name);
                let existing = fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| serde_json::from_str::<Value>(&text).ok());
                let merged = merge_auth(existing, &result);
                if let Err(error) = backup(&path, &backup_dir).and_then(|_| write_json(&path, &merged)) {
                    println!("ERR {} write: {}", account.email, error);
                    continue;
                }
                match ecpa_core::codex_account::save_codex_binding_for_dir(
                    &app_data,
                    &scope,
                    &account.name,
                    &result.email,
                    &result.account_id,
                    &account.password,
                    &account.totp_secret,
                    proxy.as_deref(),
                ) {
                    Ok(binding) => println!(
                        "OK {} {} {} {}",
                        account.email, result.account_id, result.plan_type, binding.id
                    ),
                    Err(error) => println!("ERR {} binding: {}", account.email, error),
                }
            }
            Err(error) => println!("ERR {} login: {}", account.email, error),
        }
    }
}
