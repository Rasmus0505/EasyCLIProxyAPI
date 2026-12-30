use std::time::Duration;

#[tokio::main]
async fn main() {
    let email = std::env::var("CODEX_EMAIL").expect("CODEX_EMAIL");
    let password = std::env::var("CODEX_PASSWORD").expect("CODEX_PASSWORD");
    let totp = std::env::var("CODEX_TOTP_SECRET").expect("CODEX_TOTP_SECRET");
    let proxy = std::env::var("CODEX_PROXY").ok();
    match ecpa_core::codex_account::login_codex_account(
        &email,
        &password,
        &totp,
        proxy.as_deref(),
        Duration::from_secs(180),
    )
    .await
    {
        Ok(result) => println!(
            "OK email={} account={} plan={} at={} rt={} id={} expires={}",
            result.email,
            result.account_id,
            result.plan_type,
            result.access_token.len(),
            result.refresh_token.len(),
            result.id_token.len(),
            result.expires_at
        ),
        Err(error) => {
            println!("ERR {error}");
            std::process::exit(1);
        }
    }
}
