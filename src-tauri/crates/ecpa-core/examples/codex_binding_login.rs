#[tokio::main]
async fn main() {
    let dir = std::env::var("CODEX_APP_DATA_DIR").expect("CODEX_APP_DATA_DIR");
    let scope = std::env::var("CODEX_SCOPE").unwrap_or_else(|_| "local".to_string());
    let id = std::env::var("CODEX_BINDING_ID").expect("CODEX_BINDING_ID");
    let proxy = std::env::var("CODEX_PROXY").ok();
    match ecpa_core::codex_account::login_codex_binding_for_dir(
        std::path::Path::new(&dir),
        &scope,
        &id,
        proxy.as_deref(),
    )
    .await
    {
        Ok(result) => println!(
            "OK {} {} {} at={} rt={}",
            result.email,
            result.account_id,
            result.plan_type,
            result.access_token.len(),
            result.refresh_token.len()
        ),
        Err(error) => {
            println!("ERR {error}");
            std::process::exit(1);
        }
    }
}
