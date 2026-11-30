//! `zero login` / `zero logout` for the OpenCode Console (SEC-11, PRV-09).
//!
//! The device authorization flow itself lives in `zero-secrets::signin`; this
//! module only parses the CLI surface, shows the verification URL and user
//! code, polls through the real HTTP transport, and stores the returned
//! [`TokenSet`] in the machine-bound encrypted credential store.
//!
//! Secrets never reach the terminal: only the account label, the store path,
//! and the expiry are printed. The device code, access token, and refresh token
//! stay in memory and on disk inside the encrypted envelope.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zero_secrets::credentials::EncryptedStore;
use zero_secrets::signin::{
    open_system_browser, DeviceCode, DeviceSignIn, OAuthClient, ReqwestTransport, ThreadSleeper,
    TokenSet, OPENCODE_CONSOLE,
};
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::paths::{self, PathKind};

/// The one provider wired to a real sign-in flow in this milestone.
pub const PROVIDER: &str = "opencode";
const DEFAULT_ACCOUNT: &str = "default";
const STORE_FILE: &str = "credentials.enc";

/// The stored value. `TokenSet` is flattened so existing readers that parse a
/// bare `TokenSet` keep working; `expires_at_ms` is the absolute deadline that
/// `TokenSet::expires_in_s` alone cannot express after the process exits.
#[derive(Debug, Serialize, Deserialize)]
struct StoredCredential {
    #[serde(flatten)]
    tokens: TokenSet,
    #[serde(default)]
    expires_at_ms: Option<i64>,
}

#[derive(Debug, Default)]
struct Options {
    provider: Option<String>,
    status: bool,
    refresh: bool,
    all: bool,
    json: bool,
    no_browser: bool,
    passphrase_stdin: bool,
    base: Option<String>,
    data_dir: Option<PathBuf>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self> {
        let mut options = Options::default();
        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--status" => options.status = true,
                "--refresh" => options.refresh = true,
                "--all" => options.all = true,
                "--json" => options.json = true,
                "--no-browser" => options.no_browser = true,
                "--passphrase-stdin" => options.passphrase_stdin = true,
                "--base" | "--data-dir" => {
                    index += 1;
                    let value = args.get(index).cloned().ok_or_else(|| {
                        ZeroError::new(ErrorCode::InvalidInput, format!("{arg} needs a value"))
                    })?;
                    if arg == "--base" {
                        options.base = Some(value);
                    } else {
                        options.data_dir = Some(PathBuf::from(value));
                    }
                }
                other if other.starts_with('-') => {
                    return Err(ZeroError::new(
                        ErrorCode::InvalidInput,
                        format!("unknown option `{other}`"),
                    ));
                }
                other => {
                    if options.provider.is_some() {
                        return Err(ZeroError::new(
                            ErrorCode::InvalidInput,
                            format!("unexpected argument `{other}`"),
                        ));
                    }
                    options.provider = Some(other.to_string());
                }
            }
            index += 1;
        }
        if options.status && options.refresh {
            return Err(ZeroError::new(
                ErrorCode::InvalidInput,
                "--status and --refresh cannot be combined",
            ));
        }
        Ok(options)
    }
}

/// `zero login [opencode] [--status] [--refresh] [--json] [--base URL]
/// [--no-browser] [--data-dir DIR] [--passphrase-stdin]`
pub fn login(args: &[String]) -> ExitCode {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(error) => return usage(&error),
    };
    if !options.status && options.provider.is_none() {
        eprintln!("login: name a provider, for example `zero login opencode`");
        return ExitCode::from(2);
    }
    let provider = options.provider.clone().unwrap_or_else(|| PROVIDER.to_string());
    if !provider.eq_ignore_ascii_case(PROVIDER) {
        report_error(
            ErrorCode::Unavailable,
            &format!("no sign-in flow ships for `{provider}`; only `{PROVIDER}` is wired"),
        );
        return ExitCode::FAILURE;
    }
    match run_login(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failure(&error),
    }
}

/// `zero logout [opencode] [--all] [--data-dir DIR] [--passphrase-stdin]`
pub fn logout(args: &[String]) -> ExitCode {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(error) => return usage(&error),
    };
    if !options.all && options.provider.is_none() {
        eprintln!("logout: name a provider, for example `zero logout opencode`");
        return ExitCode::from(2);
    }
    if let Some(provider) = options.provider.as_deref() {
        if !provider.eq_ignore_ascii_case(PROVIDER) {
            report_error(
                ErrorCode::Unavailable,
                &format!("no stored credential flow ships for `{provider}`"),
            );
            return ExitCode::FAILURE;
        }
    }
    match run_logout(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failure(&error),
    }
}

fn run_login(options: &Options) -> Result<()> {
    let data_dir = data_dir(options);
    let store_path = data_dir.join(STORE_FILE);
    let passphrase = read_passphrase(options.passphrase_stdin)?;

    if options.status {
        return status(&store_path, passphrase.as_deref(), options.json);
    }

    if options.refresh {
        let mut store = open_store(&store_path, passphrase.as_deref())?;
        return refresh(&mut store, options, &store_path);
    }

    // Sign in before touching the store so a denied or expired code leaves no
    // empty credential file behind.
    let base = options.base.clone().unwrap_or_else(|| OPENCODE_CONSOLE.to_string());
    let tokens = sign_in(&base, options.no_browser)?;
    let account = account_label(&tokens);
    let expires_at_ms = expiry_from_now(&tokens);
    let mut tokens = tokens;
    tokens.account = Some(account.clone());
    let stored = StoredCredential { tokens, expires_at_ms };
    let mut store = open_store(&store_path, passphrase.as_deref())?;
    store.set(PROVIDER, &account, &serde_json::to_string(&stored)?)?;
    print_success("signed in to", &account, &store_path, expires_at_ms, options.json);
    Ok(())
}

fn run_logout(options: &Options) -> Result<()> {
    let data_dir = data_dir(options);
    let store_path = data_dir.join(STORE_FILE);

    if options.all {
        let removed = remove_all(&store_path)?;
        if removed == 0 {
            println!("no stored credentials at {}", store_path.display());
        } else {
            println!("removed all stored credentials at {}", data_dir.display());
        }
        return Ok(());
    }

    let provider = PROVIDER;
    if !store_path.exists() {
        println!("no stored credential for `{provider}` at {}", store_path.display());
        return Ok(());
    }
    let passphrase = read_passphrase(options.passphrase_stdin)?;
    let mut store = open_store(&store_path, passphrase.as_deref())?;
    let accounts = store.accounts(provider);
    if accounts.is_empty() {
        println!("no stored credential for `{provider}` at {}", store_path.display());
        return Ok(());
    }
    for account in &accounts {
        store.delete(provider, account)?;
    }
    let plural = if accounts.len() == 1 { "" } else { "s" };
    println!(
        "signed out of `{provider}` ({}) at {}",
        format_args!("{} credential{plural}", accounts.len()),
        store_path.display()
    );
    Ok(())
}

/// Start the device flow, show the code, and poll until approval.
fn sign_in(base: &str, no_browser: bool) -> Result<TokenSet> {
    let sign_in = DeviceSignIn::with_base(base);
    let transport = ReqwestTransport;
    let device = sign_in.begin(&transport)?;
    announce(&device, no_browser);
    let mut sleeper = ThreadSleeper;
    sign_in.complete(&transport, &device, &mut sleeper)
}

/// Print the verification URL and user code, and only open a browser when the
/// caller is genuinely interactive. Never prints `device_code`.
fn announce(device: &DeviceCode, no_browser: bool) {
    let mut stderr = io::stderr();
    let _ = writeln!(
        stderr,
        "Open {} in a browser and enter the code {}.",
        device.verification_uri, device.user_code
    );
    let _ = writeln!(
        stderr,
        "Waiting for approval; the code expires in {}s.",
        device.expires_in_s
    );
    let _ = stderr.flush();
    if !no_browser && io::stdin().is_terminal() {
        if let Err(error) = open_system_browser(&device.verification_uri) {
            let _ = writeln!(stderr, "could not open the browser: {}", error.message());
        }
    }
}

fn refresh(store: &mut EncryptedStore, options: &Options, store_path: &Path) -> Result<()> {
    let account = store.active(PROVIDER).ok_or_else(|| {
        ZeroError::new(
            ErrorCode::ProviderAuth,
            format!(
                "no stored `{PROVIDER}` credential at {}; run `zero login opencode`",
                store_path.display()
            ),
        )
    })?;
    let encoded = store.get(PROVIDER, &account)?.ok_or_else(|| {
        ZeroError::new(
            ErrorCode::ProviderAuth,
            format!("no stored `{PROVIDER}` credential for `{account}`; run `zero login opencode`"),
        )
    })?;
    let mut previous: StoredCredential = serde_json::from_str(&encoded)?;
    let refresh_token = previous
        .tokens
        .refresh_token
        .clone()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            ZeroError::new(
                ErrorCode::ProviderAuth,
                format!(
                    "the stored `{PROVIDER}` credential has no refresh token; run `zero login opencode`"
                ),
            )
        })?;

    let base = options.base.clone().unwrap_or_else(|| OPENCODE_CONSOLE.to_string());
    let client = OAuthClient::opencode_console(&base);
    let mut tokens = client.refresh(&ReqwestTransport, &refresh_token)?;
    if tokens.refresh_token.as_deref().is_none_or(str::is_empty) {
        tokens.refresh_token = Some(refresh_token);
    }
    tokens.account = Some(account.clone());
    let expires_at_ms = expiry_from_now(&tokens);
    previous.tokens = tokens;
    previous.expires_at_ms = expires_at_ms;
    store.set(PROVIDER, &account, &serde_json::to_string(&previous)?)?;
    print_success("refreshed", &account, store_path, expires_at_ms, options.json);
    Ok(())
}

fn status(store_path: &Path, passphrase: Option<&str>, json: bool) -> Result<()> {
    let mut account = None;
    let mut expires_at_ms = None;
    if store_path.exists() {
        let mut store = open_store(store_path, passphrase)?;
        if let Some(active) = store.active(PROVIDER) {
            if let Some(encoded) = store.get(PROVIDER, &active)? {
                let stored: StoredCredential = serde_json::from_str(&encoded)?;
                account = Some(stored.tokens.account.clone().unwrap_or(active));
                expires_at_ms = stored.expires_at_ms;
            }
        }
    }

    if json {
        let value = serde_json::json!({
            "provider": PROVIDER,
            "account": account,
            "expires_at_ms": expires_at_ms,
            "stored": account.is_some(),
        });
        println!("{value}");
    } else if let Some(account) = account {
        match expires_at_ms {
            Some(expires_at_ms) => println!(
                "{PROVIDER}: stored (account `{account}`, {})",
                describe_expiry(expires_at_ms)
            ),
            None => println!("{PROVIDER}: stored (account `{account}`, expiry unknown)"),
        }
    } else {
        println!("{PROVIDER}: no stored credential at {}", store_path.display());
    }
    Ok(())
}

fn print_success(verb: &str, account: &str, store_path: &Path, expires_at_ms: Option<i64>, json: bool) {
    let free_models = opencode_free_model_count();
    if json {
        let value = serde_json::json!({
            "provider": PROVIDER,
            "account": account,
            "expires_at_ms": expires_at_ms,
            "stored": true,
            "path": store_path.display().to_string(),
            "opencode_free_models": free_models,
        });
        println!("{value}");
        return;
    }
    println!("{verb} `{PROVIDER}` as `{account}`; credential stored at {}", store_path.display());
    if let Some(expires_at_ms) = expires_at_ms {
        println!("  {}", describe_expiry(expires_at_ms));
    }
    if let Some(free_models) = free_models {
        println!("  {free_models} OpenCode free models are listed in the model table");
    }
}

/// Count the zero-cost `opencode` rows in the shipped model table. Best effort:
/// a table that cannot be read must not fail a successful sign-in.
fn opencode_free_model_count() -> Option<usize> {
    let seed = zero_model::seed_default();
    Some(
        seed.models
            .iter()
            .filter(|entry| {
                entry.provider == PROVIDER && entry.cost.combined_micros_per_mtok() == 0
            })
            .count(),
    )
}

fn account_label(tokens: &TokenSet) -> String {
    tokens
        .account
        .clone()
        .filter(|account| !account.is_empty())
        .unwrap_or_else(|| DEFAULT_ACCOUNT.to_string())
}

fn expiry_from_now(tokens: &TokenSet) -> Option<i64> {
    tokens
        .expires_in_s
        .filter(|seconds| *seconds > 0)
        .map(|seconds| now_ms().saturating_add(seconds.saturating_mul(1000)))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

fn describe_expiry(expires_at_ms: i64) -> String {
    let remaining = expires_at_ms.saturating_sub(now_ms());
    if remaining <= 0 {
        format!("expired {}s ago", remaining.saturating_neg() / 1000)
    } else {
        format!("expires in {}s", remaining / 1000)
    }
}

fn data_dir(options: &Options) -> PathBuf {
    options
        .data_dir
        .clone()
        .unwrap_or_else(|| paths::current(PathKind::Data))
}

fn open_store(path: &Path, passphrase: Option<&str>) -> Result<EncryptedStore> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            ZeroError::new(
                ErrorCode::Io,
                format!("cannot create {}: {error}", parent.display()),
            )
        })?;
    }
    EncryptedStore::open(path, passphrase)
}

fn read_passphrase(from_stdin: bool) -> Result<Option<String>> {
    if !from_stdin {
        return Ok(None);
    }
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|error| ZeroError::new(ErrorCode::Io, format!("reading passphrase: {error}")))?;
    let passphrase = line.trim_end_matches(['\r', '\n']).to_string();
    if passphrase.is_empty() {
        return Err(ZeroError::new(
            ErrorCode::InvalidInput,
            "the passphrase read from stdin is empty",
        ));
    }
    Ok(Some(passphrase))
}

/// Delete the store and its machine key, which clears every provider at once.
fn remove_all(store_path: &Path) -> Result<usize> {
    let mut removed = 0;
    for path in [
        store_path.to_path_buf(),
        store_path.with_extension("machine"),
        store_path.with_extension("tmp"),
    ] {
        if path.exists() {
            std::fs::remove_file(&path).map_err(|error| {
                ZeroError::new(ErrorCode::Io, format!("cannot remove {}: {error}", path.display()))
            })?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn usage(error: &ZeroError) -> ExitCode {
    report_error(error.code(), error.message());
    ExitCode::from(2)
}

fn failure(error: &ZeroError) -> ExitCode {
    report_error(error.code(), error.message());
    ExitCode::FAILURE
}

fn report_error(code: ErrorCode, message: &str) {
    eprintln!("error {}: {message}", code.as_str());
    eprintln!("  {}", code.remediation());
}
