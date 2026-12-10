use super::*;
use pretty_assertions::assert_eq;
use serde_json::json;
use tempfile::tempdir;

fn write_settings(home: &Path, executable: &Path, provider: &str) -> io::Result<()> {
    let executable = toml::Value::String(executable.to_string_lossy().into_owned());
    let provider = toml::Value::String(provider.to_string());
    fs::write(
        home.join(SETTINGS_FILE),
        format!("executable = {executable}\nprovider = {provider}\n"),
    )
}

#[test]
fn secretspec_authority_is_pinned_and_installations_are_distinct() -> anyhow::Result<()> {
    let executable = std::env::current_exe()?;
    let first = tempdir()?;
    let second = tempdir()?;
    write_settings(first.path(), &executable, "keyring://")?;
    write_settings(second.path(), &executable, "keyring://")?;

    let store = SecretSpecStore::open(first.path())?;
    let name = SecretName::new("CODEX_AUTH")?;
    assert_eq!(store, SecretSpecStore::open(first.path())?);
    assert_ne!(
        store.scoped_name(&name),
        SecretSpecStore::open(second.path())?.scoped_name(&name),
    );

    write_settings(first.path(), &executable, "file:///new-store")?;
    let updated = SecretSpecStore::open(first.path())?;
    assert_ne!(store, updated);
    assert_eq!(store.scoped_name(&name), updated.scoped_name(&name));
    Ok(())
}

#[test]
fn secretspec_requires_an_explicit_provider_uri_and_absolute_executable() -> anyhow::Result<()> {
    let home = tempdir()?;
    write_settings(home.path(), Path::new("secretspec"), "keyring://")?;
    assert_eq!(
        SecretSpecStore::open(home.path()).unwrap_err().kind(),
        io::ErrorKind::InvalidInput,
    );

    write_settings(home.path(), &std::env::current_exe()?, "provider-alias")?;
    assert_eq!(
        SecretSpecStore::open(home.path()).unwrap_err().kind(),
        io::ErrorKind::InvalidInput,
    );
    Ok(())
}

#[test]
#[ignore = "requires an installed SecretSpec resolver; set CODEX_TEST_SECRETSPEC to its absolute path"]
fn secretspec_persists_rotates_and_deletes_oauth_records() -> anyhow::Result<()> {
    let root = tempdir()?;
    let resolver = std::env::var("CODEX_TEST_SECRETSPEC")?;
    let credentials = root.path().join("synthetic.env");
    File::create(&credentials)?;
    let provider = format!("dotenv://{}", credentials.display());
    write_settings(root.path(), Path::new(&resolver), &provider)?;
    let store = SecretSpecStore::open(root.path())?;
    let codex = SecretName::new("CODEX_AUTH")?;
    let mcp = SecretName::new("MCP_OAUTH_TEST")?;
    let login = json!({"refresh_token": "fixture-login"});
    let first = json!({"refresh_token": "fixture-mcp"});
    let rotated = json!({"refresh_token": "fixture-mcp-rotated"});

    assert_eq!(store.load::<serde_json::Value>(&codex)?, None);
    store.save(&codex, &login)?;
    store.save(&mcp, &first)?;
    let restarted = SecretSpecStore::open(root.path())?;
    assert_eq!(restarted.load(&codex)?, Some(login));
    assert_eq!(restarted.load(&mcp)?, Some(first));
    restarted.save(&mcp, &rotated)?;
    assert!(restarted.delete(&codex)?);
    assert!(!restarted.delete(&codex)?);
    assert_eq!(store.load::<serde_json::Value>(&codex)?, None);
    assert_eq!(store.load(&mcp)?, Some(rotated));
    Ok(())
}
