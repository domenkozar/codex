use crate::SecretName;
use secretspec_ipc::blocking::ResolverSession;
use secretspec_ipc::deadline::unix_ms_after;
use secretspec_ipc::error::Error;
use secretspec_ipc::error::ErrorKind;
use secretspec_ipc::launch::Environment;
use secretspec_ipc::launch::LaunchOptions;
use secretspec_ipc::protocol::Limits;
use secretspec_ipc::protocol::Product;
use secretspec_ipc::protocol::resolver::DeleteParams;
use secretspec_ipc::protocol::resolver::GetParams;
use secretspec_ipc::protocol::resolver::GetResult;
use secretspec_ipc::protocol::resolver::InitializeApplication;
use secretspec_ipc::protocol::resolver::Manifest;
use secretspec_ipc::protocol::resolver::Purpose;
use secretspec_ipc::protocol::resolver::Representation;
use secretspec_ipc::protocol::resolver::SetParams;
use secretspec_ipc::protocol::resolver::Source;
use secretspec_ipc::protocol::resolver::method;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::fs::TryLockError;
use std::io;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use tempfile::NamedTempFile;
use zeroize::Zeroize;
use zeroize::Zeroizing;

const SETTINGS_FILE: &str = "secretspec-credentials.toml";
const INSTALLATION_ID_FILE: &str = "secretspec-credential-id";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

// Enough for the OS keyring and ordinary user configuration. Provider-specific
// credentials and settings are explicit grants from the settings file.
const BASE_ENV: &[&str] = &[
    "APPDATA",
    "DBUS_SESSION_BUS_ADDRESS",
    "HOME",
    "LANG",
    "LOCALAPPDATA",
    "PATH",
    "SystemRoot",
    "TEMP",
    "TMPDIR",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "XDG_STATE_HOME",
];

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Settings {
    executable: PathBuf,
    provider: String,
    #[serde(default)]
    env: Vec<String>,
}

/// A pinned SecretSpec provider and installation namespace for Codex-owned credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretSpecStore {
    settings: Arc<Settings>,
    base_dir: String,
    installation_id: String,
}

impl fmt::Debug for SecretSpecStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretSpecStore")
            .finish_non_exhaustive()
    }
}

impl SecretSpecStore {
    /// Settings live in Codex home so project manifests cannot select the OAuth store.
    pub fn open(codex_home: &Path) -> io::Result<Self> {
        let contents = fs::read_to_string(codex_home.join(SETTINGS_FILE)).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not read {SETTINGS_FILE}: {error}"),
            )
        })?;
        let contents = Zeroizing::new(contents);
        let mut settings: Settings = toml::from_str(&contents).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid {SETTINGS_FILE}"),
            )
        })?;
        if !settings.executable.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SecretSpec credential storage requires an absolute executable path",
            ));
        }
        settings.provider = settings.provider.trim().to_owned();
        let direct_provider = settings
            .provider
            .split_once("://")
            .is_some_and(|(scheme, _)| {
                !scheme.is_empty()
                    && scheme.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
                    })
            });
        if !direct_provider {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SecretSpec credential storage requires a single provider URI",
            ));
        }
        if settings
            .env
            .iter()
            .any(|key| key.is_empty() || key.contains(['=', '\0']))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SecretSpec credential storage has an invalid environment variable name",
            ));
        }
        let base_dir = std::path::absolute(codex_home)?;
        let base_dir = base_dir.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Codex home must be valid UTF-8 for SecretSpec",
            )
        })?;
        let id = installation_id(codex_home)?;
        Ok(Self {
            settings: Arc::new(settings),
            base_dir: base_dir.to_owned(),
            installation_id: id,
        })
    }

    pub fn load<T: DeserializeOwned>(&self, name: &SecretName) -> io::Result<Option<T>> {
        let _lock = self.lock(/*write*/ false, REQUEST_TIMEOUT)?;
        self.load_locked(name)
    }

    pub fn try_load<T: DeserializeOwned>(&self, name: &SecretName) -> io::Result<Option<T>> {
        let _lock = self.lock(/*write*/ false, Duration::ZERO)?;
        self.load_locked(name)
    }

    fn load_locked<T: DeserializeOwned>(&self, name: &SecretName) -> io::Result<Option<T>> {
        let name = self.scoped_name(name);
        let mut session = self.session(&name)?;
        let params = GetParams {
            name,
            representation: Representation::Value,
            purpose: purpose("load"),
        };
        match session
            .get(&params, unix_ms_after(REQUEST_TIMEOUT))
            .map_err(|error| storage_error("read", error))?
        {
            GetResult::Missing(_) => Ok(None),
            GetResult::Value(value) => {
                let bytes = Zeroizing::new(value.value);
                if value.source != Source::Provider {
                    return Err(io::Error::other(
                        "SecretSpec returned an invalid OAuth credential source",
                    ));
                }
                serde_json::from_str(&bytes).map(Some).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid SecretSpec OAuth record",
                    )
                })
            }
            GetResult::Undeclared(_) | GetResult::Path(_) => Err(io::Error::other(
                "SecretSpec returned an unexpected OAuth credential response",
            )),
        }
    }

    pub fn save<T: Serialize>(&self, name: &SecretName, data: &T) -> io::Result<()> {
        let _lock = self.lock(/*write*/ true, REQUEST_TIMEOUT)?;
        let name = self.scoped_name(name);
        let mut session = self.session(&name)?;
        let mut params = SetParams {
            name,
            value: serde_json::to_string(data)
                .map_err(|_| io::Error::other("failed to serialize SecretSpec OAuth record"))?,
            purpose: purpose("save"),
        };
        let result = session.set(&params, unix_ms_after(REQUEST_TIMEOUT));
        params.value.zeroize();
        result
            .map(|_| ())
            .map_err(|error| storage_error("write", error))
    }

    pub fn delete(&self, name: &SecretName) -> io::Result<bool> {
        let _lock = self.lock(/*write*/ true, REQUEST_TIMEOUT)?;
        let name = self.scoped_name(name);
        let mut session = self.session(&name)?;
        let params = DeleteParams {
            name,
            purpose: purpose("delete"),
        };
        session
            .delete(&params, unix_ms_after(REQUEST_TIMEOUT))
            .map(|result| result.deleted)
            .map_err(|error| storage_error("delete", error))
    }

    fn scoped_name(&self, name: &SecretName) -> String {
        // Some providers use only the declaration name, without project or profile.
        format!("CODEX_{}_{name}", self.installation_id.to_ascii_uppercase())
    }

    fn lock(&self, write: bool, timeout: Duration) -> io::Result<File> {
        // File-based providers may rewrite all entries in a single file.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(Path::new(&self.base_dir).join("secretspec-credentials.lock"))?;
        let deadline = Instant::now() + timeout;
        loop {
            let result = if write {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match result {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) if timeout.is_zero() => {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "SecretSpec credential store is busy",
                    ));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn session(&self, name: &str) -> io::Result<ResolverSession> {
        let environment = BASE_ENV
            .iter()
            .copied()
            .chain(self.settings.env.iter().map(String::as_str))
            .filter_map(|key| std::env::var_os(key).map(|value| (key.into(), value)))
            .collect();
        let session = ResolverSession::launch(
            LaunchOptions {
                executable: self.settings.executable.clone(),
                arguments: vec!["serve".into()],
                environment: Environment::Replace(environment),
                allow_path_discovery: false,
                max_stderr_bytes: 0,
            },
            Product {
                name: "codex".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            Limits::PRE_NEGOTIATION,
            InitializeApplication {
                manifest: Manifest::Inline {
                    toml: format!(
                        "[project]\nname = \"codex-{}\"\nrevision = \"1.0\"\n\
                         require_reason = true\n[profiles.default]\n\
                         {name} = {{ description = \"Codex OAuth credential\" }}\n",
                        self.installation_id,
                    ),
                    base_dir: self.base_dir.clone(),
                },
                provider: Some(self.settings.provider.clone()),
                profile: Some("default".into()),
                scope: None,
                reason: Some("Persist credentials from Codex OAuth sign-in".into()),
                requested_authorization_duration_ms: None,
            },
            unix_ms_after(REQUEST_TIMEOUT),
        )
        .map_err(|error| storage_error("initialize", error))?;
        if !session.supports(method::SET) || !session.supports(method::DELETE) {
            return Err(io::Error::other(
                "SecretSpec resolver does not support writable credential storage",
            ));
        }
        Ok(session)
    }
}

fn purpose(operation: &str) -> Purpose {
    Purpose {
        consumer: "codex".into(),
        operation: operation.into(),
        host: None,
        path: None,
    }
}

fn storage_error(operation: &str, error: Error) -> io::Error {
    // Resolver diagnostics may include provider configuration. Use only a stable
    // error category across the storage boundary.
    let remote_kind = error.rpc_kind();
    let kind = match remote_kind {
        Some(ErrorKind::DeadlineExceeded) => io::ErrorKind::TimedOut,
        Some(ErrorKind::PermissionDenied | ErrorKind::InteractionRequired) => {
            io::ErrorKind::PermissionDenied
        }
        _ => match &error {
            Error::Io(error) => error.kind(),
            _ => io::ErrorKind::Other,
        },
    };
    let category = remote_kind.map_or_else(|| error.stable_message(), ErrorKind::as_str);
    io::Error::new(
        kind,
        format!("SecretSpec credential {operation} failed ({category})"),
    )
}

fn installation_id(codex_home: &Path) -> io::Result<String> {
    let path = codex_home.join(INSTALLATION_ID_FILE);
    let id = match fs::read_to_string(&path) {
        Ok(id) => id,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let id = format!("{:032x}", rand::random::<u128>());
            let mut temp = NamedTempFile::new_in(codex_home)?;
            temp.write_all(id.as_bytes())?;
            temp.as_file().sync_all()?;
            match temp.persist_noclobber(&path) {
                Ok(_) => id,
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                    fs::read_to_string(&path)?
                }
                Err(error) => return Err(error.error),
            }
        }
        Err(error) => return Err(error),
    };
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SecretSpec credential installation ID",
        ));
    }
    Ok(id)
}

#[cfg(test)]
#[path = "secretspec_tests.rs"]
mod tests;
