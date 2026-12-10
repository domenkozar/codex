# Configuration

For basic configuration instructions, see [this documentation](https://developers.openai.com/codex/config-basic).

For advanced configuration instructions, see [this documentation](https://developers.openai.com/codex/config-advanced).

For a full configuration reference, see [this documentation](https://developers.openai.com/codex/config-reference).

## SecretSpec credential storage

Codex can store CLI login credentials and local MCP OAuth credentials through
[SecretSpec](https://secretspec.dev/). Use SecretSpec 0.22 or later. The
minimum supported version is 0.21. Choose a provider that supports reading,
writing, and deleting values.

Select one or both stores in the user-level `config.toml` under `CODEX_HOME`.

```toml
cli_auth_credentials_store = "secretspec"
mcp_oauth_credentials_store = "secretspec"
```

In the same directory, create `secretspec-credentials.toml`.

```toml
executable = "/absolute/path/to/secretspec"
provider = "keyring://"
```

Set `provider` to a single provider URI. If the provider needs additional
environment variables, list their names with `env` in this file. Codex shares
the selected provider across both stores and creates the secret declarations
as needed. Use a dedicated file per installation with file-based providers.

On Windows, choose a provider that can store full login records.
With `keyring://`, SecretSpec's UTF-16 encoding can exceed the
[2,560-byte Windows Credential Manager limit](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw).

The `dotenv://` provider stores credentials in plaintext. Create the file in
a private directory before signing in. Restrict access to your account with
mode `0600` on Unix or owner-only file permissions on Windows.

Sign out of the old store before switching. Restart Codex after changing the
settings, then sign in again with `codex login` or `codex mcp login SERVER`.
Codex stores new credentials in SecretSpec and reports provider failures.
Keep the installation ID in `CODEX_HOME/secretspec-credential-id` with this
Codex home. Each installation must have its own ID so it refreshes its own
OAuth tokens.

## Lifecycle hooks

Admins can set top-level `allow_managed_hooks_only = true` in
`requirements.toml` to ignore user, project, and session hook configs while
still allowing managed hooks from requirements and managed config layers. This
setting is only supported in `requirements.toml`; putting it in `config.toml`
does not enable managed-hooks-only mode.
