# Authentication

For information about Codex CLI authentication, see [this documentation](https://developers.openai.com/codex/auth).

## Auth rotation (advanced)

Codex reads credentials from `$CODEX_HOME/auth.json`. To rotate between multiple auth files
when usage is exhausted, set `CODEX_AUTH_JSON_PATHS` to a PATH-style list of `auth.json` files
and ensure `cli_auth_credentials_store_mode = "file"`. Codex will switch to the next file after
usage limit or quota errors.

When `auth.json` is updated (login/refresh), Codex syncs the active pool entry immediately.
The active entry is tracked in `$CODEX_HOME/auth_pool_active.json`; if it is missing, Codex
tries to match by account or falls back to the single entry in the pool.
