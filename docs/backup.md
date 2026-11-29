# Whole-setup backup and restore (admin portal)

System-admin only (other roles get 403; POSTs also need the CSRF token). Nothing here touches the
bond or tunnel data path: a restore only rewrites the server config file through the portal's
existing `CheckConfig` / `ApplyConfig` path.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/backup[?include_secrets=true]` | Download one versioned archive of the server config (including the `security` and `admin` sections). |
| POST | `/api/backup/validate` | Body `{"archive": <archive object or JSON text>}`. Checks the archive and returns a diff summary against the current config. Writes nothing. |
| POST | `/api/backup/restore` | Same body. Validates, then applies through `ApplyConfig`. Returns the same summary. |

Both POST replies are `{"ok": bool, "error": string|null, "summary": {...}}` (422 on refusal for restore).

## Archive format (version 1)

```json
{"format": "gamebond-backup", "version": 1, "sha256": "<hex>", "payload": "<JSON text>"}
```

`payload` is a JSON string so the SHA-256 covers exactly the bytes that are parsed. It holds
`created` (UTC RFC 3339), `include_secrets`, `redacted` (paths of redacted values) and `config`
(the config file text). Unknown formats, versions other than 1, unknown outer fields and any
payload whose hash does not match are refused before anything else is looked at.

## Secrets

Without `include_secrets=true`, string values under secret-looking keys (`password*`, `*_hash`,
`secret`, `psk`, `token`, `private_key`, `api_key`, `credential`, `key`, `*_key`, `*_key_hex`)
are replaced by `***REDACTED***` and listed in `payload.redacted`. Paths (`*_file`, `*_path`,
`tls_key`, `tls_cert`) and `public_key` are kept. The key-name list is a heuristic
(`secretKeyPattern` in `adminportal/backup.go`); a secret under an unexpected key name would NOT
be redacted, so treat any archive as sensitive. Downloads are logged with `Note()` (who, and
whether secrets were included).

Restoring a redacted archive keeps the live secret at each marker (same path in the current
config); if a marker has no counterpart in the live config the restore is refused.

## Restore semantics

* The `admin` block (password hashes, users, bind, TLS paths) is never replaced: `CheckConfig`
  forbids editing it here. The summary reports `admin_block` as `identical` or
  `differs; ... not restored`.
* The candidate text goes through `CheckConfig` and `ApplyConfig`, so a refused config changes
  nothing and the previous text is kept (`gamebond-config.previous.json`). After the write the
  live file is validated once more; if that fails the previous text is put back.
* Like `/api/config`, restoring writes the file only; a restart is needed to apply it
  (`summary.restart_required`). Live security settings are not pushed.
* The summary lists `added`, `removed`, `changed` config paths (dotted, `[n]` for arrays) and an
  `unchanged` count; values are deliberately not shown.
* Request bodies are limited to 1 MiB (the portal's `maxBody`).
