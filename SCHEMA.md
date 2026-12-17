# Structured Output Schema

`xiaohongshu-cli` uses a shared agent-friendly envelope for machine-readable output.

## Success

```yaml
ok: true
schema_version: "1"
data: ...
```

## Error

```yaml
ok: false
schema_version: "1"
error:
  code: not_authenticated
  message: need login
```

## Notes

- `--yaml` and `--json` both use this envelope
- non-TTY stdout defaults to YAML
- reading and search commands return their payload under `data`
- `login` returns `data.authenticated`, `data.method` (`qrcode` or `browser`) and `data.user` after account verification
- `logout` returns `data.logged_out`
- Interactive prompts and QR images go to stderr. Keep them out of logs.
- Login can also return `invalid_input`, `browser_unavailable`, `cancelled`, `io_error` or `timeout`
- `status` returns `data.authenticated` plus `data.user`
- `whoami` returns `data.user`
- common `error.code` values include `not_authenticated`, `verification_required`, `ip_blocked`, `signature_error`, `unsupported_operation`, and `api_error`
