# Contributing to wp-perms-check

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.10 to 3.13. Tests never touch the internet.

## Data

The configs in `tests/fixtures/` are invented examples. Never paste a real server config with secrets into an issue.

## Good first issues

- Apache `<Directory>` blocks in vhost files (not only `.htaccess`)
- LiteSpeed / OpenLiteSpeed rule files
- Detect SELinux contexts that block reads (`httpd_sys_content_t`)
- Multisite `blogs.dir` and per-site upload folders

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the tool dependency-free (standard library only).
