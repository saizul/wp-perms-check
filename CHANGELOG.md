# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-16

### Added

- Docroot scan: directory and file modes, world-writable paths, execute bits, `wp-config.php` mode, ownership (`--owner`), folders the web server user cannot enter and core files it owns (`--web-user`)
- PHP files inside `wp-content/uploads`
- `.htaccess` deny and `[F]` rules, scoped rules reported separately
- nginx 403 check: includes, location matching order, `deny all` / `return 403`, missing `index index.php`
- Fix commands (never run), text and JSON output, `--fail-on` exit codes
- Demo tree builder in `examples/`
