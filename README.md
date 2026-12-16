# wp-perms-check

[![CI](https://github.com/saizul/wp-perms-check/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/wp-perms-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Find out why a WordPress site answers **403 Forbidden**, and whether its file permissions are safe, with one read-only command.

`wp-perms-check` walks a WordPress docroot and reports:

- **Wrong permissions**: directories that are not 755/750, files that are not 644/640, execute bits on PHP files
- **World-writable paths** (777 folders in `uploads` are the classic one)
- **`wp-config.php` readable by other users** on the server (the database password)
- **PHP files inside `wp-content/uploads`**, where a backdoor usually hides
- **Wrong ownership** against the user you expect (`--owner`)
- **Folders the web server user cannot enter** (`--web-user`), which nginx and Apache turn into 403
- **Core files owned by the web server user**, so a PHP exploit could rewrite WordPress
- **`.htaccess` rules that deny everything** (`Require all denied`, `Deny from all`) and `RewriteRule ... [F]`, with scoped `<Files>` rules told apart from site-breaking ones
- **nginx rules that return 403** for URLs WordPress needs: it follows `include` lines, applies nginx's own location matching order (exact, `^~`, regex, longest prefix) and checks the home page, `wp-admin`, `admin-ajax.php`, the REST API, uploads, theme assets, Let's Encrypt renewal and more
- **Missing `index index.php`** (the "directory index of ... is forbidden" error)

Every finding comes with the file (and for nginx the line) that causes it, and the tool prints **fix commands** without running any of them.

## Install

```bash
pipx install git+https://github.com/saizul/wp-perms-check
# or
pip install git+https://github.com/saizul/wp-perms-check
```

Python 3.10+, standard library only. Run it on the server (Linux), as root or as the site user.

## Usage

```bash
wp-perms-check /var/www/example.com/htdocs --owner siteuser:siteuser --web-user www-data:www-data \
  --nginx /etc/nginx/nginx.conf --server example.com
```

| Option | Meaning |
| --- | --- |
| `DOCROOT` | the folder with `wp-admin/` and `wp-includes/` |
| `--owner USER[:GROUP]` | expected owner of every file; anything else is reported |
| `--web-user USER[:GROUP]` | the user nginx / PHP-FPM runs as; enables the "cannot enter" and "core owned by web user" checks |
| `--nginx FILE` | nginx config to check for 403 rules (includes are followed) |
| `--server NAME` | which `server_name` to check (default: first server block) |
| `--fail-on LEVEL` | exit 1 at `high`, `medium` (default), `low` or `info` |
| `--json` | machine-readable output for monitoring or CI |
| `--max-list N` | paths shown per finding (default 20) |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` bad input.

## Example

Try it on a throwaway demo tree with typical mistakes:

```bash
python examples/make_demo_site.py /tmp/demo-site
wp-perms-check /tmp/demo-site --nginx tests/fixtures/nginx/nginx.conf --server blog.example.com
```

```text
[HIGH] php-in-uploads: 1 PHP file(s) inside wp-content/uploads: uploads should never contain code. Check them for a backdoor before deleting: wp-content/uploads/2026/01/cache.php
[HIGH] world-writable: 3 world-writable path(s) (any user on the server can change them): wp-content/uploads, wp-content/uploads/2026, wp-content/uploads/2026/01
[HIGH] htaccess-deny: wp-content/uploads/.htaccess:1: 'Require all denied' with no <Files> scope blocks every request under /wp-content/uploads/ with 403
[HIGH] nginx-403: /wp-content/uploads/2026/01/photo.jpg (media uploads) matches location ^~ /wp-content/uploads/ at .../blog.example.com.conf:11, which denies it (403) at .../blog.example.com.conf:12
[MED ] wp-config-readable: wp-config.php is 644: other users on the server can read the database password. Use 640 (owner + web server group), 600 or 440.
[MED ] nginx-403: /.well-known/acme-challenge/token (Let's Encrypt renewal) matches location ~ /\. at .../blog.example.com.conf:17, which denies it (403) at .../blog.example.com.conf:18
[INFO] nginx-403: /xmlrpc.php (XML-RPC (often blocked on purpose)) matches location = /xmlrpc.php ...

Suggested fixes (review first, run as root or the site user; nothing was changed):
  find .../wp-content/uploads -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' \) ! -name index.php -print   # review, then add -delete
  find ... -perm -o+w ! -type l -exec chmod o-w {} +
  chmod 640 .../wp-config.php
```

## The permission model it checks against

| Path | Recommended | Why |
| --- | --- | --- |
| directories | `755` (or `750` with the web server in the group) | the web server must be able to enter them |
| files | `644` (or `640`) | readable by the web server, writable only by the owner |
| `wp-config.php` | `640`, `600` or `440` | holds the database password and salts |
| owner | one site user, not the web server user | a PHP bug cannot rewrite core files |
| `wp-content/uploads` | no `.php` files at all | uploads are data, never code |

Common 403 causes it explains: a folder at `700`/`750` the web server cannot enter, `index` without `index.php`, an `uploads` deny rule written for PHP that also blocks images, a dotfile rule that blocks `/.well-known/acme-challenge/` and breaks certificate renewal, and IP-restricted `wp-admin` that also blocks `admin-ajax.php` for visitors.

## What it does not do

- It never changes a file. Review every suggested command first; run `chown`/`chmod` on a staging copy when you can.
- It is not a malware scanner: a PHP file in uploads is a strong signal, not proof, and a clean report does not mean a site is unhacked.
- Apache vhost `<Directory>` blocks, LiteSpeed rules and SELinux contexts are not read yet.

## Related tools

- [upload-limit-check](https://github.com/saizul/upload-limit-check): the real upload limit across nginx, PHP and Cloudflare (413 errors)
- [cf-origin-check](https://github.com/saizul/cf-origin-check): Cloudflare 52x errors from the origin side
- [wordpress-maintenance-skills](https://github.com/saizul/wordpress-maintenance-skills): Agent Skills for WordPress maintenance

## License

MIT, see [LICENSE](LICENSE). Made by [Saizul Amin](https://saizul.com/).
