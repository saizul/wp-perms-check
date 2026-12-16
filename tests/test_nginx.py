from __future__ import annotations

from pathlib import Path

import pytest

from conftest import FIXTURES
from wp_perms_check.nginx import NginxError, find_server, parse_nginx
from wp_perms_check.scan import Report, check_nginx

NGINX = str(FIXTURES / "nginx" / "nginx.conf")


def findings(name: str, conf: str = NGINX) -> Report:
    servers, _ = parse_nginx(conf)
    s = find_server(servers, name)
    assert s is not None
    r = Report(docroot="/x")
    check_nginx(r, s)
    return r


def test_includes_followed() -> None:
    servers, files = parse_nginx(NGINX)
    assert len(files) == 3
    assert {n for s in servers for n in s.names} >= {"blog.example.com", "shop.example.com"}


def test_uploads_deny_blocks_images() -> None:
    r = findings("blog.example.com")
    msgs = [f.message for f in r.findings if f.code == "nginx-403"]
    assert any(m.startswith("/wp-content/uploads/2026/01/photo.jpg") for m in msgs)
    img = next(f for f in r.findings if f.path.startswith("/wp-content/uploads/"))
    assert img.severity == "high"
    assert "blog.example.com.conf:12" in img.message


def test_dotfile_rule_blocks_acme() -> None:
    r = findings("blog.example.com")
    f = next(f for f in r.findings if f.path.startswith("/.well-known/"))
    assert f.severity == "medium"


def test_xmlrpc_block_is_info() -> None:
    r = findings("blog.example.com")
    f = next(f for f in r.findings if f.path == "/xmlrpc.php")
    assert f.severity == "info"


def test_index_inherited_from_http() -> None:
    r = findings("www.shop.example.com")
    f = next(f for f in r.findings if f.code == "nginx-index")
    assert "index.html" in f.message and "nginx.conf:5" in f.message


def test_regex_case_insensitive_admin_deny() -> None:
    r = findings("shop.example.com")
    paths = {f.path for f in r.findings if f.code == "nginx-403"}
    assert "/wp-admin/" in paths and "/wp-admin/admin-ajax.php" in paths
    assert "/wp-login.php" not in paths


def test_good_config_only_intentional_blocks() -> None:
    r = findings("good.example.com", str(FIXTURES / "nginx" / "good.conf"))
    assert {f.severity for f in r.findings} <= {"info"}


def test_default_server_and_missing() -> None:
    servers, _ = parse_nginx(NGINX)
    assert find_server(servers, None) is servers[0]
    assert find_server(servers, "nope.example.com") is None


def test_server_level_deny(tmp_path: Path) -> None:
    p = tmp_path / "n.conf"
    p.write_text("server { server_name a.example.com; index index.php; deny all; }\n")
    r = findings("a.example.com", str(p))
    assert any(f.code == "nginx-server-deny" for f in r.findings)


def test_return_403_counts(tmp_path: Path) -> None:
    p = tmp_path / "n.conf"
    p.write_text("server { index index.php; location /wp-json/ { return 403; } }\n")
    r = findings(None, str(p))  # type: ignore[arg-type]
    assert any(f.path.startswith("/wp-json/") for f in r.findings)


def test_unterminated_quote(tmp_path: Path) -> None:
    p = tmp_path / "bad.conf"
    p.write_text('server { root "/var/www; }\n')
    with pytest.raises(NginxError):
        parse_nginx(str(p))
