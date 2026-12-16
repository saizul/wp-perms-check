from __future__ import annotations

import os
from pathlib import Path

from conftest import make_site
from wp_perms_check.scan import Owner, Report, build_fixes, resolve_owner, scan_filesystem, scan_htaccess


def run(root: Path, owner: Owner | None = None, web: Owner | None = None) -> Report:
    r = Report(docroot=str(root))
    scan_filesystem(r, owner or Owner(), web or Owner())
    scan_htaccess(r)
    build_fixes(r)
    return r


def codes(r: Report) -> set[str]:
    return {f.code for f in r.findings}


def test_clean_site_has_no_findings(site: Path) -> None:
    r = run(site)
    assert r.findings == []
    assert r.scanned_files == 7
    assert r.scanned_dirs >= 6


def test_world_writable_is_high(site: Path) -> None:
    os.chmod(site / "wp-content" / "uploads", 0o777)
    r = run(site)
    f = next(f for f in r.findings if f.code == "world-writable")
    assert f.severity == "high"
    assert "wp-content/uploads" in f.message
    assert "chmod o-w" in f.fix


def test_php_in_uploads_found_but_index_php_ignored(tmp_path: Path) -> None:
    root = make_site(
        tmp_path / "s",
        {
            "wp-content/uploads/2026/01/x.php": "<?php",
            "wp-content/uploads/index.php": "<?php",
            "wp-content/uploads/a.PHTML": "x",
        },
    )
    r = run(root)
    f = next(f for f in r.findings if f.code == "php-in-uploads")
    assert f.severity == "high"
    assert "x.php" in f.message and "a.PHTML" in f.message
    assert "uploads/index.php" not in f.message
    assert "-delete" not in f.fix.split("#")[0]


def test_wp_config_world_readable(site: Path) -> None:
    os.chmod(site / "wp-config.php", 0o644)
    f = next(f for f in run(site).findings if f.code == "wp-config-readable")
    assert f.severity == "medium"
    assert f.fix.startswith("chmod 640")


def test_wp_config_safe_modes(site: Path) -> None:
    for mode in (0o400, 0o440, 0o600, 0o640):
        os.chmod(site / "wp-config.php", mode)
        assert "wp-config-readable" not in codes(run(site))
        assert "wp-config-mode" not in codes(run(site))


def test_wp_config_one_level_up_is_fine(tmp_path: Path) -> None:
    root = make_site(tmp_path / "s")
    (root / "wp-config.php").unlink()
    (tmp_path / "wp-config.php").write_text("<?php")
    assert "no-wp-config" not in codes(run(root))


def test_group_writable_file_and_dir(site: Path) -> None:
    os.chmod(site / "wp-admin" / "index.php", 0o664)
    os.chmod(site / "wp-admin", 0o775)
    r = run(site)
    assert "file-mode" in codes(r) and "dir-mode" in codes(r)
    assert any("find" in fix and "chmod 644" in fix for fix in r.fixes)
    assert any("chmod 755" in fix for fix in r.fixes)


def test_executable_php(site: Path) -> None:
    os.chmod(site / "index.php", 0o755)
    f = next(f for f in run(site).findings if f.code == "executable-file")
    assert f.severity == "low"
    assert "index.php (755)" in f.message


def test_ownership_mismatch(site: Path) -> None:
    other = os.getuid() + 4242
    r = run(site, owner=Owner(other, None, str(other)))
    f = next(f for f in r.findings if f.code == "ownership")
    assert f.fix.startswith(f"chown -R {other} ")
    assert "ownership" not in codes(run(site, owner=Owner(os.getuid(), None, str(os.getuid()))))


def test_web_user_cannot_traverse(site: Path) -> None:
    os.chmod(site / "wp-content", 0o750)
    web = Owner(os.getuid() + 1, os.getgid() + 1, "www-data")
    f = next(f for f in run(site, web=web).findings if f.code == "no-traverse")
    assert f.severity == "high"
    assert "wp-content (750)" in f.message


def test_web_user_in_group_can_traverse(site: Path) -> None:
    os.chmod(site / "wp-content", 0o750)
    web = Owner(os.getuid() + 1, os.stat(site).st_gid, "www-data")
    assert "no-traverse" not in codes(run(site, web=web))


def test_core_owned_by_web_user(site: Path) -> None:
    web = Owner(os.getuid(), None, "www-data")
    f = next(f for f in run(site, web=web).findings if f.code == "core-writable-by-web")
    assert "wp-admin" in f.message or "wp-login.php" in f.message


def test_htaccess_unscoped_deny_in_uploads_is_high(tmp_path: Path) -> None:
    root = make_site(tmp_path / "s", {"wp-content/uploads/.htaccess": "Require all denied\n"})
    f = next(f for f in run(root).findings if f.code == "htaccess-deny")
    assert f.severity == "high"
    assert "/wp-content/uploads/" in f.message


def test_htaccess_scoped_deny_is_info(tmp_path: Path) -> None:
    ht = '<FilesMatch "\\.php$">\n  Require all denied\n</FilesMatch>\n<IfModule mod_rewrite.c>\nRewriteRule ^secret - [F,L]\n</IfModule>\n'
    root = make_site(tmp_path / "s", {"wp-content/uploads/.htaccess": ht})
    fs = [f for f in run(root).findings if f.code.startswith("htaccess")]
    assert {f.severity for f in fs} == {"info"}
    assert any("FilesMatch" in f.message for f in fs)
    assert any("RewriteRule ^secret" in f.message for f in fs)


def test_htaccess_old_apache_syntax(tmp_path: Path) -> None:
    root = make_site(tmp_path / "s", {".htaccess": "Order deny,allow\nDeny from all\n"})
    f = next(f for f in run(root).findings if f.code == "htaccess-deny")
    assert f.severity == "high" and "under /" in f.message


def test_symlinks_are_skipped(site: Path) -> None:
    os.symlink("/etc/passwd", site / "link")
    assert "world-writable" not in codes(run(site))


def test_resolve_owner_numeric() -> None:
    o = resolve_owner("1000:33")
    assert (o.uid, o.gid, o.spec) == (1000, 33, "1000:33")
    assert resolve_owner(None).uid is None


def test_resolve_owner_unknown() -> None:
    import pytest

    with pytest.raises(ValueError):
        resolve_owner("no-such-user-xyz")


def test_fixes_ordered_by_severity(demo_site: Path) -> None:
    r = run(demo_site)
    assert r.fixes[0].startswith("find") and "uploads" in r.fixes[0]
