from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import FIXTURES
from wp_perms_check.cli import main

NGINX = str(FIXTURES / "nginx" / "nginx.conf")


def test_clean_site_exit_zero(site: Path, capsys) -> None:
    assert main([str(site)]) == 0
    assert "No problems found." in capsys.readouterr().out


def test_demo_site_text(demo_site: Path, capsys) -> None:
    assert main([str(demo_site)]) == 1
    out = capsys.readouterr().out
    assert "[HIGH] php-in-uploads" in out
    assert "[HIGH] world-writable" in out
    assert "Suggested fixes" in out


def test_json_output(demo_site: Path, capsys) -> None:
    assert main([str(demo_site), "--json", "--nginx", NGINX, "--server", "blog.example.com"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["high"] >= 3
    assert any(f["code"] == "nginx-403" for f in data["findings"])
    assert data["fix_commands"]


def test_fail_on_high_only(site: Path) -> None:
    (site / "wp-config.php").chmod(0o644)  # medium
    assert main([str(site), "--fail-on", "high"]) == 0
    assert main([str(site)]) == 1


def test_bad_inputs(tmp_path: Path, capsys) -> None:
    assert main([str(tmp_path / "missing")]) == 2
    assert main([str(tmp_path), "--owner", "no-such-user-xyz"]) == 2
    assert main([str(tmp_path), "--nginx", NGINX, "--server", "nope.example.com"]) == 2
    assert main([str(tmp_path), "--nginx", str(tmp_path / "none.conf")]) == 2


def test_not_wordpress_info(tmp_path: Path, capsys) -> None:
    tmp_path.chmod(0o755)
    assert main([str(tmp_path), "--fail-on", "low"]) == 0
    assert "not-wordpress" in capsys.readouterr().out


def test_module_entry(site: Path) -> None:
    r = subprocess.run(
        [sys.executable, "-m", "wp_perms_check", "--version"],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(Path(__file__).parent.parent / "src")},
    )
    assert r.stdout.strip().endswith("0.1.0")
