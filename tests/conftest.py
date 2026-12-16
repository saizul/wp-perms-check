from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def make_site(root: Path, files: dict[str, str] | None = None) -> Path:
    """A clean WordPress-like tree with 755 dirs and 644 files."""
    base = {
        "index.php": "<?php\n",
        "wp-login.php": "<?php\n",
        "wp-config.php": "<?php\n",
        "wp-admin/index.php": "<?php\n",
        "wp-includes/version.php": "<?php\n",
        "wp-content/index.php": "<?php\n",
        "wp-content/uploads/2026/01/photo.jpg": "x\n",
    }
    base.update(files or {})
    for rel, text in base.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    for dirpath, _dirs, names in os.walk(root):
        os.chmod(dirpath, 0o755)
        for n in names:
            os.chmod(os.path.join(dirpath, n), 0o644)
    os.chmod(root / "wp-config.php", 0o640)
    return root


@pytest.fixture
def site(tmp_path: Path) -> Path:
    return make_site(tmp_path / "site")


@pytest.fixture
def demo_site(tmp_path: Path) -> Path:
    root = tmp_path / "demo"
    subprocess.run(
        [sys.executable, str(ROOT / "examples" / "make_demo_site.py"), str(root)], check=True, capture_output=True
    )
    return root
