#!/usr/bin/env python3
"""Create a small fake WordPress tree with typical permission mistakes, for trying wp-perms-check.

usage: python3 examples/make_demo_site.py /tmp/demo-site
Git does not store permissions, so the mistakes are applied here with chmod. All content is fake.
"""

import os
import sys

FILES = {
    "index.php": "<?php require __DIR__ . '/wp-blog-header.php';\n",
    "wp-blog-header.php": "<?php // demo\n",
    "wp-login.php": "<?php // demo\n",
    "wp-config.php": "<?php define('DB_PASSWORD', 'not-a-real-password');\n",
    "wp-admin/index.php": "<?php // demo\n",
    "wp-admin/admin-ajax.php": "<?php // demo\n",
    "wp-includes/version.php": "<?php $wp_version = '6.9';\n",
    "wp-includes/js/jquery/jquery.min.js": "/* demo */\n",
    "wp-content/index.php": "<?php // Silence is golden.\n",
    "wp-content/themes/demo/style.css": "/* Theme Name: Demo */\n",
    "wp-content/themes/demo/functions.php": "<?php // demo\n",
    "wp-content/plugins/demo-plugin/demo-plugin.php": "<?php /* Plugin Name: Demo */\n",
    "wp-content/uploads/2026/01/photo.jpg": "not really a jpeg\n",
    "wp-content/uploads/2026/01/cache.php": "<?php /* looks harmless */\n",
    "wp-content/uploads/.htaccess": "Require all denied\n",
}

MODES = {
    ".": 0o755,
    "wp-config.php": 0o644,
    "wp-content/uploads": 0o777,
    "wp-content/uploads/2026": 0o777,
    "wp-content/uploads/2026/01": 0o777,
    "wp-content/themes/demo/functions.php": 0o664,
    "wp-includes/version.php": 0o755,
    "wp-content/plugins": 0o700,
}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    root = sys.argv[1]
    for rel, text in FILES.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
    for dirpath, _dirnames, filenames in os.walk(root):
        os.chmod(dirpath, 0o755)
        for f in filenames:
            os.chmod(os.path.join(dirpath, f), 0o644)
    for rel, mode in MODES.items():
        os.chmod(os.path.join(root, rel), mode)
    print(f"demo site created in {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
