"""Scan a WordPress docroot for permission, ownership and 403-causing rule problems."""

from __future__ import annotations

import os
import re
import shlex
import stat
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field

from wp_perms_check.nginx import Server

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
PHP_EXT = (".php", ".phtml", ".phar", ".php5", ".php7", ".php8", ".pht")
SKIP_DIRS = {".git", "node_modules", ".svn"}
CORE_DIRS = ("wp-admin", "wp-includes")
OK_DIR = {0o755, 0o750}
OK_FILE = {0o644, 0o640}
OK_CONFIG = {0o400, 0o440, 0o600, 0o640}

# URLs a WordPress site needs to answer; a 403 on any of these breaks the site for visitors or admins
PROBES = [
    ("/", "home page", "high"),
    ("/index.php", "front controller", "high"),
    ("/wp-login.php", "login page", "high"),
    ("/wp-admin/", "dashboard", "high"),
    ("/wp-admin/admin-ajax.php", "admin-ajax (forms, carts, plugins)", "high"),
    ("/wp-json/wp/v2/posts", "REST API (block editor, apps)", "high"),
    ("/wp-content/uploads/2026/01/photo.jpg", "media uploads", "high"),
    ("/wp-includes/js/jquery/jquery.min.js", "core scripts", "high"),
    ("/wp-content/themes/theme/style.css", "theme assets", "high"),
    ("/.well-known/acme-challenge/token", "Let's Encrypt renewal", "medium"),
    ("/wp-cron.php", "WP-Cron", "low"),
    ("/xmlrpc.php", "XML-RPC (often blocked on purpose)", "info"),
]


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    path: str = ""
    fix: str = ""


@dataclass
class Report:
    docroot: str
    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    scanned_dirs: int = 0
    fixes: list[str] = field(default_factory=list)
    nginx_files: list[str] = field(default_factory=list)

    def add(self, severity: str, code: str, message: str, path: str = "", fix: str = "") -> None:
        self.findings.append(Finding(severity, code, message, path, fix))

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(SEVERITY_ORDER, 0)
        for f in self.findings:
            out[f.severity] += 1
        return out

    def worst(self) -> str | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity

    def to_dict(self) -> dict[str, object]:
        return {
            "docroot": self.docroot,
            "scanned_files": self.scanned_files,
            "scanned_dirs": self.scanned_dirs,
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.findings],
            "fix_commands": self.fixes,
            "nginx_files": self.nginx_files,
        }


@dataclass
class Owner:
    uid: int | None = None
    gid: int | None = None
    spec: str = ""


def resolve_owner(spec: str | None) -> Owner:
    """``user``, ``user:group``, ``1000`` or ``1000:1000``. Unknown names raise ValueError."""
    if not spec:
        return Owner()
    user, _, group = spec.partition(":")
    uid = gid = None
    if user:
        if user.isdigit():
            uid = int(user)
        else:
            import pwd

            try:
                pw = pwd.getpwnam(user)
            except KeyError as exc:
                raise ValueError(f"unknown user {user!r}") from exc
            uid = pw.pw_uid
            if not group:
                gid = pw.pw_gid
    if group:
        if group.isdigit():
            gid = int(group)
        else:
            import grp

            try:
                gid = grp.getgrnam(group).gr_gid
            except KeyError as exc:
                raise ValueError(f"unknown group {group!r}") from exc
    return Owner(uid, gid, spec)


def _walk(root: str) -> Iterator[tuple[str, os.stat_result, bool]]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        try:
            yield dirpath, os.lstat(dirpath), True
        except OSError:
            continue
        for name in sorted(filenames):
            p = os.path.join(dirpath, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            yield p, st, False


def _rel(root: str, p: str) -> str:
    r = os.path.relpath(p, root)
    return "." if r == "." else r


def _mode(st: os.stat_result) -> int:
    return stat.S_IMODE(st.st_mode)


def scan_filesystem(report: Report, owner: Owner, web_user: Owner, max_list: int = 20) -> None:
    root = report.docroot
    bad_dirs: list[str] = []
    bad_files: list[str] = []
    world_writable: list[str] = []
    executable: list[str] = []
    wrong_owner: list[str] = []
    upload_php: list[str] = []
    core_web_owned: list[str] = []
    no_traverse: list[str] = []
    config_mode: int | None = None
    uploads = os.path.join(root, "wp-content", "uploads") + os.sep

    for p, st, is_dir in _walk(root):
        rel = _rel(root, p)
        mode = _mode(st)
        if is_dir:
            report.scanned_dirs += 1
        else:
            report.scanned_files += 1
        if mode & 0o002:
            world_writable.append(rel)
        if owner.uid is not None and (st.st_uid != owner.uid or (owner.gid is not None and st.st_gid != owner.gid)):
            wrong_owner.append(rel)
        if is_dir:
            if mode not in OK_DIR and not mode & 0o002:
                bad_dirs.append(f"{rel} ({mode:o})")
            if web_user.uid is not None and st.st_uid != web_user.uid and not mode & 0o001:
                in_group = web_user.gid is not None and st.st_gid == web_user.gid and mode & 0o010
                if not in_group:
                    no_traverse.append(f"{rel} ({mode:o})")
            continue
        name = os.path.basename(p)
        if rel == "wp-config.php":
            config_mode = mode
        elif mode not in OK_FILE and not mode & 0o002:
            if mode & 0o111 and not name.endswith((".sh", ".bash")):
                executable.append(f"{rel} ({mode:o})")
            else:
                bad_files.append(f"{rel} ({mode:o})")
        if (p + os.sep).startswith(uploads) and name.lower().endswith(PHP_EXT) and name.lower() != "index.php":
            upload_php.append(rel)
        top = rel.split(os.sep, 1)[0]
        is_core = top in CORE_DIRS or (os.sep not in rel and name.startswith("wp-") and name.endswith(".php"))
        if is_core and web_user.uid is not None and st.st_uid == web_user.uid:
            core_web_owned.append(rel)

    q = shlex.quote(root)

    def listing(items: list[str]) -> str:
        shown = ", ".join(items[:max_list])
        return shown + (f" and {len(items) - max_list} more" if len(items) > max_list else "")

    if upload_php:
        report.add(
            "high",
            "php-in-uploads",
            f"{len(upload_php)} PHP file(s) inside wp-content/uploads: uploads should never contain code. "
            f"Check them for a backdoor before deleting: {listing(upload_php)}",
            "wp-content/uploads",
            f"find {shlex.quote(uploads.rstrip(os.sep))} -type f"
            " \\( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' \\)"
            " ! -name index.php -print   # review, then add -delete",
        )
    if world_writable:
        report.add(
            "high",
            "world-writable",
            f"{len(world_writable)} world-writable path(s) (any user on the server can change them): "
            f"{listing(world_writable)}",
            fix=f"find {q} -perm -o+w ! -type l -exec chmod o-w {{}} +",
        )
    if config_mode is not None:
        if config_mode & 0o006:
            report.add(
                "high" if config_mode & 0o002 else "medium",
                "wp-config-readable",
                f"wp-config.php is {config_mode:o}: other users on the server can read the database password. "
                "Use 640 (owner + web server group), 600 or 440.",
                "wp-config.php",
                f"chmod 640 {shlex.quote(os.path.join(root, 'wp-config.php'))}",
            )
        elif config_mode not in OK_CONFIG:
            report.add(
                "low",
                "wp-config-mode",
                f"wp-config.php is {config_mode:o}; usual safe values are 640, 600, 440 or 400.",
                "wp-config.php",
                f"chmod 640 {shlex.quote(os.path.join(root, 'wp-config.php'))}",
            )
    elif not os.path.exists(os.path.join(os.path.dirname(root), "wp-config.php")):
        report.add("info", "no-wp-config", "No wp-config.php found in the docroot or one level up.")
    if bad_dirs:
        report.add(
            "medium",
            "dir-mode",
            f"{len(bad_dirs)} director(y/ies) not 755/750: {listing(bad_dirs)}",
            fix=f"find {q} -type d ! -perm 755 ! -perm 750 -exec chmod 755 {{}} +",
        )
    if bad_files:
        report.add(
            "medium",
            "file-mode",
            f"{len(bad_files)} file(s) not 644/640: {listing(bad_files)}",
            fix=f"find {q} -type f ! -name wp-config.php ! -perm 644 ! -perm 640 -exec chmod 644 {{}} +",
        )
    if executable:
        report.add(
            "low",
            "executable-file",
            f"{len(executable)} file(s) with the execute bit set (not needed for PHP): {listing(executable)}",
            fix=f"find {q} -type f -perm /111 ! -name '*.sh' -exec chmod a-x {{}} +",
        )
    if wrong_owner:
        report.add(
            "medium",
            "ownership",
            f"{len(wrong_owner)} path(s) not owned by {owner.spec}: {listing(wrong_owner)}",
            fix=f"chown -R {shlex.quote(owner.spec)} {q}",
        )
    if no_traverse:
        report.add(
            "high",
            "no-traverse",
            f"{len(no_traverse)} director(y/ies) the web server user ({web_user.spec}) cannot enter, which makes "
            f"nginx/Apache answer 403: {listing(no_traverse)}",
            fix=f"find {q} -type d -exec chmod o+x {{}} +   # or give the web server group access",
        )
    site_owner = shlex.quote(owner.spec) if owner.spec else "SITEUSER:SITEUSER"
    if core_web_owned:
        report.add(
            "low",
            "core-writable-by-web",
            f"{len(core_web_owned)} core file(s) owned by the web server user ({web_user.spec}), so a PHP exploit "
            f"could rewrite WordPress itself: {listing(core_web_owned)}",
            fix=f"chown -R {site_owner} {q}/wp-admin {q}/wp-includes",
        )


_HT_DENY = re.compile(r"^\s*(deny\s+from\s+all|require\s+all\s+denied)\b", re.I)
_HT_FORBID = re.compile(r"^\s*RewriteRule\s+(\S+)\s+-\s+\[[^\]]*\bF\b", re.I)
_HT_SCOPE_OPEN = re.compile(r"^\s*<(Files|FilesMatch|Directory|DirectoryMatch|Location|LocationMatch)\b([^>]*)>", re.I)
_HT_SCOPE_CLOSE = re.compile(r"^\s*</(Files|FilesMatch|Directory|DirectoryMatch|Location|LocationMatch)\s*>", re.I)
_HT_IF = re.compile(r"^\s*<(If|IfModule|IfVersion|ElseIf|Else)\b", re.I)
_HT_IF_CLOSE = re.compile(r"^\s*</(If|IfModule|IfVersion|ElseIf|Else)\s*>", re.I)


def scan_htaccess(report: Report) -> None:
    root = report.docroot
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if ".htaccess" not in filenames:
            continue
        path = os.path.join(dirpath, ".htaccess")
        rel_dir = _rel(root, dirpath)
        where = "/" if rel_dir == "." else "/" + rel_dir.replace(os.sep, "/") + "/"
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        scope: list[str] = []
        for n, line in enumerate(lines, 1):
            src = f"{_rel(root, path)}:{n}"
            m = _HT_SCOPE_OPEN.match(line)
            if m:
                scope.append(f"<{m.group(1)}{m.group(2)}>")
                continue
            if _HT_SCOPE_CLOSE.match(line):
                if scope:
                    scope.pop()
                continue
            if _HT_IF.match(line) or _HT_IF_CLOSE.match(line):
                continue
            if _HT_DENY.match(line):
                if scope:
                    sev = "info"
                    msg = f"{src}: denies only {scope[-1].strip()} under {where} (scoped rule)"
                elif where in ("/", "/wp-admin/", "/wp-includes/", "/wp-content/", "/wp-content/uploads/"):
                    sev = "high"
                    msg = f"{src}: '{line.strip()}' with no <Files> scope blocks every request under {where} with 403"
                else:
                    sev = "medium"
                    msg = f"{src}: '{line.strip()}' blocks every request under {where} with 403"
                report.add(sev, "htaccess-deny", msg, _rel(root, path))
                continue
            m2 = _HT_FORBID.match(line)
            if m2:
                report.add(
                    "info",
                    "htaccess-forbid",
                    f"{src}: RewriteRule {m2.group(1)} [F] returns 403 for matching URLs under {where}",
                    _rel(root, path),
                )


def check_nginx(report: Report, server: Server) -> None:
    if server.denies:
        report.add(
            "high",
            "nginx-server-deny",
            f"'deny all' / 'return 403' directly in the server block ({', '.join(server.denies)}) "
            "blocks the whole site",
        )
    if "index.php" not in server.index and not server.try_files_index:
        report.add(
            "high",
            "nginx-index",
            f"index is '{' '.join(server.index)}' ({server.index_source}) without index.php and no try_files to "
            "/index.php: the home page and folders answer '403 directory index is forbidden'",
            fix="index index.php index.html;  # in the server block",
        )
    for uri, what, sev in PROBES:
        if uri == "/":
            continue
        loc = server.match_location(uri)
        if loc is not None and loc.denies:
            report.add(
                sev,
                "nginx-403",
                f"{uri} ({what}) matches {loc.label} at {loc.source}, which denies it (403) at {', '.join(loc.denies)}",
                uri,
            )


def build_fixes(report: Report) -> None:
    seen: list[str] = []
    order = sorted(report.findings, key=lambda f: -SEVERITY_ORDER[f.severity])
    for f in order:
        if f.fix and f.fix not in seen:
            seen.append(f.fix)
    report.fixes = seen
