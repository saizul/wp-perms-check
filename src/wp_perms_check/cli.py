"""Command line interface: wp-perms-check DOCROOT [options]."""

from __future__ import annotations

import argparse
import json
import os
import sys

from wp_perms_check import __version__
from wp_perms_check.nginx import NginxError, find_server, parse_nginx
from wp_perms_check.scan import (
    SEVERITY_ORDER,
    Report,
    build_fixes,
    check_nginx,
    resolve_owner,
    scan_filesystem,
    scan_htaccess,
)

LABEL = {"high": "HIGH", "medium": "MED ", "low": "LOW ", "info": "INFO"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wp-perms-check",
        description="Find wrong file permissions and ownership in a WordPress docroot, PHP files hidden in uploads, "
        "and nginx/.htaccess rules that cause 403 Forbidden. Read-only: it prints fix commands, never runs them.",
    )
    p.add_argument("docroot", help="WordPress folder (the one with wp-admin/ and wp-includes/)")
    p.add_argument("--owner", metavar="USER[:GROUP]", help="expected owner of every file, e.g. siteuser:siteuser")
    p.add_argument("--web-user", metavar="USER[:GROUP]", help="user nginx/PHP-FPM runs as, e.g. www-data:www-data")
    p.add_argument("--nginx", metavar="FILE", help="nginx config to check for 403 rules (include lines are followed)")
    p.add_argument("--server", metavar="NAME", help="server_name to check (default: the first server block)")
    p.add_argument(
        "--fail-on",
        choices=["high", "medium", "low", "info"],
        default="medium",
        help="exit 1 if a finding of this severity or worse exists (default: medium)",
    )
    p.add_argument("--max-list", type=int, default=20, metavar="N", help="paths listed per finding (default: 20)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def render(report: Report) -> str:
    out = [
        f"wp-perms-check {__version__}: {report.docroot}",
        f"Scanned {report.scanned_dirs} directories and {report.scanned_files} files",
    ]
    if report.nginx_files:
        out.append(f"nginx config: {', '.join(report.nginx_files)}")
    out.append("")
    if not report.findings:
        out.append("No problems found.")
        return "\n".join(out)
    for f in sorted(report.findings, key=lambda x: -SEVERITY_ORDER[x.severity]):
        out.append(f"[{LABEL[f.severity]}] {f.code}: {f.message}")
    c = report.counts()
    out.append("")
    out.append(f"Summary: {c['high']} high, {c['medium']} medium, {c['low']} low, {c['info']} info")
    if report.fixes:
        out.append("")
        out.append("Suggested fixes (review first, run as root or the site user; nothing was changed):")
        out.extend(f"  {cmd}" for cmd in report.fixes)
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = os.path.abspath(args.docroot)
    if not os.path.isdir(root):
        print(f"wp-perms-check: {args.docroot}: not a directory", file=sys.stderr)
        return 2
    try:
        owner = resolve_owner(args.owner)
        web_user = resolve_owner(args.web_user)
    except ValueError as exc:
        print(f"wp-perms-check: {exc}", file=sys.stderr)
        return 2
    report = Report(docroot=root)
    if not os.path.isdir(os.path.join(root, "wp-includes")):
        report.add("info", "not-wordpress", "No wp-includes/ folder: is this the WordPress docroot?")
    scan_filesystem(report, owner, web_user, args.max_list)
    scan_htaccess(report)
    if args.nginx:
        try:
            servers, files = parse_nginx(args.nginx)
        except (OSError, NginxError) as exc:
            print(f"wp-perms-check: {exc}", file=sys.stderr)
            return 2
        report.nginx_files = files
        server = find_server(servers, args.server)
        if server is None:
            print(
                f"wp-perms-check: no server block{' for ' + args.server if args.server else ''} in {args.nginx}",
                file=sys.stderr,
            )
            return 2
        check_nginx(report, server)
    build_fixes(report)
    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))
    worst = report.worst()
    return 1 if worst is not None and SEVERITY_ORDER[worst] >= SEVERITY_ORDER[args.fail_on] else 0
