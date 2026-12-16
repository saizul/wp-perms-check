"""Read nginx server blocks and work out which WordPress URLs a config would answer with 403."""

from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass, field


@dataclass
class Directive:
    name: str
    args: list[str]
    source: str  # "file:line"
    block: list[Directive] | None = None


@dataclass
class Location:
    modifier: str  # "", "=", "~", "~*", "^~"
    path: str
    source: str
    denies: list[str] = field(default_factory=list)  # sources of deny all / return 403
    has_php_handler: bool = False

    @property
    def label(self) -> str:
        return f"location {self.modifier + ' ' if self.modifier else ''}{self.path}"

    def matches(self, uri: str) -> bool:
        if self.modifier == "=":
            return uri == self.path
        if self.modifier in ("~", "~*"):
            try:
                return re.search(self.path, uri, re.IGNORECASE if self.modifier == "~*" else 0) is not None
            except re.error:
                return False
        return uri.startswith(self.path)


@dataclass
class Server:
    names: list[str]
    source: str
    root: str | None = None
    index: list[str] = field(default_factory=list)
    index_source: str = ""
    try_files_index: bool = False
    denies: list[str] = field(default_factory=list)
    locations: list[Location] = field(default_factory=list)

    def match_location(self, uri: str) -> Location | None:
        """nginx order: exact match, longest prefix (^~ stops), regex in file order, else longest prefix."""
        for loc in self.locations:
            if loc.modifier == "=" and loc.matches(uri):
                return loc
        prefix: Location | None = None
        for loc in self.locations:
            if loc.modifier in ("", "^~") and loc.matches(uri) and (prefix is None or len(loc.path) > len(prefix.path)):
                prefix = loc
        if prefix is not None and prefix.modifier == "^~":
            return prefix
        for loc in self.locations:
            if loc.modifier in ("~", "~*") and loc.matches(uri):
                return loc
        return prefix


class NginxError(ValueError):
    pass


def _tokenize(text: str, fname: str) -> list[tuple[str, int]]:
    tokens: list[tuple[str, int]] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in "{};":
            tokens.append((c, line))
            i += 1
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                j += 1
            if j >= n:
                raise NginxError(f"{fname}:{line}: unterminated quote")
            tokens.append((text[i + 1 : j], line))
            line += text[i:j].count("\n")
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "{};":
                j += 1
            tokens.append((text[i:j], line))
            i = j
    return tokens


def _parse(path: str, seen: set[str], files: list[str]) -> list[Directive]:
    real = os.path.realpath(path)
    if real in seen:
        return []
    seen.add(real)
    files.append(path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        tokens = _tokenize(fh.read(), path)
    pos = 0

    def block() -> list[Directive]:
        nonlocal pos
        out: list[Directive] = []
        words: list[str] = []
        start = 0
        while pos < len(tokens):
            tok, ln = tokens[pos]
            pos += 1
            if tok == ";":
                if words:
                    d = Directive(words[0], words[1:], f"{path}:{start}")
                    if d.name == "include" and d.args:
                        out.extend(_include(d.args[0], path, seen, files))
                    else:
                        out.append(d)
                words = []
            elif tok == "{":
                name = words[0] if words else ""
                d = Directive(name, words[1:], f"{path}:{start}")
                d.block = block()
                out.append(d)
                words = []
            elif tok == "}":
                return out
            else:
                if not words:
                    start = ln
                words.append(tok)
        return out

    return block()


def _include(pattern: str, current: str, seen: set[str], files: list[str]) -> list[Directive]:
    if not os.path.isabs(pattern):
        pattern = os.path.join(os.path.dirname(current), pattern)
    out: list[Directive] = []
    for p in sorted(glob.glob(pattern)):
        if os.path.isfile(p):
            out.extend(_parse(p, seen, files))
    return out


def _is_deny(d: Directive) -> bool:
    if d.name == "deny" and d.args[:1] == ["all"]:
        return True
    return d.name == "return" and d.args[:1] == ["403"]


def _location(d: Directive) -> Location:
    args = d.args
    if args and args[0] in ("=", "~", "~*", "^~"):
        mod, path = args[0], " ".join(args[1:])
    elif args and args[0].startswith(("=", "~*", "~", "^~")) and len(args) == 1:
        a = args[0]
        mod = next(m for m in ("^~", "~*", "~", "=") if a.startswith(m))
        path = a[len(mod) :]
    else:
        mod, path = "", " ".join(args)
    loc = Location(mod, path, d.source)
    for sub in d.block or []:
        if _is_deny(sub):
            loc.denies.append(sub.source)
        if sub.name in ("fastcgi_pass", "proxy_pass"):
            loc.has_php_handler = True
    return loc


def parse_nginx(path: str) -> tuple[list[Server], list[str]]:
    """Return (servers, files read). http-level ``index`` is inherited by servers that do not set one."""
    files: list[str] = []
    top = _parse(path, set(), files)
    servers: list[Server] = []

    def walk(ds: list[Directive], inherited_index: tuple[list[str], str]) -> None:
        idx = inherited_index
        for d in ds:
            if d.name == "index" and d.block is None:
                idx = (d.args, d.source)
        for d in ds:
            if d.name == "server" and d.block is not None:
                servers.append(_server(d, idx))
            elif d.block is not None and d.name in ("http", ""):
                walk(d.block, idx)

    walk(top, (["index.html"], "nginx default"))
    return servers, files


def _server(d: Directive, inherited_index: tuple[list[str], str]) -> Server:
    srv = Server(names=[], source=d.source)
    srv.index, srv.index_source = inherited_index
    for sub in d.block or []:
        if sub.name == "server_name":
            srv.names.extend(sub.args)
        elif sub.name == "root" and sub.args:
            srv.root = sub.args[0]
        elif sub.name == "index" and sub.block is None:
            srv.index, srv.index_source = sub.args, sub.source
        elif _is_deny(sub):
            srv.denies.append(sub.source)
        elif sub.name == "location" and sub.block is not None:
            loc = _location(sub)
            srv.locations.append(loc)
            for inner in sub.block:
                if inner.name == "try_files" and any("index.php" in a for a in inner.args):
                    srv.try_files_index = True
        elif sub.name == "try_files" and any("index.php" in a for a in sub.args):
            srv.try_files_index = True
    return srv


def find_server(servers: list[Server], name: str | None) -> Server | None:
    if not servers:
        return None
    if name is None:
        return servers[0]
    for s in servers:
        if name in s.names:
            return s
    return None
