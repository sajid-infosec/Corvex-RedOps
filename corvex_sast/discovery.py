"""Find source files to analyse and decide each file's language."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

EXT_LANG = {
    ".py": "python", ".pyw": "python",
    ".java": "java", ".jsp": None,
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".php": "php", ".phtml": "php", ".php5": "php", ".php7": "php", ".inc": None,
    ".go": "go",
    ".cs": "csharp",
}
CONFIG_EXT = {".properties"}

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "venv", ".venv", "env", ".env",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "site-packages", "dist", "build", "target", "out",
    ".next", ".nuxt", "coverage", ".gradle", ".idea", ".vscode", "bin", "obj", "Pods", ".terraform",
    "third_party", "third-party", "external", "jspm_packages", ".yarn",
}
TEST_DIR_RX = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|testdata|fixtures|mocks?|e2e|cypress)(?:/|$)", re.I)
TEST_FILE_RX = re.compile(r"(?:^|/)(?:test_[^/]*\.py|[^/]*_test\.(?:py|go)|[^/]*\.(?:test|spec)\.[jt]sx?|"
                          r"[^/]*Tests?\.(?:java|cs))$", re.I)
MINIFIED_RX = re.compile(r"\.min\.(?:js|css)$|[-.]bundle\.js$|\.chunk\.js$", re.I)


@dataclass
class DiscoveryConfig:
    max_file_bytes: int = 1_500_000
    max_files: int = 50_000
    include_tests: bool = False
    exclude_dirs: frozenset = frozenset(DEFAULT_EXCLUDE_DIRS)
    exclude_globs: tuple = ()
    languages: frozenset = frozenset()          # empty = all supported


@dataclass
class SourceFile:
    abspath: str
    relpath: str
    language: str
    size: int


def discover(root: str, cfg: DiscoveryConfig | None = None):
    """Return (source files, config files, skipped [(relpath, reason)])."""
    cfg = cfg or DiscoveryConfig()
    root = os.path.abspath(root)
    files, configs, skipped = [], [], []
    if os.path.isfile(root):
        lang = language_of(root)
        rel = os.path.basename(root)
        if lang:
            files.append(SourceFile(root, rel, lang, os.path.getsize(root)))
        else:
            skipped.append((rel, "unsupported file type"))
        return files, configs, skipped
    import fnmatch
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        reldir = os.path.relpath(dirpath, root).replace("\\", "/")
        reldir = "" if reldir == "." else reldir
        dirnames[:] = sorted(d for d in dirnames if d not in cfg.exclude_dirs and not d.startswith(".")
                             and not os.path.islink(os.path.join(dirpath, d)))
        if not cfg.include_tests and reldir and TEST_DIR_RX.search("/" + reldir + "/"):
            dirnames[:] = []
            continue
        for fn in sorted(filenames):
            ap = os.path.join(dirpath, fn)
            rel = f"{reldir}/{fn}" if reldir else fn
            if os.path.islink(ap):
                continue
            ext = os.path.splitext(fn)[1].lower()
            if ext in CONFIG_EXT:
                configs.append(rel)
                continue
            lang = language_of(fn)
            if not lang:
                continue
            if cfg.languages and lang not in cfg.languages:
                continue
            if any(fnmatch.fnmatch(rel, g) for g in cfg.exclude_globs):
                skipped.append((rel, "excluded"))
                continue
            if not cfg.include_tests and TEST_FILE_RX.search("/" + rel):
                skipped.append((rel, "test file"))
                continue
            if MINIFIED_RX.search(fn):
                skipped.append((rel, "minified / bundled"))
                continue
            try:
                size = os.path.getsize(ap)
            except OSError:
                continue
            if size > cfg.max_file_bytes:
                skipped.append((rel, f"larger than {cfg.max_file_bytes} bytes"))
                continue
            if len(files) >= cfg.max_files:
                skipped.append((rel, "file limit reached"))
                continue
            files.append(SourceFile(ap, rel, lang, size))
    return files, configs, skipped


def language_of(name: str):
    ext = os.path.splitext(name)[1].lower()
    return EXT_LANG.get(ext)


def read_text(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    for enc in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None
