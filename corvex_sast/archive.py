"""Safe extraction of uploaded source archives (zip / tar*): no path traversal, no symlink
escapes, bounded file count and size. Directories and plain files are scanned in place."""
from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import zipfile

MAX_FILES = 50_000
MAX_TOTAL_BYTES = 1024 * 1024 * 1024        # 1 GiB uncompressed
SUFFIXES = (".zip", ".jar", ".war", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")


def is_archive(path: str) -> bool:
    return os.path.isfile(path) and path.lower().endswith(SUFFIXES)


def _inside(base: str, target: str) -> bool:
    b, t = os.path.normcase(base), os.path.normcase(target)
    try:
        return os.path.commonpath([b, t]) == b
    except ValueError:
        return False


def _safe_join(base: str, name: str):
    target = os.path.realpath(os.path.join(base, name))
    if target != base and _inside(base, target):
        return target
    return None


def _check(count, total, limit_files, limit_bytes):
    if count > limit_files or total > limit_bytes:
        raise ValueError("archive too large to scan safely")


def extract(path: str, dest: str, limit_files=MAX_FILES, limit_bytes=MAX_TOTAL_BYTES) -> int:
    dest = os.path.realpath(dest)
    written = count = total = 0
    low = path.lower()
    if low.endswith((".zip", ".jar", ".war")):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                count += 1
                total += info.file_size
                _check(count, total, limit_files, limit_bytes)
                out = _safe_join(dest, info.filename)
                if out is None:
                    continue
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with zf.open(info) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                written += 1
    else:
        with tarfile.open(path) as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue                          # skip links, devices, fifos
                count += 1
                total += m.size
                _check(count, total, limit_files, limit_bytes)
                out = _safe_join(dest, m.name)
                if out is None:
                    continue
                src = tf.extractfile(m)
                if src is None:
                    continue
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                written += 1
    if count and not written:
        raise ValueError(f"none of the archive's {count} file(s) could be extracted safely")
    return written


def materialize(path: str):
    """Return (scan_path, cleanup)."""
    if not is_archive(path):
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        return path, (lambda: None)
    tmp = tempfile.mkdtemp(prefix="corvex-sast-")
    try:
        extract(path, tmp)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return tmp, (lambda: shutil.rmtree(tmp, ignore_errors=True))
