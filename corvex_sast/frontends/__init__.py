"""Frontends: parse one file into an :class:`~corvex_sast.ir.Module`.

Order of preference per language:

* Python   — stdlib ``ast``; on a SyntaxError (e.g. 3.12 f-string syntax on an older
             interpreter) the tree-sitter grammar if installed; else the lexical fallback.
* others   — the tree-sitter grammar (pip wheels, no external binary); without it the
             lexical fallback, which still finds the high-confidence patterns.
"""
from __future__ import annotations

import importlib

_TS_MODULES = {
    "python": "corvex_sast.frontends.ts_python",
    "java": "corvex_sast.frontends.ts_java",
    "javascript": "corvex_sast.frontends.ts_javascript",
    "typescript": "corvex_sast.frontends.ts_javascript",
    "php": "corvex_sast.frontends.ts_php",
    "go": "corvex_sast.frontends.ts_go",
    "csharp": "corvex_sast.frontends.ts_csharp",
}

_avail_cache: dict = {}


def treesitter_available(lang: str) -> bool:
    if lang in _avail_cache:
        return _avail_cache[lang]
    ok = False
    try:
        from . import ts_base
        ok = ts_base.language(lang) is not None
    except Exception:
        ok = False
    _avail_cache[lang] = ok
    return ok


def parse_file(source: str, relpath: str, lang: str, prefer: str = "auto"):
    """Return (module | None, mode, error). ``mode`` is ast | tree-sitter | lexical."""
    err = None
    if lang == "python" and prefer in ("auto", "ast"):
        from . import python_ast
        try:
            return python_ast.parse(source, relpath), "ast", None
        except SyntaxError as e:
            err = f"SyntaxError line {e.lineno}: {e.msg}"
        except (RecursionError, MemoryError, ValueError) as e:
            err = f"{type(e).__name__}: {e}"
    if prefer in ("auto", "tree-sitter") and lang in _TS_MODULES and treesitter_available(lang):
        try:
            mod = importlib.import_module(_TS_MODULES[lang])
            m = mod.parse(source, relpath, lang)
            if err:
                m.errors.append(err)
            return m, "tree-sitter", None
        except RecursionError:
            err = (err + "; " if err else "") + "tree-sitter: recursion limit"
        except Exception as e:      # a frontend bug must not abort the scan
            err = (err + "; " if err else "") + f"tree-sitter frontend: {type(e).__name__}: {e}"
    from . import lexical
    try:
        return lexical.parse(source, relpath, lang), "lexical", err
    except Exception as e:
        return None, "skipped", (err + "; " if err else "") + f"lexical: {e}"
