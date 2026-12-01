"""Constant folding: arithmetic, comparisons and common string methods.

Folding matters for precision: dead branches guarded by constant conditions
(``if 7 * 18 + num > 200``), switch subjects computed from literals
(``"ABC".charAt(2)``) and list / map indexes all need concrete values.
Every function here returns ``UNKNOWN`` rather than guessing.
"""
from __future__ import annotations

import operator

from .values import UNKNOWN

_MAX_STR = 4096

_BIN = {
    "+": operator.add, "-": operator.sub, "*": operator.mul, "/": None, "//": operator.floordiv,
    "%": None, "**": None, "<<": operator.lshift, ">>": operator.rshift, "&": operator.and_,
    "|": operator.or_, "^": operator.xor, ".": None,
}


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def binop(op: str, a, b, lang: str = ""):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    try:
        if op == ".":                      # PHP concatenation
            return _cap(_s(a) + _s(b))
        if op == "+":
            if isinstance(a, str) or isinstance(b, str):
                if isinstance(a, str) and isinstance(b, str):
                    return _cap(a + b)
                if lang in ("java", "javascript", "typescript", "csharp", "go"):
                    return _cap(_s(a, lang) + _s(b, lang))
                return UNKNOWN
            if _num(a) and _num(b):
                return a + b
            if isinstance(a, bool) or isinstance(b, bool):
                return UNKNOWN
            return UNKNOWN
        if op in ("-", "*", "//", "<<", ">>", "&", "|", "^"):
            if op == "*" and isinstance(a, str) and isinstance(b, int) and lang == "python":
                return _cap(a * min(b, 64))
            if _num(a) and _num(b):
                if op in ("<<", ">>", "&", "|", "^") and not (isinstance(a, int) and isinstance(b, int)):
                    return UNKNOWN
                if op == "//" and b == 0:
                    return UNKNOWN
                return _BIN[op](a, b)
            return UNKNOWN
        if op == "/":
            if _num(a) and _num(b) and b != 0:
                if lang in ("java", "csharp", "go") and isinstance(a, int) and isinstance(b, int):
                    q = abs(a) // abs(b)
                    return q if (a >= 0) == (b >= 0) else -q
                return a / b
            return UNKNOWN
        if op == "%":
            if _num(a) and _num(b) and b != 0:
                if lang in ("java", "csharp", "go", "javascript", "typescript", "php") and \
                        isinstance(a, int) and isinstance(b, int):
                    r = abs(a) % abs(b)
                    return r if a >= 0 else -r
                return a % b
            return UNKNOWN
        if op == "**" and _num(a) and _num(b) and abs(b) < 64:
            return a ** b
    except Exception:
        return UNKNOWN
    return UNKNOWN


def _cap(s):
    return s if len(s) <= _MAX_STR else UNKNOWN


def _s(v, lang=""):
    if isinstance(v, bool):
        return "true" if v else "false" if lang in ("java", "javascript", "typescript", "go") else str(v)
    if v is None:
        return "null" if lang in ("java", "javascript", "typescript") else ""
    if isinstance(v, float) and v.is_integer() and lang in ("javascript", "typescript"):
        return str(int(v))
    return str(v)


def compare(op: str, a, b):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    try:
        if op in ("==", "==="):
            return _loose_eq(a, b) if op == "==" else (type(a) is type(b) and a == b)
        if op in ("!=", "!=="):
            r = _loose_eq(a, b) if op == "!=" else (type(a) is type(b) and a == b)
            return not r
        if op in ("<", ">", "<=", ">="):
            if (_num(a) and _num(b)) or (isinstance(a, str) and isinstance(b, str)):
                return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]
            return UNKNOWN
        if op == "in":
            if isinstance(b, (str, list, tuple, dict, set, frozenset)):
                return a in b
            return UNKNOWN
        if op == "notin":
            if isinstance(b, (str, list, tuple, dict, set, frozenset)):
                return a not in b
            return UNKNOWN
        if op == "is":
            return a is b if (a is None or isinstance(a, bool)) else UNKNOWN
        if op == "isnot":
            return a is not b if (a is None or isinstance(a, bool)) else UNKNOWN
    except Exception:
        return UNKNOWN
    return UNKNOWN


def _loose_eq(a, b):
    if _num(a) and _num(b):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if a is None or b is None:
        return a is b
    if isinstance(a, bool) and isinstance(b, bool):
        return a == b
    return type(a) is type(b) and a == b


def truthy(v, lang: str = "python"):
    """Truthiness of a constant, or UNKNOWN."""
    if v is UNKNOWN:
        return UNKNOWN
    if isinstance(v, bool):
        return v
    if v is None:
        return False
    if _num(v):
        return v != 0
    if isinstance(v, str):
        if lang == "php":
            return v not in ("", "0")
        return len(v) > 0
    if isinstance(v, (list, tuple, dict)):
        return len(v) > 0
    return UNKNOWN


def index(v, i, lang: str = ""):
    if v is UNKNOWN or i is UNKNOWN:
        return UNKNOWN
    try:
        if isinstance(v, str) and isinstance(i, int) and not isinstance(i, bool):
            if lang != "python" and i < 0:
                return UNKNOWN
            return v[i]
        if isinstance(v, (list, tuple)) and isinstance(i, int):
            return v[i]
        if isinstance(v, dict):
            return v.get(i, UNKNOWN)
    except Exception:
        return UNKNOWN
    return UNKNOWN


def slice_(v, lo, hi, step=None):
    if v is UNKNOWN or not isinstance(v, (str, list, tuple)):
        return UNKNOWN
    for x in (lo, hi, step):
        if x is UNKNOWN:
            return UNKNOWN
    try:
        return v[slice(lo, hi, step)]
    except Exception:
        return UNKNOWN


# ------------------------------------------------------------- string methods
def _jidx(s, sub, start=0):
    return s.find(sub, start)


STRING_METHODS = {
    # python
    "upper": lambda s: s.upper(), "lower": lambda s: s.lower(), "strip": lambda s, c=None: s.strip(c),
    "lstrip": lambda s, c=None: s.lstrip(c), "rstrip": lambda s, c=None: s.rstrip(c),
    "startswith": lambda s, p, *a: s.startswith(p, *a), "endswith": lambda s, p, *a: s.endswith(p, *a),
    "find": lambda s, p, *a: s.find(p, *a), "rfind": lambda s, p, *a: s.rfind(p, *a),
    "replace": lambda s, a, b, *c: s.replace(a, b, *c), "capitalize": lambda s: s.capitalize(),
    "title": lambda s: s.title(), "isdigit": lambda s: s.isdigit(), "isalnum": lambda s: s.isalnum(),
    "isalpha": lambda s: s.isalpha(), "zfill": lambda s, n: s.zfill(n), "swapcase": lambda s: s.swapcase(),
    "casefold": lambda s: s.casefold(), "count": lambda s, x: s.count(x), "index": lambda s, x: s.index(x),
    "removeprefix": lambda s, p: s[len(p):] if s.startswith(p) else s,
    "removesuffix": lambda s, p: s[:-len(p)] if p and s.endswith(p) else s,
    # java / c# / js
    "toUpperCase": lambda s: s.upper(), "toLowerCase": lambda s: s.lower(), "trim": lambda s: s.strip(),
    "charAt": lambda s, i: s[i], "length": lambda s: len(s), "isEmpty": lambda s: len(s) == 0,
    "indexOf": lambda s, x, *a: _jidx(s, x, *a), "lastIndexOf": lambda s, x: s.rfind(x),
    "contains": lambda s, x: x in s, "includes": lambda s, x: x in s, "equals": lambda s, x: s == x,
    "equalsIgnoreCase": lambda s, x: isinstance(x, str) and s.lower() == x.lower(),
    "startsWith": lambda s, p: s.startswith(p), "endsWith": lambda s, p: s.endswith(p),
    "substring": lambda s, a, b=None: s[a:b] if b is not None else s[a:],
    "substr": lambda s, a, n=None: s[a:a + n] if n is not None else s[a:],
    "concat": lambda s, x: s + x, "toString": lambda s: s, "valueOf": lambda s: s, "intern": lambda s: s,
    "ToUpper": lambda s: s.upper(), "ToLower": lambda s: s.lower(), "Trim": lambda s: s.strip(),
    "Contains": lambda s, x: x in s, "StartsWith": lambda s, x: s.startswith(x),
    "EndsWith": lambda s, x: s.endswith(x), "Substring": lambda s, a, n=None: s[a:a + n] if n is not None else s[a:],
    "IndexOf": lambda s, x: s.find(x), "Equals": lambda s, x: s == x, "ToString": lambda s: s,
    "replaceAll": None, "Replace": lambda s, a, b: s.replace(a, b),
    "repeat": lambda s, n: s * min(n, 64), "padStart": None,
}


def string_method(recv, method: str, args: list):
    """Fold ``recv.method(*args)`` when the receiver is a constant string."""
    if not isinstance(recv, str):
        return UNKNOWN
    fn = STRING_METHODS.get(method)
    if fn is None:
        return UNKNOWN
    if any(a is UNKNOWN for a in args):
        return UNKNOWN
    try:
        r = fn(recv, *args)
    except Exception:
        return UNKNOWN
    if isinstance(r, str) and len(r) > _MAX_STR:
        return UNKNOWN
    return r


def py_builtin(name: str, args: list):
    """Fold pure Python builtins over constants."""
    if any(a is UNKNOWN for a in args):
        return UNKNOWN
    try:
        if name == "len" and len(args) == 1 and isinstance(args[0], (str, list, tuple, dict)):
            return len(args[0])
        if name == "str" and len(args) == 1 and isinstance(args[0], (str, int, float, bool)):
            return str(args[0])
        if name == "int" and len(args) == 1 and isinstance(args[0], (str, int, float)):
            return int(args[0])
        if name == "abs" and len(args) == 1 and _num(args[0]):
            return abs(args[0])
        if name in ("min", "max") and args and all(_num(a) for a in args):
            return (min if name == "min" else max)(args)
    except Exception:
        return UNKNOWN
    return UNKNOWN
