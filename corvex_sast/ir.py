"""Language-neutral intermediate representation (IR).

Every frontend (Python ``ast``, tree-sitter grammars, the lexical fallback) lowers
source into these few node types, and the taint interpreter only ever sees the IR.
Unknown constructs become :class:`Opaque` nodes whose value is the union of their
children, so a frontend never has to model a language completely to be useful.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class Loc:
    line: int = 0
    col: int = 0
    end_line: int = 0
    end_col: int = 0


NOLOC = Loc()


# ----------------------------------------------------------------- expressions
class Expr:
    loc: Loc = NOLOC


@dataclass
class Const(Expr):
    value: Any
    loc: Loc = NOLOC


@dataclass
class Name(Expr):
    id: str
    loc: Loc = NOLOC


@dataclass
class Attr(Expr):
    obj: Expr
    name: str
    loc: Loc = NOLOC


@dataclass
class Index(Expr):
    obj: Expr
    index: Optional[Expr]          # None = unknown / slice
    loc: Loc = NOLOC
    slice: Optional[tuple] = None  # (lower, upper, step) Exprs for slices


@dataclass
class Call(Expr):
    func: Expr
    args: list = field(default_factory=list)
    kwargs: dict = field(default_factory=dict)
    loc: Loc = NOLOC
    new: bool = False              # constructor call (Java/C#/JS ``new``)
    type_name: Optional[str] = None  # declared type of ``new T(...)``
    star: bool = False             # *args / spread present


@dataclass
class BinOp(Expr):
    op: str
    left: Expr
    right: Expr
    loc: Loc = NOLOC


@dataclass
class Concat(Expr):
    """String interpolation: f-strings, template literals, PHP "..$x..", C# $"..."."""
    parts: list
    loc: Loc = NOLOC


@dataclass
class Compare(Expr):
    op: str                        # == != < > <= >= in notin is isnot
    left: Expr
    right: Expr
    loc: Loc = NOLOC


@dataclass
class BoolOp(Expr):
    op: str                        # and | or
    values: list
    loc: Loc = NOLOC


@dataclass
class Not(Expr):
    operand: Expr
    loc: Loc = NOLOC


@dataclass
class UnaryOp(Expr):
    op: str
    operand: Expr
    loc: Loc = NOLOC


@dataclass
class Cond(Expr):
    test: Expr
    body: Expr
    orelse: Expr
    loc: Loc = NOLOC


@dataclass
class ListLit(Expr):
    elts: list
    loc: Loc = NOLOC


@dataclass
class DictLit(Expr):
    keys: list                     # Expr or None (``**spread``)
    values: list
    loc: Loc = NOLOC


@dataclass
class Lambda(Expr):
    func: "Function"
    loc: Loc = NOLOC


@dataclass
class Opaque(Expr):
    children: list
    kind: str = "?"
    loc: Loc = NOLOC


# ------------------------------------------------------------------ statements
class Stmt:
    loc: Loc = NOLOC


@dataclass
class Assign(Stmt):
    targets: list                  # Name / Attr / Index / ListLit (unpacking)
    value: Expr
    loc: Loc = NOLOC
    aug_op: Optional[str] = None   # "+=" style
    decl_type: Optional[str] = None  # declared static type (Java/C#/Go/TS)


@dataclass
class ExprStmt(Stmt):
    expr: Expr
    loc: Loc = NOLOC


@dataclass
class If(Stmt):
    test: Expr
    body: list
    orelse: list
    loc: Loc = NOLOC


@dataclass
class Switch(Stmt):
    subject: Expr
    cases: list                    # [(patterns: list[Expr] | None, guard: Expr|None, body, falls)]
    loc: Loc = NOLOC
    fallthrough: bool = False      # C-style fallthrough between cases


@dataclass
class Loop(Stmt):
    body: list
    target: Optional[Expr] = None  # ``for target in iter``
    iter: Optional[Expr] = None
    test: Optional[Expr] = None
    orelse: list = field(default_factory=list)
    loc: Loc = NOLOC
    init: list = field(default_factory=list)
    update: list = field(default_factory=list)


@dataclass
class Return(Stmt):
    value: Optional[Expr]
    loc: Loc = NOLOC


@dataclass
class Raise(Stmt):
    value: Optional[Expr]
    loc: Loc = NOLOC


@dataclass
class Break(Stmt):
    loc: Loc = NOLOC


@dataclass
class Continue(Stmt):
    loc: Loc = NOLOC


@dataclass
class Try(Stmt):
    body: list
    handlers: list                 # [(var_name | None, body)]
    orelse: list
    finalbody: list
    loc: Loc = NOLOC
    resources: list = field(default_factory=list)   # Java try-with-resources / Python with


@dataclass
class Block(Stmt):
    body: list
    loc: Loc = NOLOC


# ------------------------------------------------------------- declarations
@dataclass
class Param:
    name: str
    type: Optional[str] = None
    default: Optional[Expr] = None
    annotations: list = field(default_factory=list)   # framework hints (@RequestParam, ...)


@dataclass
class Function:
    name: str
    qualname: str
    params: list
    body: list
    file: str = ""
    lang: str = ""
    loc: Loc = NOLOC
    decorators: list = field(default_factory=list)    # Expr list (Python) / annotation names
    cls: Optional[str] = None                         # owning class qualname
    is_static: bool = False
    return_type: Optional[str] = None
    entry: Optional[str] = None                       # framework entry kind (route/servlet/...)
    meta: dict = field(default_factory=dict)


@dataclass
class ClassInfo:
    name: str
    qualname: str
    bases: list = field(default_factory=list)
    fields: dict = field(default_factory=dict)        # name -> declared type
    field_inits: dict = field(default_factory=dict)   # name -> Expr
    methods: dict = field(default_factory=dict)       # name -> [Function]
    file: str = ""
    loc: Loc = NOLOC
    annotations: list = field(default_factory=list)
    field_files: dict = field(default_factory=dict)   # name -> file, for fields merged from another file


@dataclass
class Module:
    path: str                      # path relative to scan root
    lang: str
    name: str = ""                 # dotted module / package name
    functions: list = field(default_factory=list)     # every Function incl. methods & nested
    classes: dict = field(default_factory=dict)       # qualname -> ClassInfo
    imports: dict = field(default_factory=dict)       # local alias -> qualified name
    toplevel: Optional[Function] = None               # module-level statements
    source: str = ""
    lines: list = field(default_factory=list)
    parse_mode: str = "ast"                           # ast | tree-sitter | lexical
    errors: list = field(default_factory=list)
    package: str = ""                                 # Java/C#/Go package/namespace
    comments: dict = field(default_factory=dict)      # line -> comment text (suppressions)


def walk_exprs(node):
    """Yield every Expr below ``node`` (an Expr or Stmt), depth first."""
    stack = [node]
    while stack:
        n = stack.pop()
        if n is None:
            continue
        if isinstance(n, (list, tuple)):
            stack.extend(n)
            continue
        if isinstance(n, Expr):
            yield n
        if isinstance(n, (Const, Name)):
            continue
        if isinstance(n, Lambda):
            continue
        d = getattr(n, "__dict__", None)
        if d is None:
            continue
        for k, v in d.items():
            if k == "loc":
                continue
            if isinstance(v, (Expr, Stmt, list, tuple)):
                stack.append(v)
            elif isinstance(v, dict):
                stack.extend(v.values())
