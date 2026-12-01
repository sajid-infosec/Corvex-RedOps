"""Go: net/http, gin, echo, fiber, gorilla/mux, database/sql, gorm, sqlx, os/exec, crypto."""
from __future__ import annotations

from ...analysis.values import Taint
from ..spec import Check, LangSpec, Returns, Sanitizer, Sink, Source, StoreSink, is_false, is_true

HTTP = "net/http"
GIN = "github.com/gin-gonic/gin"
ECHO = "github.com/labstack/echo"
FIBER = "github.com/gofiber/fiber"
SHELLS = ("sh", "bash", "/bin/sh", "/bin/bash", "cmd", "cmd.exe", "powershell", "zsh")
DB = ["database/sql.DB", "database/sql.Tx", "database/sql.Conn", "*sqlx.DB", "*sqlx.Tx", "$db", "$tx", "$conn"]


def _cmd_pick(cs, off=0):
    args = cs.args[off:]
    if not args:
        return []
    prog = args[0]
    if prog.has_const() and isinstance(prog.const, str) and prog.const.rsplit("/", 1)[-1] in SHELLS:
        return args[1:]
    return [prog]


def _sql_pick(cs):
    m = cs.method
    i = 1 if m.endswith("Context") else 0
    return [cs.args[i]] if i < len(cs.args) else []


def _writer(v):
    t = (v.typ or "") if v is not None else ""
    return "ResponseWriter" in t or t.endswith("gin.ResponseWriter")


def _fprint_pick(cs):
    if cs.args and (_writer(cs.args[0]) or (cs.arg_exprs and getattr(cs.arg_exprs[0], "id", "") in
                                            ("w", "rw", "writer", "resp", "res"))):
        return cs.args[1:]
    return []


def _cookie_secure(cs):
    sec = cs.kwargs.get("Secure")
    if sec is None:
        return "http.Cookie without Secure: true"
    if sec.has_const() and is_false(sec.const):
        return "http.Cookie with Secure: false"
    return None


def _tls_cfg(cs):
    v = cs.kwargs.get("InsecureSkipVerify")
    if v is not None and v.has_const() and is_true(v.const):
        return "tls.Config{InsecureSkipVerify: true} disables certificate verification"
    mv = cs.kwargs.get("MinVersion")
    return None


def _acao_pick(cs):
    if len(cs.args) >= 2 and cs.args[0].has_const() and str(cs.args[0].const).lower() == \
            "access-control-allow-origin":
        return [cs.args[1]]
    return []


def entry_params(interp, f, m):
    out = {}
    for p in f.params:
        t = p.type or ""
        if t.endswith("net/http.Request") or t.startswith((GIN + ".Context", ECHO, FIBER)) or \
                t.endswith(("echo.Context", "fiber.Ctx", "gin.Context")):
            out[p.name] = Taint("remote", "HTTP request", m.path, f.loc.line)
    return out


def clean_attr(ctx, obj, attr):
    return attr in ("Method", "Proto", "ContentLength", "TLS", "Context", "RemoteAddr", "Writer", "Status",
                    "Response", "Request.Method")


SPEC = LangSpec(
    lang="go",
    sources=[
        Source(["math/rand.*", "math/rand/v2.*"], kind="weakrand", desc="math/rand"),
        Source(["math/rand.Read"], kind="weakrand", desc="math/rand", into_arg=0),
        Source(["os.Getenv", "os.Args", "flag.String", "flag.Arg"], kind="local", desc="environment / flags"),
    ],
    returns=[
        Returns(["database/sql.Open", "*sqlx.Open", "*sqlx.Connect", "*sqlx.MustConnect"], "database/sql.DB"),
        Returns(["database/sql.DB.Begin", "database/sql.DB.BeginTx"], "database/sql.Tx"),
        Returns(["gorm.io/gorm.Open", "*gorm.Open"], "gorm.DB"),
        Returns(["gorm.DB.*", "*gorm.DB.Where", "*gorm.DB.Model", "*gorm.DB.Table"], "gorm.DB"),
        Returns([f"{HTTP}.ResponseWriter.Header"], f"{HTTP}.Header"),
        Returns(["os/exec.Command", "os/exec.CommandContext"], "os/exec.Cmd"),
        Returns(["*.Sprintf", "*.Sprint", "*.Join", "strings.*", "*.String"], "string"),
    ],
    sanitizers=[
        Sanitizer(["strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint", "strconv.ParseFloat", "strconv.ParseBool",
                   "$numconv", "*uuid.Parse", "*uuid.MustParse", "len", "net.ParseIP", "time.Parse", "strings.Contains",
                   "strings.HasPrefix", "strings.HasSuffix", "strings.EqualFold", "bytes.Equal", "*.Equal",
                   "crypto/subtle.ConstantTimeCompare"], clean=True),
        Sanitizer(["html.EscapeString", "html/template.HTMLEscapeString", "html/template.HTMLEscaper",
                   "html/template.JSEscapeString", "text/template.HTMLEscapeString",
                   "github.com/microcosm-cc/bluemonday.*.Sanitize", "*.Sanitize"], kinds=("xss",)),
        Sanitizer(["net/url.QueryEscape", "net/url.PathEscape"], kinds=("xss", "sqli", "cmdi", "ldapi", "headerinj")),
        Sanitizer(["path/filepath.Base", "path.Base"], kinds=("pathtraver",)),
        Sanitizer(["github.com/go-ldap/ldap.EscapeFilter", "github.com/go-ldap/ldap/v3.EscapeFilter",
                   "*ldap.EscapeFilter"], kinds=("ldapi",)),
    ],
    sinks=[
        Sink([f"{d}.{m}" for d in DB for m in ("Query", "QueryRow", "Exec", "Prepare", "QueryContext",
                                               "QueryRowContext", "ExecContext", "PrepareContext", "Queryx",
                                               "QueryRowx", "Select", "Get", "MustExec", "NamedExec")],
             "sqli", pick=_sql_pick),
        Sink(["gorm.DB.Raw", "gorm.DB.Exec", "gorm.DB.Where", "gorm.DB.Order", "gorm.DB.Group", "gorm.DB.Having",
              "gorm.DB.Select", "gorm.DB.Joins", "gorm.DB.Not", "gorm.DB.Or"], "sqli", args=(0,),
             when=lambda cs: cs.args and cs.args[0].typ not in ("map",) and cs.args[0].fields is None),
        Sink(["os/exec.Command"], "cmdi", pick=lambda cs: _cmd_pick(cs, 0)),
        Sink(["os/exec.CommandContext"], "cmdi", pick=lambda cs: _cmd_pick(cs, 1)),
        Sink(["syscall.Exec", "syscall.ForkExec", "os.StartProcess"], "cmdi", args=(0, 1)),
        Sink(["os.Open", "os.OpenFile", "os.ReadFile", "os.WriteFile", "os.Create", "os.Remove", "os.RemoveAll",
              "os.Mkdir", "os.MkdirAll", "os.ReadDir", "os.Rename", "os.Chmod", "io/ioutil.ReadFile",
              "io/ioutil.WriteFile", "io/ioutil.ReadDir", "os.Stat", "os.Lstat"], "pathtraver", args=(0,)),
        Sink([f"{HTTP}.ServeFile"], "pathtraver", args=(2,)),
        Sink([f"{GIN}.Context.File", f"{GIN}.Context.FileAttachment", "$c.File", "$c.Attachment",
              "$c.SendFile"], "pathtraver", args=(0,)),
        Sink(["fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln"], "xss", pick=_fprint_pick),
        Sink([f"{HTTP}.ResponseWriter.Write", f"{HTTP}.ResponseWriter.WriteString", "$w.Write", "$rw.Write",
              "$writer.Write"], "xss", args=(0,)),
        Sink(["io.WriteString"], "xss", pick=lambda cs: cs.args[1:2] if cs.args and _writer(cs.args[0]) else []),
        Sink(["html/template.HTML", "html/template.JS", "html/template.URL", "html/template.HTMLAttr",
              "html/template.CSS"], "xss", args=(0,)),
        Sink([f"{GIN}.Context.Data", "$c.Data"], "xss", args=(2,),
             when=lambda cs: len(cs.args) > 1 and "html" in str(cs.args[1].const).lower()),
        Sink([f"{ECHO}.Context.HTML", f"{ECHO}/v4.Context.HTML", "$c.HTML"], "xss", args=(1,),
             when=lambda cs: len(cs.args) == 2),
        Sink([f"{HTTP}.Redirect"], "redirect", args=(2,)),
        Sink([f"{GIN}.Context.Redirect", "$c.Redirect", f"{ECHO}.Context.Redirect"], "redirect", args=(1,)),
        Sink([f"{HTTP}.Get", f"{HTTP}.Head", f"{HTTP}.Post", f"{HTTP}.PostForm", f"{HTTP}.Client.Get",
              f"{HTTP}.Client.Post", f"{HTTP}.Client.Head", "$client.Get", "$client.Post"], "ssrf", args=(0,),
             confidence="medium"),
        Sink([f"{HTTP}.NewRequest"], "ssrf", args=(1,), confidence="medium"),
        Sink([f"{HTTP}.NewRequestWithContext"], "ssrf", args=(2,), confidence="medium"),
        Sink(["*ldap.NewSearchRequest", "github.com/go-ldap/ldap/v3.NewSearchRequest"], "ldapi", args=(6,)),
        Sink(["text/template.New.Parse", "*template.Template.Parse", "$tmpl.Parse", "$t.Parse"], "ssti",
             args=(0,), confidence="medium"),
        Sink([f"new {HTTP}.Cookie"], "weakrand", kwargs=("Value",), args=(), accepts=("weakrand",),
             desc="cookie value"),
        Sink([f"{HTTP}.Header.Set", f"{HTTP}.Header.Add"], "cors", pick=_acao_pick, confidence="medium"),
    ],
    stores=[
        StoreSink(["$session.Values", "*.Values"], "trustbound", desc="session value", confidence="medium"),
    ],
    checks=[
        Check(["crypto/md5.New", "crypto/md5.Sum", "crypto/sha1.New", "crypto/sha1.Sum"], "hash",
              when=lambda cs: f"{cs.qual} is a broken hash for security use"),
        Check(["crypto/des.NewCipher", "crypto/des.NewTripleDESCipher", "crypto/rc4.NewCipher",
               "golang.org/x/crypto/blowfish.NewCipher"], "crypto",
              when=lambda cs: f"{cs.qual} is a broken / legacy cipher"),
        Check([f"new crypto/tls.Config"], "tlsverify", when=_tls_cfg),
        Check([f"new {HTTP}.Cookie"], "securecookie", when=_cookie_secure, confidence="medium"),
    ],
    entry_params=entry_params,
    clean_attr=clean_attr,
)
SPEC.build()
