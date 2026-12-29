"""C#: ASP.NET Core / MVC / Web API / Razor Pages / minimal APIs, ADO.NET, EF Core, Dapper,
System.Diagnostics.Process, System.IO, System.Security.Cryptography."""
from __future__ import annotations

import re

from ...analysis.values import Taint
from ..spec import Check, LangSpec, Returns, Sanitizer, Sink, Source, StoreCheck, StoreSink, arg_const, is_false, is_true

CONTROLLER_BASES = re.compile(r"(Controller|ControllerBase|PageModel|ApiController|Hub)$")
VALUE_TYPES = {"int", "long", "short", "byte", "uint", "ulong", "double", "float", "decimal", "bool", "Guid",
               "DateTime", "DateTimeOffset", "CancellationToken", "int?", "long?", "bool?", "Guid?"}
CONN = ["$conn", "$connection", "$db", "$cn", "$sqlconnection", "$con", "$dbconnection", "SqlConnection",
        "IDbConnection", "DbConnection", "NpgsqlConnection", "MySqlConnection", "SqliteConnection"]


def _content_html(cs):
    if len(cs.args) >= 2 and cs.args[1].has_const() and "html" in str(cs.args[1].const).lower():
        return cs.args[:1]
    return []


def _hash_name(cs):
    v = arg_const(cs, 0)
    if isinstance(v, str) and v.upper().replace("-", "") in ("MD5", "SHA1", "SHA", "MD4"):
        return f'HashAlgorithm.Create("{v}") is a broken hash'
    return None


def _cookie_opts(cs):
    sec = cs.kwargs.get("Secure")
    if sec is not None and sec.has_const() and is_false(sec.const):
        return "CookieOptions with Secure = false"
    return None


def _json_typename(cs):
    tn = cs.kwargs.get("TypeNameHandling")
    if tn is not None:
        e = cs.kw_exprs.get("TypeNameHandling")
        name = getattr(e, "name", "") or ""
        if name in ("All", "Auto", "Objects", "Arrays"):
            return f"Json.NET TypeNameHandling.{name} allows type-confusion deserialization attacks"
    return None


def _xml_settings(cs):
    e = cs.kw_exprs.get("DtdProcessing")
    if e is not None and getattr(e, "name", "") == "Parse":
        return "XmlReaderSettings with DtdProcessing.Parse enables XXE"
    return None


def _accepts_all(v):
    """A validation callback that returns true unconditionally accepts any certificate."""
    if getattr(v, "name", "") == "DangerousAcceptAnyServerCertificateValidator":
        return "HttpClientHandler.DangerousAcceptAnyServerCertificateValidator disables certificate validation"
    fn = getattr(v, "func", None)
    body = getattr(fn, "body", None) or []
    if len(body) == 1 and type(body[0]).__name__ == "Return" and getattr(body[0].value, "value", None) is True:
        return "certificate validation callback returns true for every certificate"
    return None


def entry_params(interp, f, m):
    out = {}
    if f.meta.get("handler", "").startswith("Map"):
        for p in f.params:
            if (p.type or "") in VALUE_TYPES or (p.type or "").endswith(("HttpContext", "ILogger", "DbContext")):
                continue
            if any(a[0] in ("FromServices",) for a in p.annotations):
                continue
            out[p.name] = Taint("remote", f"request parameter '{p.name}'", m.path, f.loc.line)
        return out
    if not f.cls or f.is_static or not f.meta.get("public"):
        return out
    c = interp.project.find_class(f.cls)
    if c is None:
        return out
    is_ctrl = any(CONTROLLER_BASES.search(b or "") for b in c.bases) or \
        any(a[0] in ("ApiController", "Controller") for a in c.annotations)
    if not is_ctrl:
        return out
    if any(a[0] == "NonAction" for a in f.decorators if isinstance(a, tuple)):
        return out
    for p in f.params:
        t = (p.type or "")
        if t in VALUE_TYPES or any(a[0] == "FromServices" for a in p.annotations):
            continue
        out[p.name] = Taint("remote", f"request parameter '{p.name}'", m.path, f.loc.line)
    return out


# Form controls whose properties carry what the user typed or picked. Web Forms controls
# are posted back by the browser, so they are attacker data; desktop form controls
# (``System.Windows.Forms`` / WPF) are local input.
_FORM_INPUTS = {
    "TextBox": {"Text"},
    "HiddenField": {"Value"},
    "DropDownList": {"SelectedValue", "Text"},
    "ListBox": {"SelectedValue", "Text"},
    "RadioButtonList": {"SelectedValue", "Text"},
    "CheckBoxList": {"SelectedValue", "Text"},
    "HtmlInputText": {"Value"},
    "HtmlInputHidden": {"Value"},
    "HtmlInputPassword": {"Value"},
    "HtmlTextArea": {"Value"},
    "HtmlSelect": {"Value"},
    "FileUpload": {"FileName"},
}


def _control_source(ctx, obj, attr):
    t = re.sub(r"<.*>", "", (obj.typ or "").replace("global::", ""))
    name = t.rsplit(".", 1)[-1]
    if attr not in _FORM_INPUTS.get(name, ()):
        return None
    if ".Windows." in "." + t:
        return ("local", f"form field {name}.{attr}")
    return ("remote", f"web form field {name}.{attr}")


SPEC = LangSpec(
    lang="csharp",
    source_objects={
        "Request": ("remote", "HttpRequest"), "HttpContext.Request": ("remote", "HttpRequest"),
        "Context.Request": ("remote", "HttpRequest"), "Page.Request": ("remote", "HttpRequest"),
    },
    source_attr=_control_source,
    sources=[
        Source(["Random.Next", "Random.NextDouble", "Random.NextBytes", "Random.NextInt64", "System.Random.Next",
                "Random.Shared.Next"], kind="weakrand", desc="System.Random",
               when=lambda cs: cs.method != "NextBytes"),
        Source(["Random.NextBytes", "System.Random.NextBytes"], kind="weakrand", desc="System.Random", into_arg=0),
        Source(["Environment.GetEnvironmentVariable", "Console.ReadLine"], kind="local", desc="environment / console"),
        Source(["*HttpRequest.Query.*", "$context.Request", "*HttpContext.Request"], desc="HTTP request"),
    ],
    returns=[
        Returns(["new Random", "Random"], "Random"),
        Returns(["new SqlConnection", "SqlConnection", "new NpgsqlConnection", "new MySqlConnection",
                 "new SqliteConnection"], "SqlConnection"),
        Returns(["new SqlCommand"], "SqlCommand"),
        Returns(["new HttpClient", "HttpClient", "*IHttpClientFactory.CreateClient", "*.CreateClient"], "HttpClient"),
        Returns(["new XmlDocument"], "XmlDocument"),
        Returns(["new WebClient"], "WebClient"),
        Returns(["new BinaryFormatter"], "BinaryFormatter"),
        Returns(["*.ToString", "*.Trim", "*.ToLower", "*.ToUpper", "*.Substring", "*.Replace", "string.Format",
                 "string.Concat", "string.Join"], "string"),
    ],
    sanitizers=[
        Sanitizer(["int.Parse", "long.Parse", "Int32.Parse", "Int64.Parse", "int.TryParse", "Guid.Parse",
                   "Guid.TryParse", "double.Parse", "decimal.Parse", "bool.Parse", "Convert.ToInt32",
                   "Convert.ToInt64", "Convert.ToBoolean", "Convert.ToDouble", "$numconv", "*.Length", "*.Count",
                   "*.Equals", "*.Contains", "*.StartsWith", "*.EndsWith", "string.IsNullOrEmpty",
                   "string.IsNullOrWhiteSpace", "*.GetHashCode", "*.ComputeHash", "*.HashData"], clean=True),
        Sanitizer(["HtmlEncoder.Default.Encode", "*HtmlEncoder.Encode", "HttpUtility.HtmlEncode",
                   "WebUtility.HtmlEncode", "AntiXssEncoder.HtmlEncode", "Encoder.HtmlEncode",
                   "System.Web.HttpUtility.HtmlEncode", "Server.HtmlEncode", "*JavaScriptEncoder.Encode",
                   "HttpUtility.JavaScriptStringEncode", "*HtmlSanitizer.Sanitize"], kinds=("xss",)),
        Sanitizer(["HttpUtility.UrlEncode", "WebUtility.UrlEncode", "Uri.EscapeDataString", "*UrlEncoder.Encode"],
                  kinds=("xss", "sqli", "cmdi", "ldapi", "xpathi", "headerinj")),
        Sanitizer(["Path.GetFileName", "System.IO.Path.GetFileName"], kinds=("pathtraver",)),
        Sanitizer(["*Encoder.LdapFilterEncode", "*Encoder.LdapDistinguishedNameEncode"], kinds=("ldapi",)),
    ],
    sanitizer_name_rx=r"(?:escape|encode)_?(?:for_?)?html|html_?(?:escape|encode)|sanitize_?html",
    sinks=[
        Sink(["new SqlCommand", "new SqlDataAdapter", "new OleDbCommand", "new OdbcCommand", "new MySqlCommand",
              "new NpgsqlCommand", "new SQLiteCommand", "new SqliteCommand", "new OracleCommand",
              "new OleDbDataAdapter", "new MySqlDataAdapter", "new NpgsqlDataAdapter"], "sqli", args=(0,),
             kwargs=("CommandText",)),
        Sink(["*.ExecuteSqlRaw", "*.ExecuteSqlRawAsync", "*.FromSqlRaw", "*.SqlQueryRaw", "*.ExecuteSqlCommand",
              "*.ExecuteSqlCommandAsync", "*.Database.SqlQuery", "*.FromSql"], "sqli", args=(0,),
             when=lambda cs: not (cs.method == "FromSql" and cs.arg_exprs and type(cs.arg_exprs[0]).__name__ ==
                                  "Concat")),
        Sink([f"{c}.{m}" for c in CONN for m in ("Query", "QueryAsync", "QueryFirst", "QueryFirstOrDefault",
                                                  "QuerySingle", "QuerySingleOrDefault", "Execute", "ExecuteAsync",
                                                  "ExecuteScalar", "ExecuteReader", "QueryMultiple")],
             "sqli", args=(0,)),
        Sink(["Process.Start", "System.Diagnostics.Process.Start", "new ProcessStartInfo",
              "new System.Diagnostics.ProcessStartInfo"], "cmdi", args=(0, 1), kwargs=("FileName", "Arguments")),
        Sink(["File.ReadAllText", "File.ReadAllBytes", "File.ReadAllLines", "File.WriteAllText", "File.WriteAllBytes",
              "File.AppendAllText", "File.Open", "File.OpenRead", "File.OpenWrite", "File.Create", "File.Delete",
              "File.Copy", "File.Move", "File.ReadLines", "File.OpenText", "System.IO.File.*", "Directory.GetFiles",
              "Directory.Delete", "Directory.CreateDirectory", "Directory.EnumerateFiles", "new FileStream",
              "new StreamReader", "new StreamWriter", "new FileInfo", "new DirectoryInfo", "PhysicalFile",
              "File.ReadAllTextAsync", "File.ReadAllBytesAsync", "File.WriteAllTextAsync"], "pathtraver",
             args=(0,), when=lambda cs: not (cs.method in ("StreamReader", "StreamWriter") and cs.args and
                                             "Stream" in (cs.args[0].typ or ""))),
        Sink(["File.Exists", "Directory.Exists"], "pathtraver", args=(0,), confidence="medium"),
        Sink(["Response.Write", "*.Response.Write", "Html.Raw", "new HtmlString", "MvcHtmlString.Create",
              "Response.WriteAsync", "*.Response.WriteAsync", "HttpResponse.WriteAsync"], "xss", args=(0,)),
        Sink(["Content"], "xss", pick=_content_html),
        Sink(["Redirect", "RedirectPermanent", "Response.Redirect", "*.Response.Redirect", "new RedirectResult",
              "Results.Redirect", "TypedResults.Redirect"], "redirect", args=(0,)),
        Sink(["HttpClient.GetAsync", "HttpClient.GetStringAsync", "HttpClient.GetStreamAsync",
              "HttpClient.GetByteArrayAsync", "HttpClient.PostAsync", "HttpClient.PutAsync", "HttpClient.DeleteAsync",
              "$client.GetAsync", "$httpclient.GetAsync", "$client.GetStringAsync", "WebRequest.Create",
              "HttpWebRequest.Create", "WebClient.DownloadString", "WebClient.DownloadData", "WebClient.OpenRead",
              "WebClient.UploadString", "new HttpRequestMessage"], "ssrf", args=None, confidence="medium",
             when=lambda cs: cs.method != "HttpRequestMessage" or len(cs.args) > 1),
        Sink(["new DirectorySearcher"], "ldapi", args=(0, 1), kwargs=("Filter",)),
        Sink(["*.SelectNodes", "*.SelectSingleNode", "*XPathNavigator.Select", "*XPathNavigator.Evaluate",
              "*XPathNavigator.Compile", "XPathExpression.Compile", "*.XPathSelectElements",
              "*.XPathSelectElement", "*.XPathEvaluate"], "xpathi", args=(0,)),
        Sink(["BinaryFormatter.Deserialize", "*BinaryFormatter.Deserialize", "*SoapFormatter.Deserialize",
              "*NetDataContractSerializer.Deserialize", "*NetDataContractSerializer.ReadObject",
              "*LosFormatter.Deserialize", "*ObjectStateFormatter.Deserialize"], "deserialization", args=(0,)),
        Sink(["CSharpScript.EvaluateAsync", "CSharpScript.RunAsync", "CSharpScript.Create"], "codeinj", args=(0,)),
        Sink(["Type.GetType", "Activator.CreateInstance", "Assembly.Load", "Assembly.LoadFrom"], "reflection",
             args=(0,), confidence="medium"),
        # template injection (SSTI): request data compiled as a template, not supplied as a model
        Sink(["*Razor.RunCompile", "*RazorEngineService.RunCompile", "*IRazorEngineService.RunCompile",
              "Engine.Razor.RunCompile"], "ssti", args=(0,)),
        Sink(["Scriban.Template.Parse", "Scriban.Template.ParseLiquid", "DotLiquid.Template.Parse",
              "HandlebarsDotNet.Handlebars.Compile", "Handlebars.Compile"], "ssti", args=(0,)),
        # NoSQL (MongoDB) injection: a request string parsed into a query document / filter
        Sink(["BsonDocument.Parse", "*BsonDocument.Parse", "MongoDB.Bson.BsonDocument.Parse",
              "BsonDocument.TryParse", "*BsonDocument.TryParse"], "nosqli", args=(0,)),
        Sink(["new JsonFilterDefinition", "new MongoDB.Driver.JsonFilterDefinition"], "nosqli", args=(0,)),
        Sink(["*.Cookies.Append", "Response.Cookies.Append", "new HttpCookie"], "weakrand", args=(1,),
             accepts=("weakrand",), desc="cookie value"),
        Sink(["*ILogger.LogInformation", "*ILogger.LogWarning", "*ILogger.LogError", "$logger.LogInformation",
              "$logger.LogWarning", "$logger.LogError", "$_logger.LogInformation", "$_logger.LogWarning",
              "$_logger.LogError"], "loginj", args=(0,), confidence="low",
             when=lambda cs: cs.args and not cs.args[0].has_const() and type(cs.arg_exprs[0]).__name__ in
             ("Concat", "BinOp")),
    ],
    stores=[
        StoreSink(["*"], "sqli", attr="CommandText", desc="DbCommand.CommandText"),
        StoreSink(["*"], "cmdi", attr="Arguments", desc="ProcessStartInfo.Arguments", confidence="medium"),
        StoreSink(["*"], "cmdi", attr="FileName", desc="ProcessStartInfo.FileName", confidence="medium"),
        StoreSink(["*"], "ldapi", attr="Filter", desc="DirectorySearcher.Filter", confidence="medium"),
        StoreSink(["*Session*", "HttpContext.Session", "$session"], "trustbound", desc="session value",
                  confidence="medium"),
    ],
    checks=[
        Check(["MD5.Create", "SHA1.Create", "new MD5CryptoServiceProvider", "new SHA1CryptoServiceProvider",
               "new SHA1Managed", "MD5.HashData", "SHA1.HashData", "System.Security.Cryptography.MD5.Create",
               "System.Security.Cryptography.SHA1.Create"], "hash",
              when=lambda cs: f"{cs.qual or cs.method} is a broken hash for security use"),
        Check(["HashAlgorithm.Create", "CryptoConfig.CreateFromName"], "hash", when=_hash_name),
        Check(["DES.Create", "TripleDES.Create", "RC2.Create", "new DESCryptoServiceProvider",
               "new TripleDESCryptoServiceProvider", "new RC2CryptoServiceProvider"], "crypto",
              when=lambda cs: f"{cs.qual or cs.method} is a broken / legacy cipher"),
        Check(["new CookieOptions", "new HttpCookie"], "securecookie", when=_cookie_opts, confidence="medium"),
        Check(["new JsonSerializerSettings"], "deserialization", when=_json_typename),
        Check(["new XmlReaderSettings"], "xxe", when=_xml_settings),
    ],
    store_checks=[
        StoreCheck("Mode", "crypto", lambda v, t: "CipherMode.ECB leaks plaintext patterns"
                   if getattr(v, "name", None) == "ECB" or "ECB" in repr(v) else None),
        StoreCheck("ServerCertificateValidationCallback", "tlsverify", lambda v, t: _accepts_all(v)),
        StoreCheck("ServerCertificateCustomValidationCallback", "tlsverify", lambda v, t: _accepts_all(v)),
        StoreCheck("Secure", "securecookie", lambda v, t: "cookie Secure flag set to false"
                   if getattr(v, "value", None) is False else None, confidence="medium"),
        StoreCheck("XmlResolver", "xxe", lambda v, t: "XmlResolver enabled on an XML parser (XXE)"
                   if type(v).__name__ == "Call" else None, confidence="medium"),
        StoreCheck("TypeNameHandling", "deserialization", lambda v, t: "Json.NET TypeNameHandling enabled"
                   if getattr(v, "name", "") in ("All", "Auto", "Objects", "Arrays") else None),
    ],
    entry_params=entry_params,
)
SPEC.build()
