"""Java: Servlet API, Spring MVC / JDBC, JAX-RS, JPA / Hibernate, JNDI, JAXP and the JDK."""
from __future__ import annotations

import re

from ...analysis.values import Taint
from ..spec import Check, Flagger, LangSpec, Returns, Sanitizer, Sink, Source, arg_const, is_false, is_true

REQ = "*ServletRequest*"           # HttpServletRequest, ServletRequest, HttpServletRequestWrapper, ...
WEAK_HASH = {"MD2", "MD4", "MD5", "SHA", "SHA1", "SHA-1", "SHA-0"}
WEAK_CIPHER = re.compile(r"^(DES|DESEDE|TRIPLEDES|3DES|RC2|RC4|ARCFOUR|BLOWFISH|IDEA|SKIPJACK)\b|/ECB/", re.I)


def _cipher_check(cs):
    v = arg_const(cs, 0)
    if not isinstance(v, str):
        return None
    t = v.strip()
    if WEAK_CIPHER.search(t):
        return f'Cipher.getInstance("{t}") uses a broken cipher or ECB mode'
    if t.upper() in ("AES", "RSA") or (t.upper().startswith("RSA/") and "OAEP" not in t.upper() and
                                       t.upper().endswith("PKCS1PADDING") and False):
        return f'Cipher.getInstance("{t}") defaults to ECB mode'
    return None


def _hash_check(cs):
    v = arg_const(cs, 0)
    if isinstance(v, str) and v.strip().upper() in WEAK_HASH:
        return f'MessageDigest.getInstance("{v}") is a broken hash for security use'
    return None


def _keygen_check(cs):
    v = arg_const(cs, 0)
    if isinstance(v, str) and re.match(r"^(DES|DESede|RC2|RC4|ARCFOUR|Blowfish)$", v.strip(), re.I):
        return f'KeyGenerator.getInstance("{v}") generates keys for a broken cipher'
    return None


def _set_secure_false(cs):
    if cs.args and cs.args[0].has_const() and is_false(cs.args[0].const):
        return "Cookie.setSecure(false): the cookie is also sent over plain HTTP"
    return None


def _set_httponly_false(cs):
    if cs.args and cs.args[0].has_const() and is_false(cs.args[0].const):
        return "Cookie.setHttpOnly(false): scripts can read the cookie"
    return None


def _add_cookie(cs):
    c = cs.args[0] if cs.args else None
    if c is None or "cookie" not in c.flags:
        return None
    if "secure-set" in c.flags:
        return None
    return "Cookie added to the response without setSecure(true)"


def _flag_cookie_secure(cs):
    if cs.args and cs.args[0].has_const():
        return {"secure-set"} | ({"secure"} if is_true(cs.args[0].const) else set())
    return {"secure-set"}


def _xxe_factory_safe(cs):
    if len(cs.args) >= 2 and cs.args[0].has_const():
        feat = str(cs.args[0].const)
        val = cs.args[1].const if cs.args[1].has_const() else None
        if "disallow-doctype-decl" in feat and is_true(val):
            return {"xxe-safe"}
        if ("external-general-entities" in feat or "external-parameter-entities" in feat) and is_false(val):
            return {"xxe-safe"}
        if "FEATURE_SECURE_PROCESSING" in str(cs.arg_exprs[0]) and is_true(val):
            return {"xxe-safe"}
    return None


def _xxe_unsafe_parse(cs):
    r = cs.recv
    return r is not None and "xxe-safe" not in r.flags


def _trust_all_tm(cs):
    return None


_MAPPINGS = {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"}


def route_return_xss(f, m=None):
    """Spring MVC: a String returned from a @RestController / @ResponseBody handler is the response
    body, sent as text/html when the client asks for it (unless the mapping pins another type)."""
    if f.lang != "java" or (f.return_type or "").rsplit(".", 1)[-1] != "String":
        return False
    anns = {a[0]: a[1] for a in f.decorators if isinstance(a, tuple)}
    if not (set(anns) & _MAPPINGS):
        return False
    produces = " ".join(v for k, v in anns.items() if k in _MAPPINGS)
    if re.search(r"produces\s*=.*(json|text/plain|xml|TEXT_PLAIN|APPLICATION_)", produces):
        return False
    c = m.classes.get(f.cls) if m is not None and f.cls else None
    cls_anns = {a[0] for a in (c.annotations if c is not None else []) if isinstance(a, tuple)}
    return "ResponseBody" in anns or bool(cls_anns & {"RestController", "ResponseBody"})


def entry_params(interp, f, m):
    out = {}
    web_methods = {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping",
                   "GET", "POST", "PUT", "DELETE", "PATCH", "Path"}
    tainted_ann = {"RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue", "ModelAttribute",
                   "MatrixVariable", "RequestPart", "QueryParam", "PathParam", "FormParam", "HeaderParam",
                   "CookieParam", "BeanParam", "MatrixParam", "FormDataParam", "Valid"}
    is_web = any(a[0] in web_methods for a in f.decorators if isinstance(a, tuple))
    for p in f.params:
        anns = {a[0] for a in p.annotations}
        t = (p.type or "").rsplit(".", 1)[-1]
        if anns & tainted_ann:
            if t in ("int", "long", "Integer", "Long", "boolean", "Boolean", "double", "Double", "UUID", "float"):
                continue
            out[p.name] = Taint("remote", f"request parameter '{p.name}'", m.path, f.loc.line)
        elif is_web and t in ("String", "String[]", "List<String>", "Map<String,String>", "MultipartFile") \
                and not anns:
            out[p.name] = Taint("remote", f"request parameter '{p.name}'", m.path, f.loc.line)
    return out


SPEC = LangSpec(
    lang="java",
    sources=[
        Source([f"{REQ}.getParameter", f"{REQ}.getParameterValues", f"{REQ}.getParameterMap",
                f"{REQ}.getParameterNames", f"{REQ}.getHeader", f"{REQ}.getHeaders", f"{REQ}.getHeaderNames",
                f"{REQ}.getQueryString", f"{REQ}.getCookies", f"{REQ}.getInputStream", f"{REQ}.getReader",
                f"{REQ}.getPathInfo", f"{REQ}.getRequestURL", f"{REQ}.getPart", f"{REQ}.getParts",
                f"{REQ}.getRemoteUser", f"{REQ}.getAttribute",
                "$request.getParameter", "$req.getParameter", "$request.getHeader", "$request.getQueryString",
                "*MultipartFile.getOriginalFilename", "*MultipartFile.getInputStream", "*MultipartFile.getBytes",
                "*Part.getSubmittedFileName", "*Part.getInputStream"],
               desc="HTTP request"),
        Source([f"{REQ}.getRequestURI", f"{REQ}.getServletPath"], desc="request URI",
               when=lambda cs: False),
        Source(["java.util.Random.nextBytes", "Random.nextBytes"], kind="weakrand", desc="java.util.Random",
               into_arg=0),
        Source(["java.lang.Math.random", "Math.random", "java.util.Random.next*", "Random.next*",
                "ThreadLocalRandom.next*", "java.util.concurrent.ThreadLocalRandom.next*",
                "*.RandomStringUtils.random*", "RandomStringUtils.random*", "org.apache.commons.lang.math.RandomUtils.*"],
               kind="weakrand", desc="java.util.Random"),
        Source(["System.getenv", "java.lang.System.getenv", "System.getProperty"], kind="local",
               desc="environment / system property"),
    ],
    returns=[
        Returns([f"{REQ}.getSession", "$request.getSession"], "HttpSession"),
        Returns([f"{REQ}.getCookies"], "Cookie[]"),
        Returns([f"{REQ}.getHeaders", f"{REQ}.getHeaderNames", f"{REQ}.getParameterNames"], "Enumeration"),
        Returns([f"{REQ}.getParameterMap"], "Map<String,String[]>"),
        Returns([f"{REQ}.getParameterValues"], "String[]"),
        Returns(["*ServletResponse*.getWriter", "$response.getWriter"], "ServletPrintWriter"),
        Returns(["*ServletResponse*.getOutputStream", "$response.getOutputStream"], "ServletOutputStream"),
        Returns(["java.lang.Runtime.getRuntime", "Runtime.getRuntime"], "Runtime"),
        Returns(["*Connection.createStatement"], "Statement"),
        Returns(["*Connection.prepareStatement"], "PreparedStatement"),
        Returns(["*Connection.prepareCall"], "CallableStatement"),
        Returns(["*DriverManager.getConnection", "*DataSource.getConnection"], "Connection"),
        Returns(["*XPathFactory.newInstance"], "XPathFactory"),
        Returns(["*XPathFactory.newXPath"], "XPath"),
        Returns(["*DocumentBuilderFactory.newInstance"], "DocumentBuilderFactory"),
        Returns(["*DocumentBuilderFactory.newDocumentBuilder"], "DocumentBuilder"),
        Returns(["*SAXParserFactory.newInstance"], "SAXParserFactory"),
        Returns(["*XMLInputFactory.newInstance", "*XMLInputFactory.newFactory"], "XMLInputFactory"),
        Returns(["*.encoder", "*ESAPI.encoder"], "Encoder"),
        Returns(["*ThreadLocalRandom.current"], "ThreadLocalRandom"),
        Returns(["*SecureRandom.getInstance", "*SecureRandom.getInstanceStrong", "new SecureRandom",
                 "new java.security.SecureRandom"], "java.security.SecureRandom"),
        Returns(["*Cipher.getInstance"], "Cipher"),
        Returns(["*MessageDigest.getInstance"], "MessageDigest"),
        Returns(["*KeyGenerator.getInstance"], "KeyGenerator"),
        Returns(["*Paths.get", "*Path.of"], "Path"),
        Returns(["*.toString", "*.substring", "*.trim", "*.toLowerCase", "*.toUpperCase", "*.replace",
                 "*.replaceAll", "*.concat", "*.format", "*.valueOf", "*.decode", "*.join", "*.getValue",
                 "*.nextElement", "*.readLine"], "String"),
    ],
    sanitizers=[
        Sanitizer(["*Integer.parseInt", "*Integer.valueOf", "*Long.parseLong", "*Long.valueOf", "*Double.parseDouble",
                   "*Double.valueOf", "*Float.parseFloat", "*Short.parseShort", "*Boolean.parseBoolean",
                   "*Boolean.valueOf", "*UUID.fromString", "*.hashCode", "*.length", "*.size",
                   "*BigInteger", "*BigDecimal", "*.equals", "*.equalsIgnoreCase", "*.isEmpty", "*.contains",
                   "*.startsWith", "*.endsWith", "*.compareTo", "*.indexOf", "*.matches", "*.hasMoreElements",
                   "*.hasNext", "*.exists", "*.isFile", "*.isDirectory", "*.canRead", "*.getClass",
                   "*.digest"], clean=True),
        Sanitizer(["*Encoder.encodeForHTML", "*Encoder.encodeForHTMLAttribute", "*Encoder.encodeForJavaScript",
                   "*Encoder.encodeForCSS", "*Encoder.encodeForXML", "*Encoder.encodeForXMLAttribute",
                   "*HtmlUtils.htmlEscape", "*HtmlUtils.htmlEscapeDecimal", "*HtmlUtils.htmlEscapeHex",
                   "*StringEscapeUtils.escapeHtml", "*StringEscapeUtils.escapeHtml4", "*StringEscapeUtils.escapeHtml3",
                   "*StringEscapeUtils.escapeXml", "*StringEscapeUtils.escapeXml10", "*StringEscapeUtils.escapeXml11",
                   "*StringEscapeUtils.escapeEcmaScript", "*Encode.forHtml", "*Encode.forHtmlContent",
                   "*Encode.forHtmlAttribute", "*Encode.forJavaScript", "*Encode.forXml", "*Encode.forCssString",
                   "*JsonUtils.escape", "*JSONObject.quote"], kinds=("xss",)),
        Sanitizer(["*Encoder.encodeForSQL", "*StringEscapeUtils.escapeSql"], kinds=("sqli",)),
        Sanitizer(["*Encoder.encodeForLDAP", "*Encoder.encodeForDN", "*LdapEncoder.filterEncode",
                   "*LdapEncoder.nameEncode"], kinds=("ldapi",)),
        Sanitizer(["*Encoder.encodeForXPath"], kinds=("xpathi",)),
        Sanitizer(["*Encoder.encodeForOS"], kinds=("cmdi",)),
        Sanitizer(["*Encoder.encodeForURL", "*URLEncoder.encode", "*Encode.forUriComponent"],
                  kinds=("xss", "sqli", "cmdi", "ldapi", "xpathi", "headerinj", "loginj")),
        Sanitizer(["*FilenameUtils.getName", "*FilenameUtils.getBaseName"], kinds=("pathtraver",)),
        Sanitizer(["*Validator.getValidInput", "*Validator.getValidSafeHTML"], kinds=("*",)),
    ],
    sanitizer_name_rx=r"(?:escape|encode)_?(?:for_?)?html|html_?(?:escape|encode)|sanitize_?html|xss_?(?:clean|filter)",
    sanitizer_name_kinds=("xss",),
    clean_calls=["*.getContentLength", "System.currentTimeMillis", "System.nanoTime", "*.getStatus",
                 "*SecureRandom.next*", "java.security.SecureRandom.*", "*.isSecure", "*Thread.sleep",
                 "*.getLocalPort", "*.getServerPort", "*.getMethod", "*.getContextPath", "*.getScheme",
                 "*.getProtocol", "*.getContentType"],
    sinks=[
        # SQL
        Sink(["*Statement.execute", "*Statement.executeQuery", "*Statement.executeUpdate",
              "*Statement.executeLargeUpdate", "*Statement.addBatch", "*Connection.prepareStatement",
              "*Connection.prepareCall", "*Connection.nativeSQL", "$statement.execute*", "$stmt.execute*",
              "*JdbcTemplate.query", "*JdbcTemplate.queryForObject", "*JdbcTemplate.queryForList",
              "*JdbcTemplate.queryForMap", "*JdbcTemplate.queryForRowSet", "*JdbcTemplate.queryForLong",
              "*JdbcTemplate.queryForInt", "*JdbcTemplate.update", "*JdbcTemplate.execute",
              "*JdbcTemplate.batchUpdate", "*EntityManager.createQuery", "*EntityManager.createNativeQuery",
              "*Session.createQuery", "*Session.createSQLQuery", "*Session.createNativeQuery",
              "*SessionFactory.*.createQuery"], "sqli", args=(0,),
             when=lambda cs: not (cs.method == "batchUpdate")),
        Sink(["*JdbcTemplate.batchUpdate"], "sqli", args=None),
        # OS commands
        Sink(["*Runtime.exec", "java.lang.Runtime.exec"], "cmdi", args=(0, 1)),
        Sink(["new ProcessBuilder", "new java.lang.ProcessBuilder", "*ProcessBuilder.command"], "cmdi", args=None),
        # path traversal
        Sink(["new File", "new java.io.File", "new FileInputStream", "new java.io.FileInputStream",
              "new FileOutputStream", "new java.io.FileOutputStream", "new FileReader", "new java.io.FileReader",
              "new FileWriter", "new java.io.FileWriter", "new RandomAccessFile", "new java.io.RandomAccessFile",
              "new PrintWriter", "new java.io.PrintWriter", "*Paths.get", "*Path.of", "*Path.resolve",
              "*Files.readAllBytes", "*Files.readAllLines", "*Files.newInputStream", "*Files.newOutputStream",
              "*Files.delete", "*Files.write", "*Files.copy", "*Files.move", "*ClassLoader.getResource",
              "*ServletContext.getResourceAsStream", "*ServletContext.getRealPath"], "pathtraver", args=None,
             when=lambda cs: not (cs.method in ("PrintWriter",) and cs.args and cs.args[0].typ and
                                  "Stream" in cs.args[0].typ)),
        # XSS (response writers)
        Sink(["ServletPrintWriter.print", "ServletPrintWriter.println", "ServletPrintWriter.write",
              "ServletPrintWriter.format", "ServletPrintWriter.printf", "ServletPrintWriter.append",
              "ServletOutputStream.print", "ServletOutputStream.println", "ServletOutputStream.write",
              "*JspWriter.print", "*JspWriter.println", "*JspWriter.write"], "xss", args=None),
        Sink(["*ServletResponse*.sendError"], "xss", args=(1,)),
        # redirect / ssrf
        Sink(["*ServletResponse*.sendRedirect", "$response.sendRedirect", "new RedirectView",
              "new ModelAndView"], "redirect", args=(0,),
             when=lambda cs: cs.method != "ModelAndView" or (cs.args and cs.args[0].has_const() is False and
                                                            True)),
        Sink(["*RestTemplate.getForObject", "*RestTemplate.getForEntity", "*RestTemplate.exchange",
              "*RestTemplate.postForObject", "*RestTemplate.postForEntity", "new HttpGet", "new HttpPost",
              "*Jsoup.connect", "*HttpRequest.newBuilder", "*WebClient.*.uri"], "ssrf", args=(0,),
             confidence="medium"),
        Sink(["*URL.openConnection", "*URL.openStream", "java.net.URL.openConnection", "java.net.URL.openStream"],
             "ssrf", args=(), receiver=True, confidence="medium"),
        # LDAP / XPath
        Sink(["*DirContext.search", "*InitialDirContext.search", "*LdapContext.search", "*DirContext.lookup",
              "*LdapTemplate.search", "*LdapTemplate.find"], "ldapi", args=(0, 1)),
        Sink(["*XPath.evaluate", "*XPath.compile", "*XPathExpression.evaluate"], "xpathi", args=(0,)),
        # session (trust boundary)
        Sink(["*HttpSession.setAttribute", "*HttpSession.putValue", "*Session.setAttribute"], "trustbound",
             args=(0, 1)),
        # weak random into security values
        Sink(["new Cookie", "new javax.servlet.http.Cookie", "new jakarta.servlet.http.Cookie"], "weakrand",
             args=(1,), accepts=("weakrand",), desc="cookie value"),
        Sink(["*HttpSession.setAttribute", "*HttpSession.putValue"], "weakrand", args=(1,), accepts=("weakrand",),
             desc="session attribute"),
        # code injection / deserialization / reflection
        Sink(["*ScriptEngine.eval", "*GroovyShell.evaluate", "*ExpressionParser.parseExpression",
              "*SpelExpressionParser.parseExpression", "*Ognl.getValue", "*MVEL.eval", "*ELProcessor.eval"],
             "codeinj", args=(0,)),
        Sink(["new ObjectInputStream", "new java.io.ObjectInputStream", "new XMLDecoder", "*XStream.fromXML",
              "*Yaml.load", "*Kryo.readObject", "*ObjectMapper.enableDefaultTyping"], "deserialization", args=(0,)),
        Sink(["*Class.forName", "*ClassLoader.loadClass"], "reflection", args=(0,), confidence="medium"),
        # template injection (SSTI): request data compiled as template *source*, not passed as a data model
        Sink(["new freemarker.template.Template"], "ssti", args=(1,)),
        Sink(["*Velocity.evaluate", "*VelocityEngine.evaluate", "*RuntimeInstance.evaluate"], "ssti",
             args=(3,)),
        Sink(["*PebbleEngine.getLiteralTemplate"], "ssti", args=(0,), confidence="medium"),
        # NoSQL (MongoDB) injection: a request string parsed straight into a query document
        Sink(["*Document.parse", "*BasicDBObject.parse", "*BsonDocument.parse",
              "com.mongodb.util.JSON.parse"], "nosqli", args=(0,)),
        # XXE
        Sink(["*DocumentBuilder.parse", "*SAXParser.parse", "*XMLReader.parse", "*XMLInputFactory.createXMLStreamReader",
              "*Unmarshaller.unmarshal", "*SAXBuilder.build", "*SAXReader.read"], "xxe", args=(0,),
             when=_xxe_unsafe_parse, confidence="medium"),
        # header injection / log injection
        Sink(["*ServletResponse*.setHeader", "*ServletResponse*.addHeader"], "headerinj", args=(1,),
             confidence="medium"),
        Sink(["*Logger.info", "*Logger.warn", "*Logger.error", "*Logger.debug", "*Log.info", "*Log.warn",
              "*Log.error"], "loginj", args=(0,), confidence="low",
             when=lambda cs: cs.args and not cs.args[0].has_const()),
    ],
    checks=[
        Check(["*Cipher.getInstance"], "crypto", when=_cipher_check),
        Check(["*KeyGenerator.getInstance"], "crypto", when=_keygen_check),
        Check(["*MessageDigest.getInstance"], "hash", when=_hash_check),
        Check(["*DigestUtils.md5", "*DigestUtils.md5Hex", "*DigestUtils.sha1", "*DigestUtils.sha1Hex",
               "*DigestUtils.shaHex", "*DigestUtils.md2"], "hash",
              when=lambda cs: f"DigestUtils.{cs.method}() uses a broken hash"),
        Check(["*Cookie.setSecure"], "securecookie", when=_set_secure_false),
        Check(["*Cookie.setHttpOnly"], "httponly", when=_set_httponly_false),
        Check(["*ServletResponse*.addCookie", "$response.addCookie"], "securecookie", when=_add_cookie,
              confidence="medium"),
        Check(["*HostnameVerifier", "*SSLContext.init"], "tlsverify", when=_trust_all_tm),
    ],
    flaggers=[
        Flagger(["new Cookie", "new javax.servlet.http.Cookie", "new jakarta.servlet.http.Cookie"],
                lambda cs: {"cookie"}, target="result"),
        Flagger(["*Cookie.setSecure"], _flag_cookie_secure, target="recv"),
        Flagger(["*DocumentBuilderFactory.setFeature", "*SAXParserFactory.setFeature", "*XMLReader.setFeature",
                 "*XMLInputFactory.setProperty"], _xxe_factory_safe, target="recv"),
    ],
    entry_params=entry_params,
    route_return_xss=route_return_xss,
)
SPEC.build()
