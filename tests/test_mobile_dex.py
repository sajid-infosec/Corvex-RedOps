"""Mobile engine, tuning round 6 (6 Dec 2026): checks on the app's own DEX bytecode, and the manifest and
URL refinements found on public training apps (InsecureBankv2, InjuredAndroid) and a clean app.

The DEX files here are built by a small writer below, so each case holds exactly the bytecode it tests."""
from __future__ import annotations

import io
import struct
import zipfile

import pytest

from pentestiq.integrations import dex_scan as dx
from pentestiq.integrations.mobile_native import (
    _apk_manifest_findings, _cleartext_urls, _url_source, analyze_apk)
from pentestiq.models import Asset, AssetType, Severity


# ------------------------------------------------------------------------------ a tiny DEX writer
def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


class Dex:
    def __init__(self):
        self.strings: list[str] = []
        self.types: list[int] = []
        self.fields: list[tuple[int, int]] = []
        self.methods: list[tuple[int, int]] = []
        self.classes: list[dict] = []

    def s(self, x: str) -> int:
        if x not in self.strings:
            self.strings.append(x)
        return self.strings.index(x)

    def t(self, desc: str) -> int:
        i = self.s(desc)
        if i not in self.types:
            self.types.append(i)
        return self.types.index(i)

    def m(self, cls: str, name: str) -> int:
        key = (self.t(cls), self.s(name))
        if key not in self.methods:
            self.methods.append(key)
        return self.methods.index(key)

    def f(self, cls: str, name: str) -> int:
        key = (self.t(cls), self.s(name))
        if key not in self.fields:
            self.fields.append(key)
        return self.fields.index(key)

    # instructions (lists of 16-bit code units)
    def const_string(self, x: str, reg: int = 0) -> list[int]:
        return [0x1A | reg << 8, self.s(x)]

    @staticmethod
    def const4(v: int, reg: int = 1) -> list[int]:
        return [0x12 | reg << 8 | (v & 0xF) << 12]

    def invoke(self, cls: str, name: str) -> list[int]:
        return [0x71 | 1 << 12, self.m(cls, name), 0]           # invoke-static {v0}

    def sget(self, cls: str, name: str) -> list[int]:
        return [0x62, self.f(cls, name)]

    def new(self, desc: str) -> list[int]:
        return [0x22, self.t(desc)]

    def cls(self, name: str, methods: dict[str, list[int]], interfaces=(), superclass="Ljava/lang/Object;"):
        self.t(name)
        self.t(superclass)
        for i in interfaces:
            self.t(i)
        self.classes.append({"name": name, "super": superclass, "ifaces": list(interfaces),
                             "methods": [(self.m(name, k), v) for k, v in methods.items()]})

    def build(self) -> bytes:
        n_s, n_t, n_f, n_m, n_c = (len(self.strings), len(self.types), len(self.fields), len(self.methods),
                                   len(self.classes))
        off = 0x70
        s_off = off; off += 4 * n_s
        t_off = off; off += 4 * n_t
        f_off = off; off += 8 * n_f
        m_off = off; off += 8 * n_m
        c_off = off; off += 32 * n_c
        data = bytearray()

        def put(b: bytes, align: int = 1) -> int:
            while (off + len(data)) % align:
                data.append(0)
            at = off + len(data)
            data.extend(b)
            return at

        str_at = [put(_uleb(len(x)) + x.encode() + b"\0") for x in self.strings]
        cdefs = []
        for c in self.classes:
            ifs = 0
            if c["ifaces"]:
                ifs = put(struct.pack("<I", len(c["ifaces"])) +
                          b"".join(struct.pack("<H", self.t(i)) for i in c["ifaces"]), 4)
            codes = []
            for _midx, insns in c["methods"]:
                codes.append(put(struct.pack("<HHHHII", 4, 1, 1, 0, 0, len(insns)) +
                                 struct.pack(f"<{len(insns)}H", *insns), 4))
            meths = sorted(zip((m for m, _ in c["methods"]), codes))
            body, prev = b"", 0
            for midx, code in meths:
                body += _uleb(midx - prev) + _uleb(0x1) + _uleb(code)
                prev = midx
            cdata = put(_uleb(0) + _uleb(0) + _uleb(0) + _uleb(len(meths)) + body)
            cdefs.append(struct.pack("<8I", self.t(c["name"]), 1, self.t(c["super"]), ifs, 0xFFFFFFFF, 0, cdata, 0))
        head = bytearray(b"dex\n035\x00" + b"\0" * (0x70 - 8))
        total = off + len(data)
        struct.pack_into("<II", head, 0x20, total, 0x70)
        struct.pack_into("<I", head, 0x28, 0x12345678)
        struct.pack_into("<12I", head, 0x38, n_s, s_off, n_t, t_off, 0, 0, n_f, f_off, n_m, m_off, n_c, c_off)
        tables = (b"".join(struct.pack("<I", a) for a in str_at) +
                  b"".join(struct.pack("<I", i) for i in self.types) +
                  b"".join(struct.pack("<HHI", c, 0, n) for c, n in self.fields) +
                  b"".join(struct.pack("<HHI", c, 0, n) for c, n in self.methods) + b"".join(cdefs))
        return bytes(head) + tables + bytes(data)


APP = "Lcom/example/bank/"
RET = [0x0E]


def _hits(d: Dex, exported=None) -> dict[str, list[dx.Hit]]:
    classes = dx.app_classes([d.build()], [APP])
    out: dict[str, list] = {}
    for h in dx.run_rules(classes, exported):
        out.setdefault(h.rule, []).append(h)
    return out


# ------------------------------------------------------------------------------ parser
def test_the_parser_reads_calls_strings_fields_and_literals():
    d = Dex()
    d.cls(APP + "Crypto;", {"enc": d.const_string("AES/GCM/NoPadding") + d.const4(1)
                            + d.invoke("Ljavax/crypto/Cipher;", "getInstance")
                            + d.sget("Lorg/x/Y;", "FLAG") + d.new("Ljava/util/Random;") + RET})
    [c] = dx.app_classes([d.build()], [APP])
    [m] = c.methods
    assert c.dotted == "com.example.bank.Crypto"
    assert m.strings == ["AES/GCM/NoPadding"]
    assert m.calls == [("Ljavax/crypto/Cipher;->getInstance", 1, "AES/GCM/NoPadding")]
    assert "Lorg/x/Y;->FLAG" in m.fields and "Ljava/util/Random;" in m.types


def test_inline_payloads_are_stepped_over():
    d = Dex()
    payload = [0x0300, 1, 3, 0, 0x4141, 0x0041]              # fill-array-data: 3 one-byte elements
    d.cls(APP + "P;", {"m": [0x28 | (len(payload) + 1) << 8] + payload    # goto over the payload
                       + d.const_string("DES") + d.invoke("Ljavax/crypto/Cipher;", "getInstance") + RET})
    assert [h.detail for h in _hits(d)["weak_cipher"]] == ['Cipher.getInstance("DES")']


def test_a_blob_that_is_not_dex_is_ignored():
    assert dx.app_classes([b"dex\n035\x00" + b"A" * 200, b"garbage"], [APP]) == []


def test_library_classes_are_not_the_apps_code():
    d = Dex()
    d.cls("Lokhttp3/Cache;", {"key": d.const_string("MD5") + d.invoke("Ljava/security/MessageDigest;",
                                                                      "getInstance") + RET})
    d.cls(APP + "Main;", {"onCreate": RET})
    assert [c.name for c in dx.app_classes([d.build()], [APP])] == [APP + "Main;"]
    # no class under the app's package (renamed code): everything outside the known libraries counts
    assert [c.name for c in dx.app_classes([d.build()], ["Lcom/other/"])] == [APP + "Main;"]


def test_components_of_other_namespaces_are_libraries():
    pre = dx.app_prefixes("org.example.player", [".MainActivity", "org.example.player.sync.SyncService",
                                                 "org.acra.sender.SenderService",
                                                 "androidx.media.session.MediaButtonReceiver"])
    assert pre == ["Lorg/example/player/", "Lorg/example/player/sync/"]


# ------------------------------------------------------------------------------ rules
def test_weak_cipher_uses_the_string_loaded_for_that_call():
    d = Dex()
    # "AES" belongs to the key spec; the cipher is CBC (not reported)
    d.cls(APP + "Ok;", {"enc": d.const_string("AES") + d.invoke("Ljavax/crypto/spec/SecretKeySpec;", "<init>")
                        + d.const_string("AES/CBC/PKCS5Padding") + d.invoke("Ljavax/crypto/Cipher;",
                                                                            "getInstance") + RET})
    d.cls(APP + "Bad;", {"enc": d.const_string("AES") + d.invoke("Ljavax/crypto/Cipher;", "getInstance") + RET,
                         "rc4": d.const_string("RC4") + d.invoke("Ljavax/crypto/Cipher;", "getInstance") + RET,
                         "ecb": d.const_string("AES/ECB/PKCS5Padding")
                         + d.invoke("Ljavax/crypto/Cipher;", "getInstance") + RET,
                         "md5": d.const_string("MD5") + d.invoke("Ljava/security/MessageDigest;",
                                                                 "getInstance") + RET})
    h = _hits(d)
    assert sorted(x.detail for x in h["weak_cipher"]) == [
        'Cipher.getInstance("AES") (ECB mode by default)', 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
        'Cipher.getInstance("RC4")']
    assert all("Ok" not in x.where for x in h["weak_cipher"])
    assert [x.detail for x in h["weak_hash"]] == ['MessageDigest.getInstance("MD5")']


def test_a_key_in_the_code_next_to_a_key_spec():
    d = Dex()
    d.cls(APP + "CryptoClass;", {"<init>": d.const_string("This is the super secret key 123") + RET,
                                 "dec": d.const_string("AES") + d.invoke("Ljavax/crypto/spec/SecretKeySpec;",
                                                                         "<init>") + RET})
    d.cls(APP + "Names;", {"m": d.const_string("PBKDF2WithHmacSHA1") + d.const_string("com.example.prefs")
                           + d.invoke("Ljavax/crypto/spec/SecretKeySpec;", "<init>") + RET})
    h = _hits(d)
    assert [x.where for x in h["hardcoded_key"]] == ["com.example.bank.CryptoClass"]
    assert "super" not in h["hardcoded_key"][0].detail          # never the whole key


def test_tls_bypasses():
    d = Dex()
    d.cls(APP + "TrustAll;", {"checkServerTrusted": RET, "checkClientTrusted": RET},
          interfaces=["Ljavax/net/ssl/X509TrustManager;"])
    d.cls(APP + "TrustSome;", {"checkServerTrusted": d.invoke("Lcom/example/bank/Pin;", "check") + RET},
          interfaces=["Ljavax/net/ssl/X509TrustManager;"])
    d.cls(APP + "AnyHost;", {"verify": d.const4(1, reg=0) + [0x0F]}, interfaces=["Ljavax/net/ssl/HostnameVerifier;"])
    d.cls(APP + "Legacy;", {"setup": d.sget("Lorg/apache/http/conn/ssl/SSLSocketFactory;",
                                            "ALLOW_ALL_HOSTNAME_VERIFIER") + RET})
    d.cls(APP + "Web$1;", {"onReceivedSslError": d.invoke("Landroid/webkit/SslErrorHandler;", "proceed") + RET})
    h = _hits(d)
    assert [x.where for x in h["trust_all"]] == ["com.example.bank.TrustAll.checkServerTrusted"]
    assert sorted(x.where for x in h["allow_all_hostnames"]) == ["com.example.bank.AnyHost.verify",
                                                                  "com.example.bank.Legacy.setup"]
    assert [x.where for x in h["webview_ssl_proceed"]] == ["com.example.bank.Web$1.onReceivedSslError"]


def test_webview_settings_read_the_boolean_passed():
    d = Dex()
    d.cls(APP + "Web;", {"on": d.const4(1) + d.invoke("Landroid/webkit/WebSettings;",
                                                      "setAllowUniversalAccessFromFileURLs")
                         + d.const4(1) + d.invoke("Landroid/webkit/WebView;", "setWebContentsDebuggingEnabled")
                         + d.invoke("Landroid/webkit/WebView;", "addJavascriptInterface") + RET,
                         "off": d.const4(0) + d.invoke("Landroid/webkit/WebSettings;",
                                                       "setAllowFileAccessFromFileURLs") + RET})
    h = _hits(d)
    assert [x.detail for x in h["webview_file_access"]] == ["setAllowUniversalAccessFromFileURLs(true)"]
    assert "webview_debug" in h and "webview_js_bridge" in h


def test_storage_and_logging():
    d = Dex()
    d.cls(APP + "Login;", {
        "save": d.const_string("superSecurePassword") + d.invoke("Landroid/content/SharedPreferences$Editor;",
                                                                 "putString") + RET,
        "post": d.const_string("password=") + d.invoke("Landroid/util/Log;", "d") + RET,
        "toast": d.const_string("Change Password Successful") + d.invoke("Landroid/util/Log;", "d") + RET,
        "share": d.const4(1) + d.invoke("Landroid/content/Context;", "getSharedPreferences") + RET,
        "private": d.const4(0) + d.invoke("Landroid/content/Context;", "getSharedPreferences") + RET,
        "sd": d.invoke("Landroid/os/Environment;", "getExternalStorageDirectory") + RET,
        "sql": d.const_string("SELECT * FROM users WHERE name='") + d.invoke("Ljava/lang/StringBuilder;", "append")
        + d.invoke("Landroid/database/sqlite/SQLiteDatabase;", "rawQuery") + RET,
    })
    h = _hits(d)
    assert [x.where.rsplit(".", 1)[1] for x in h["sensitive_log"]] == ["post"]     # not the UI sentence
    assert [x.where.rsplit(".", 1)[1] for x in h["prefs_secret"]] == ["save"]
    assert [x.detail for x in h["world_readable"]] == ["getSharedPreferences(…, MODE_WORLD_READABLE)"]
    assert "external_storage" in h and "sql_concat" in h


def test_intent_rules_apply_to_components_other_apps_can_start():
    d = Dex()
    rce = d.invoke("Landroid/content/Intent;", "getStringExtra") + d.invoke("Ljava/lang/Runtime;", "exec") + RET
    web = d.invoke("Landroid/net/Uri;", "getQueryParameter") + d.invoke("Landroid/webkit/WebView;", "loadUrl") + RET
    d.cls(APP + "RceActivity;", {"onCreate": rce})
    d.cls(APP + "Captcha;", {"onCreate": web})
    d.cls(APP + "Deep$1;", {"run": web})
    h = _hits(d, exported={"com.example.bank.RceActivity", "com.example.bank.Deep"})
    assert [x.where for x in h["intent_exec"]] == ["com.example.bank.RceActivity.onCreate"]
    assert [x.where for x in h["intent_webview"]] == ["com.example.bank.Deep$1.run"]   # inner class counts
    assert len(_hits(d)["intent_webview"]) == 2                 # no manifest: every component


def test_http_urls_in_code_but_not_https_upgrades():
    d = Dex()
    d.cls(APP + "Api;", {"<init>": d.const_string("http://") + RET,
                         "upgrade": d.const_string("http://") + d.invoke("Ljava/lang/String;", "startsWith") + RET,
                         "url": d.const_string("http://api.bank.example/v1") + RET})
    urls = dx.app_urls(dx.app_classes([d.build()], [APP]))
    assert "http://api.bank.example/v1" in urls
    assert [u for u in urls if "built at run time" in u] == [
        "http://… (built at run time in com.example.bank.Api.<init>)"]


# ------------------------------------------------------------------------------ manifest and URLs
def _asset():
    return Asset(type=AssetType.MOBILE, identifier="app.apk")


def _comp(kind, name, *, exported=None, actions=(), categories=(), **attrs):
    a = {"name": name, **attrs}
    if exported is not None:
        a["exported"] = exported
    ev = [("start", kind, a)]
    if actions or categories:
        ev.append(("start", "intent-filter", {}))
        ev += [x for act in actions for x in (("start", "action", {"name": act}), ("end", "action", {}))]
        ev += [x for cat in categories for x in (("start", "category", {"name": cat}), ("end", "category", {}))]
        ev.append(("end", "intent-filter", {}))
    return ev + [("end", kind, {})]


def _manifest(target, *comps, app=None, min_sdk=None):
    sdk = {"targetSdkVersion": str(target)}
    if min_sdk is not None:
        sdk["minSdkVersion"] = str(min_sdk)
    return ([("start", "manifest", {"package": "com.example.bank"}), ("start", "uses-sdk", sdk),
             ("end", "uses-sdk", {}), ("start", "application", app or {"allowBackup": "false"})]
            + [e for c in comps for e in c] + [("end", "application", {}), ("end", "manifest", {})])


def test_exports_by_intent_filter_launcher_and_public_actions():
    ev = _manifest(30,
                   _comp("activity", ".Main", actions=["android.intent.action.MAIN"],
                         categories=["android.intent.category.LAUNCHER"]),
                   _comp("activity", ".Pay", actions=["com.example.bank.PAY"]),
                   _comp("activity", ".Share", actions=["android.intent.action.SEND"]),
                   _comp("receiver", ".Boot", exported="true", actions=["android.intent.action.BOOT_COMPLETED"]),
                   _comp("provider", ".Data", exported="true", readPermission="com.example.READ"),
                   _comp("service", ".Quiet"))
    fs = {f.title: f for f in _apk_manifest_findings(_asset(), ev)}
    assert "Exported activity without permission guard: .Pay (exported by its intent filter)" in fs
    assert fs["Exported activity without permission guard: .Pay (exported by its intent filter)"].severity \
        == Severity.MEDIUM
    assert fs["Exported activity without permission guard: .Share (exported by its intent filter)"].severity \
        == Severity.LOW
    assert fs["Exported receiver without permission guard: .Boot"].severity == Severity.LOW
    assert not any(".Main" in t or ".Data" in t or ".Quiet" in t for t in fs)
    # Android 12+ requires an explicit android:exported: an intent filter alone doesn't export
    assert not any("Pay" in f.title for f in _apk_manifest_findings(_asset(), _manifest(
        31, _comp("activity", ".Pay", actions=["com.example.bank.PAY"]))))


def test_platform_defaults_by_target_and_min_sdk():
    old = {f.title for f in _apk_manifest_findings(_asset(), _manifest(22, app={"label": "Bank"}, min_sdk=15))}
    new = _apk_manifest_findings(_asset(), _manifest(33, app={"label": "Bank"}, min_sdk=26))
    assert "No network security config (cleartext not explicitly denied)" in old
    assert any("minSdkVersion 15" in t for t in old)
    titles = {f.title for f in new}
    assert "No network security config (cleartext not explicitly denied)" not in titles   # API 28+ default
    assert not any("minSdkVersion" in t for t in titles)
    [backup] = [f for f in new if "backup" in f.title]
    assert backup.severity == Severity.LOW                      # adb backup leaves app data out from API 31


def test_namespaces_and_licence_files_are_not_endpoints():
    blob = (b"http://schemas.android.com/apk/res/android http://www.w3.org/2000/svg "
            b"http://javax.xml.XMLConstants/property/accessExternalDTD http://fsf.org/ http://api.bank.example/x")
    assert _cleartext_urls(blob) == {"http://api.bank.example/x"}
    assert _url_source("resources.arsc") and _url_source("assets/config.json") and _url_source("res/xml/net.xml")
    assert not any(_url_source(n) for n in ("assets/fonts/Roboto.ttf", "assets/gpl_3.html", "assets/LICENSE.txt",
                                            "res/drawable/a.png"))


def test_an_apk_with_real_bytecode_end_to_end(tmp_path):
    from tests.test_mobile_native import _axml
    d = Dex()
    d.cls(APP + "MainActivity;", {"onCreate": d.const_string("password=") + d.invoke("Landroid/util/Log;", "d")
                                  + d.const_string("http://api.bank.example/login") + RET})
    d.cls("Lokhttp3/internal/Util;", {"x": d.const_string("http://library.example/") + RET})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", _axml([
            ("start", "manifest", [("package", "str", "com.example.bank")]),
            ("start", "uses-sdk", [("minSdkVersion", "str", "26"), ("targetSdkVersion", "str", "34")]),
            ("end", "uses-sdk", []),
            ("start", "application", [("allowBackup", "bool", False)]),
            ("start", "activity", [("name", "str", ".MainActivity"), ("exported", "bool", False)]),
            ("end", "activity", []),
            ("end", "application", []), ("end", "manifest", [])]))
        z.writestr("classes.dex", d.build())
        z.writestr("assets/fonts/x.ttf", b"http://fonts.example/vendor")
    p = tmp_path / "bank.apk"
    p.write_bytes(buf.getvalue())
    fs = analyze_apk(Asset(type=AssetType.MOBILE, identifier=str(p)), str(p))
    by = {f.title.split(" (")[0]: f for f in fs}
    log = by["Credentials or tokens may be written to the system log"]
    assert log.location == "com.example.bank.MainActivity.onCreate" and log.evidence[0].type == "code"
    clear = by["Cleartext"] if "Cleartext" in by else next(f for f in fs if f.title.startswith("Cleartext"))
    assert clear.evidence[0].description == "http://api.bank.example/login"   # not the library's, not the font's


@pytest.mark.parametrize("name", ["classes.dex", "classes2.dex"])
def test_a_damaged_dex_never_stops_the_analysis(tmp_path, name):
    buf = io.BytesIO()
    head = bytearray(b"dex\n035\x00" + b"\0" * 0x68)
    struct.pack_into("<II", head, 0x24, 0x70, 0x12345678)
    struct.pack_into("<12I", head, 0x38, *([0xFFFF, 0x70] * 6))          # tables past the end
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, bytes(head) + b"AKIAZ7Q4M2XK5R3T6W2P http://api.bank.example/v1")
    p = tmp_path / "x.apk"
    p.write_bytes(buf.getvalue())
    titles = [f.title for f in analyze_apk(Asset(type=AssetType.MOBILE, identifier=str(p)), str(p))]
    assert any("Hardcoded secret" in t for t in titles)          # raw string scan still runs
    assert any(t.startswith("Cleartext") for t in titles)


def test_static_iv_from_constant_string():
    # IvParameterSpec("1234567890123456".getBytes()) — classic fixed IV
    d = Dex()
    d.cls(APP + "Enc;", {"enc": d.const_string("1234567890123456")
                         + d.invoke("Ljava/lang/String;", "getBytes")
                         + d.invoke("Ljavax/crypto/spec/IvParameterSpec;", "<init>") + RET})
    hits = _hits(d)
    assert "static_iv" in hits
    assert hits["static_iv"][0].detail.startswith("IvParameterSpec")


def test_iv_from_ciphertext_bytes_not_flagged():
    # IV sliced out of the ciphertext (random IV stored with the message) is correct usage
    d = Dex()
    d.cls(APP + "Dec;", {"dec": d.invoke("Ljava/util/Arrays;", "copyOfRange")
                         + d.invoke("Ljavax/crypto/spec/IvParameterSpec;", "<init>") + RET})
    assert "static_iv" not in _hits(d)


def test_iv_getbytes_on_short_label_not_flagged():
    # a non-block-length literal going through getBytes is not an IV — stay precise
    d = Dex()
    d.cls(APP + "E2;", {"m": d.const_string("hello")
                        + d.invoke("Ljava/lang/String;", "getBytes")
                        + d.invoke("Ljavax/crypto/spec/IvParameterSpec;", "<init>") + RET})
    assert "static_iv" not in _hits(d)
