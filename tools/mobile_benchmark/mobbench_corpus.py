"""Labelled APK/IPA corpus for mobile-engine benchmarking.

Builds real crafted archives (no MobSF, no external tools) exercising every
detection class plus clean control apps that must produce no findings. The APK
manifest is encoded as genuine binary AXML with the same minimal encoder the
engine's own tests use, so analyze_apk parses it exactly as it would a real app.

`build(tmp_dir)` writes vuln.apk / clean.apk / vuln.ipa / clean.ipa and returns
{"apps": {path: {"kind": "vuln"|"clean", "expected": [classes]}}, "clean_apps": [...]}.
"""
from __future__ import annotations

import os
import plistlib
import struct
import zipfile


# --------------------------------------------------------------- AXML encoder
def _axml(elements):
    """Minimal binary-AndroidManifest encoder (UTF-16 string pool, named attrs).
    elements: list of ('start'|'end', name, [(attr, 'bool'|'str', value)])."""
    pool = []

    def sidx(s):
        if s not in pool:
            pool.append(s)
        return pool.index(s)

    for kind, name, attrs in elements:
        sidx(name)
        for a, t, d in attrs:
            sidx(a)
            if t == "str":
                sidx(str(d))
    offsets = b""; strdata = b""
    for s in pool:
        offsets += struct.pack("<I", len(strdata))
        b = s.encode("utf-16-le")
        strdata += struct.pack("<H", len(s)) + b + b"\x00\x00"
    while len(strdata) % 4:
        strdata += b"\x00"
    sp_header = 28
    strings_start = sp_header + len(offsets)
    sp_size = strings_start + len(strdata)
    sp = struct.pack("<HHIIIIII", 0x0001, sp_header, sp_size, len(pool), 0, 0,
                     strings_start, 0) + offsets + strdata
    body = b""
    for kind, name, attrs in elements:
        if kind == "start":
            attr_blob = b""
            for a, t, d in attrs:
                if t == "bool":
                    dtype, dval, raw = 0x12, (0xFFFFFFFF if d else 0), 0xFFFFFFFF
                else:
                    dtype, dval, raw = 0x03, sidx(str(d)), sidx(str(d))
                attr_blob += struct.pack("<IIIHBBI", 0xFFFFFFFF, sidx(a), raw, 8, 0, dtype, dval)
            hsize = 16
            chunk = struct.pack("<HHI", 0x0102, hsize, hsize + 20 + len(attr_blob))
            chunk += struct.pack("<II", 0, 0xFFFFFFFF)
            chunk += struct.pack("<II", 0xFFFFFFFF, sidx(name))
            chunk += struct.pack("<HHHHHH", 20, 20, len(attrs), 0, 0, 0)
            chunk += attr_blob
            body += chunk
        else:
            chunk = struct.pack("<HHI", 0x0103, 16, 16 + 8)
            chunk += struct.pack("<II", 0, 0xFFFFFFFF)
            chunk += struct.pack("<II", 0xFFFFFFFF, sidx(name))
            body += chunk
    total = 8 + len(sp) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + sp + body


# a secret the engine's secret scanner reliably flags, and benign noise that it must not
# a made-up key in the real format (the documentation example is suppressed on purpose)
_AWS_KEY = ("AKIA" + "Z7QXJ3M4N5P6R2TX").encode()
_CLEARTEXT = b"http://api.insecure.example/v1/login"


def _vuln_apk(path):
    manifest = _axml([
        ("start", "manifest", []),
        ("start", "uses-sdk", [("minSdkVersion", "str", "21")]),            # NEW: low minSdk
        ("start", "uses-permission", [("name", "str", "android.permission.READ_SMS")]),  # NEW: dangerous
        ("start", "uses-permission", [("name", "str", "android.permission.INTERNET")]),  # benign
        ("start", "permission", [("name", "str", "com.app.CUSTOM"),
                                 ("protectionLevel", "str", "normal")]),     # NEW: weak custom perm
        ("start", "application", [("debuggable", "bool", True),
                                  ("usesCleartextTraffic", "bool", True)]),
        ("start", "activity", [("exported", "bool", True), ("name", "str", ".MainActivity")]),
        ("end", "activity", []),
        ("start", "activity", [("exported", "bool", True), ("name", "str", ".GuardedActivity"),
                               ("permission", "str", "com.app.CUSTOM")]),    # NEW: guarded by weak perm
        ("end", "activity", []),
        ("start", "provider", [("exported", "bool", True), ("grantUriPermissions", "bool", True),
                               ("name", "str", ".FileProvider")]),           # NEW: grantUriPermissions
        ("end", "provider", []),
        ("end", "application", []),
        ("end", "manifest", []),
    ])
    # WebView calls are read from real bytecode by the DEX scanner (tests/test_mobile_dex.py), so the
    # strings here are only the key and the endpoint
    dex = (b"\x64\x65\x78\x0a" + b"class Lcom/app/Main; " + _AWS_KEY + b" " + _CLEARTEXT + b"\x00" * 64)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", dex)
        z.writestr("META-INF/CERT.RSA", b"....Android Debug....CN=Android Debug,O=Android....")
    return ["apk-debuggable", "apk-backup", "apk-cleartext-flag", "apk-exported",
            "apk-secret", "apk-cleartext-url", "apk-debug-cert",
            "apk-min-sdk", "apk-dangerous-perm", "apk-weak-perm-export",
            "apk-provider-granturi"]


def _clean_apk(path):
    manifest = _axml([
        ("start", "manifest", []),
        ("start", "uses-sdk", [("minSdkVersion", "str", "34")]),
        ("start", "uses-permission", [("name", "str", "android.permission.INTERNET")]),
        ("start", "application", [("debuggable", "bool", False),
                                  ("allowBackup", "bool", False),
                                  ("usesCleartextTraffic", "bool", False),
                                  ("networkSecurityConfig", "str", "@xml/nsc")]),
        ("start", "activity", [("exported", "bool", False), ("name", "str", ".MainActivity")]),
        ("end", "activity", []),
        ("start", "provider", [("exported", "bool", False), ("grantUriPermissions", "bool", False),
                               ("name", "str", ".FileProvider")]),
        ("end", "provider", []),
        ("end", "application", []),
        ("end", "manifest", []),
    ])
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", b"\x64\x65\x78\x0a clean release build no secrets here \x00" * 8)
        z.writestr("META-INF/CERT.RSA", b"....CN=Acme Release,O=Acme Corp....production key....")
    return []


def _vuln_ipa(path):
    info = {
        "CFBundleIdentifier": "com.app.vuln",
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSAllowsArbitraryLoadsInWebContent": True,                       # NEW
            "NSExceptionDomains": {
                "insecure.example": {
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSExceptionMinimumTLSVersion": "TLSv1.0",                # NEW: weak TLS
                    "NSExceptionRequiresForwardSecrecy": False,              # NEW: no FS
                },
            },
        },
        "UIFileSharingEnabled": True,
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["myapp", "fbauth"]}],
    }
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/App.app/Info.plist", plistlib.dumps(info))
        # a Mach-O whose code references the UIWebView class (the symbol, not just the word)
        z.writestr("Payload/App.app/App", b"\xcf\xfa\xed\xfe" + b"\x00" * 28 + b"_OBJC_CLASS_$_UIWebView\x00"
                   + _AWS_KEY + b"..." + _CLEARTEXT)
        z.writestr("embedded.mobileprovision",
                   b"<plist>...<key>get-task-allow</key>\n<true/>...ProvisionedDevices...</plist>")
    return ["ios-ats-disabled", "ios-ats-exception", "ios-filesharing", "ios-url-scheme",
            "ios-debuggable", "ios-dev-profile", "ios-secret", "ios-cleartext-url",
            "ios-ats-webcontent", "ios-ats-weak-tls", "ios-ats-no-fs", "ios-uiwebview"]


def _clean_ipa(path):
    info = {
        "CFBundleIdentifier": "com.app.clean",
        "NSAppTransportSecurity": {
            "NSExceptionDomains": {
                "api.example.com": {
                    "NSExceptionMinimumTLSVersion": "TLSv1.3",
                    "NSExceptionRequiresForwardSecrecy": True,
                },
            },
        },
    }
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/App.app/Info.plist", plistlib.dumps(info))
        z.writestr("Payload/App.app/App", b"binary...UIWebView is deprecated, WKWebView...clean build no secrets...")
        z.writestr("embedded.mobileprovision", b"<plist>...distribution profile, no task-allow...</plist>")
    return []


def build(tmp_dir: str) -> dict:
    apps = {}
    for fn, builder, kind in [
        ("vuln.apk", _vuln_apk, "vuln"), ("clean.apk", _clean_apk, "clean"),
        ("vuln.ipa", _vuln_ipa, "vuln"), ("clean.ipa", _clean_ipa, "clean"),
    ]:
        p = os.path.join(tmp_dir, fn)
        expected = builder(p)
        apps[p] = {"kind": kind, "expected": expected}
    return {"apps": apps}


if __name__ == "__main__":
    import tempfile, json
    d = tempfile.mkdtemp()
    r = build(d)
    for p, meta in r["apps"].items():
        print(os.path.basename(p), meta["kind"], "->", len(meta["expected"]), "expected classes")
        for c in meta["expected"]:
            print("    ", c)
