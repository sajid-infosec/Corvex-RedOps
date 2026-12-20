"""Mobile engine benchmark — score analyze_mobile against the labelled corpus.

Runs the real native analyzer over the crafted vuln/clean APK and IPA and reports
coverage (recall over the labelled detection classes) and false positives (any
finding produced for a clean control app). No MobSF, no external tools, no network.
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mobbench_corpus
from pentestiq.integrations.mobile_native import analyze_mobile
from pentestiq.models import Asset, AssetType

# platform -> [(title regex, class)]  (first match wins)
_CLASS = {
    "apk": [
        (r"debuggable \(android:debuggable", "apk-debuggable"),
        (r"backup-enabled", "apk-backup"),
        (r"Cleartext traffic explicitly allowed", "apk-cleartext-flag"),
        (r"No network security config", "apk-no-nsc"),
        (r"Exported (activity|service|receiver|provider) without permission", "apk-exported"),
        (r"Hardcoded secret", "apk-secret"),
        (r"Cleartext \(HTTP\) endpoints", "apk-cleartext-url"),
        (r"debug certificate", "apk-debug-cert"),
        (r"minSdkVersion|minimum supported Android|runs on unpatched", "apk-min-sdk"),
        (r"dangerous permission|sensitive permission", "apk-dangerous-perm"),
        (r"permission any app can get", "apk-weak-perm-export"),
        (r"can grant URI access", "apk-provider-granturi"),
            ],
    "ios": [
        (r"App Transport Security disabled", "ios-ats-disabled"),
        (r"insecure-HTTP exceptions", "ios-ats-exception"),
        (r"ATS disabled for web content", "ios-ats-webcontent"),
        (r"allows TLS 1\.0/1\.1", "ios-ats-weak-tls"),
        (r"forward secrecy", "ios-ats-no-fs"),
        (r"file sharing enabled", "ios-filesharing"),
        (r"Custom URL scheme", "ios-url-scheme"),
        (r"iOS app is debuggable", "ios-debuggable"),
        (r"development \(ad-hoc\)", "ios-dev-profile"),
        (r"deprecated UIWebView", "ios-uiwebview"),
        (r"Hardcoded secret", "ios-secret"),
        (r"Cleartext \(HTTP\) endpoints", "ios-cleartext-url"),
    ],
}


def classify(title, platform):
    for rx, cls in _CLASS[platform]:
        if re.search(rx, title, re.I):
            return cls
    return None


def run():
    tmp = tempfile.mkdtemp()
    corpus = mobbench_corpus.build(tmp)
    all_expected, covered = set(), set()
    fps = []
    for path, meta in corpus["apps"].items():
        platform = "ios" if path.endswith(".ipa") else "apk"
        asset = Asset(type=AssetType.MOBILE, identifier=path)
        findings = list(analyze_mobile(asset, path))
        classes = {classify(f.title, platform) for f in findings}
        classes.discard(None)
        if meta["kind"] == "vuln":
            all_expected |= set(meta["expected"])
            covered |= (classes & set(meta["expected"]))
        else:  # clean control — any finding is a false positive
            for f in findings:
                fps.append({"app": Path(path).name, "title": f.title})

    missed = sorted(all_expected - covered)
    n = len(all_expected)
    return {
        "coverage": {"expected_classes": n, "covered": len(covered), "missed": missed},
        "recall": round(len(covered) / n, 4) if n else 0.0,
        "fp_count": len(fps),
        "false_positives": fps,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=1))
