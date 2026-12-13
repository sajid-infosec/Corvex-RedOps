"""Janus (CVE-2017-13156): an APK signed only with the v1 scheme can be modified without breaking its
signature on Android 5.0-8.0. The mobile-analysis service reported it for InsecureBankv2 in the live
console run; the native engine had no such check."""
from __future__ import annotations

import io
import zipfile

from pentestiq.integrations.mobile_native import _apk_signing_block, analyze_apk
from pentestiq.models import Asset, AssetType


def _zip(v1: bool = True) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("classes.dex", b"dex\n035\x00")
        if v1:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
            z.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\n")
            z.writestr("META-INF/CERT.RSA", b"\x30\x82release-cert")
    return buf.getvalue()


def _with_signing_block(data: bytes) -> bytes:
    """Insert an APK Signing Block (as apksigner writes it) before the central directory."""
    eocd = data.rfind(b"PK\x05\x06")
    cd = int.from_bytes(data[eocd + 16:eocd + 20], "little")
    pair = (8 + 4).to_bytes(8, "little") + (0x7109871A).to_bytes(4, "little") + b"\x00" * 8   # v2 id + value
    size = len(pair) + 8 + 16
    block = size.to_bytes(8, "little") + pair + size.to_bytes(8, "little") + b"APK Sig Block 42"
    out = data[:cd] + block + data[cd:]
    e = out.rfind(b"PK\x05\x06")
    return out[:e + 16] + (cd + len(block)).to_bytes(4, "little") + out[e + 20:]


def _janus(tmp_path, data) -> list[str]:
    p = tmp_path / "app.apk"
    p.write_bytes(data)
    return [f.title for f in analyze_apk(Asset(type=AssetType.MOBILE, identifier=str(p)), str(p)) if "Janus" in f.title]


def test_v1_only_signature_is_reported(tmp_path):
    assert _janus(tmp_path, _zip()) == ["APK signed only with the v1 scheme (Janus, CVE-2017-13156)"]


def test_v2_signing_block_is_not_reported(tmp_path):
    data = _with_signing_block(_zip())
    p = tmp_path / "signed.apk"
    p.write_bytes(data)
    assert _apk_signing_block(str(p)) is True and zipfile.ZipFile(p).testzip() is None
    assert _janus(tmp_path, data) == []


def test_unsigned_apk_is_not_a_janus_case(tmp_path):
    assert _janus(tmp_path, _zip(v1=False)) == []


def test_unreadable_layout_says_nothing(tmp_path):
    p = tmp_path / "x.apk"
    p.write_bytes(b"not a zip at all")
    assert _apk_signing_block(str(p)) is None
