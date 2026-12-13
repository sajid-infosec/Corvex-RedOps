"""Burp Suite XML importer."""
import base64
from pentestiq.api.burp_ingest import build_burp_metadata


def _item(host, method, path, auth=None, proto="https"):
    req = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
    if auth:
        req += f"Authorization: {auth}\r\n"
    req += "\r\n"
    b64 = base64.b64encode(req.encode()).decode()
    return (f"<item><host>{host}</host><protocol>{proto}</protocol>"
            f"<method>{method}</method><path><![CDATA[{path}]]></path>"
            f'<request base64="true">{b64}</request></item>')


def _write(tmp_path, items):
    p = tmp_path / "burp.xml"
    p.write_text("<?xml version='1.0'?><items>" + "".join(items) + "</items>", encoding="utf-8")
    return str(p)


def test_burp_extracts_endpoints_params_tokens(tmp_path):
    items = [
        _item("app.target.com", "GET", "/api/user/42?tab=profile",
              auth="Bearer tokAAA"),
        _item("app.target.com", "GET", "/api/user/99", auth="Bearer tokBBB"),
        _item("app.target.com", "GET", "/search?q=x&page=2"),
        _item("www.google-analytics.com", "POST", "/collect"),   # noise, filtered
    ]
    base, meta = build_burp_metadata(_write(tmp_path, items),
                                     scope_hosts=["target.com"], allow_active=True)
    assert base == "https://app.target.com"
    assert "/api/user/{id}" in meta["idor_endpoints"]
    assert meta["allow_active"] is True
    # two distinct bearer tokens -> two identities
    assert len(meta["identities"]) == 2
    assert meta["jwt"] == "tokAAA"
    # analytics host excluded
    assert all("google" not in u for u in meta["discovered_urls"])
    # query params captured
    assert any("q" in v for v in meta["params"].values())


def test_burp_auto_scope_picks_busiest_non_noise_host(tmp_path):
    items = [_item("mixpanel.com", "POST", "/track") for _ in range(3)]
    items += [_item("app.real.com", "GET", f"/p/{i}") for i in range(5)]
    base, meta = build_burp_metadata(_write(tmp_path, items))
    assert "real.com" in base


def _item_port(host, port, path, proto="http"):
    req = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
    b64 = base64.b64encode(req.encode()).decode()
    return (f"<item><host>{host}</host><port>{port}</port><protocol>{proto}</protocol>"
            f"<method>GET</method><path><![CDATA[{path}]]></path>"
            f'<request base64="true">{b64}</request></item>')


def test_xml_keeps_a_non_default_port(tmp_path):
    """Live console run: a Juice Shop history on :3000 became http://ptiq-juice-shop (port 80)."""
    items = [_item_port("ptiq-juice-shop", 3000, "/rest/products/search?q=a"),
             _item_port("ptiq-juice-shop", 3000, "/api/Users/1")]
    base, meta = build_burp_metadata(_write(tmp_path, items))
    assert base == "http://ptiq-juice-shop:3000"
    assert "http://ptiq-juice-shop:3000/api/Users/1" in meta["discovered_urls"]


def test_default_ports_are_left_out(tmp_path):
    items = [_item_port("app.target.com", 443, "/a", proto="https"), _item_port("app.target.com", 80, "/b")]
    base, meta = build_burp_metadata(_write(tmp_path, items))
    assert base == "https://app.target.com"
    assert "http://app.target.com/b" in meta["discovered_urls"]


def test_har_keeps_a_non_default_port(tmp_path):
    import json
    har = {"log": {"entries": [{"request": {"method": "GET", "url": "http://ptiq-juice-shop:3000/rest/basket/1",
                                            "headers": []}}]}}
    p = tmp_path / "h.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    base, meta = build_burp_metadata(str(p))
    assert base == "http://ptiq-juice-shop:3000"
