"""Export a DeepScanReport as JSON or a self-contained HTML report."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

_SEV_COLORS = {
    "critical": "#b91c1c", "high": "#ea580c", "medium": "#d97706",
    "low": "#0ea5e9", "info": "#64748b",
}


def to_json(report, indent: int = 2) -> str:
    data = report.to_dict() if hasattr(report, "to_dict") else report
    return json.dumps(data, indent=indent, default=str)


def _badge(sev: str) -> str:
    c = _SEV_COLORS.get(sev, "#64748b")
    return (f'<span style="background:{c};color:#fff;padding:2px 8px;'
            f'border-radius:4px;font-size:11px;font-weight:600;'
            f'text-transform:uppercase">{html.escape(sev)}</span>')


def to_html(report) -> str:
    d = report.to_dict() if hasattr(report, "to_dict") else report
    gen = datetime.fromtimestamp(d["generated_at"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sc = d["severity_counts"]
    srf = d["attack_surface"]

    def esc(x):
        return html.escape(str(x))

    counts_row = " ".join(
        f'<span class="pill">{_badge(s)} {sc.get(s, 0)}</span>'
        for s in ("critical", "high", "medium", "low", "info"))

    find_rows = "".join(
        f"<tr><td>{_badge(f['severity'])}</td><td><b>{esc(f['title'])}</b>"
        f"<div class='muted'>{esc(f['category'])} · {esc(f['confidence'])}"
        f"{' · ' + esc(f.get('cwe')) if f.get('cwe') else ''}"
        f"{' · seen ' + esc((f.get('extra') or {}).get('count')) + '×' if (f.get('extra') or {}).get('count', 0) > 1 else ''}"
        f"</div></td>"
        f"<td class='mono'>{esc(f['location'])}</td>"
        f"<td>{esc(f['evidence'])}</td></tr>"
        for f in d["findings"]) or "<tr><td colspan=4 class='muted'>No findings.</td></tr>"

    secret_rows = "".join(
        f"<tr><td class='mono'>{esc(s['kind'])}</td><td>{esc(s['name'])}</td>"
        f"<td class='mono'>{esc(s['masked_value'])}</td>"
        f"<td class='mono'>{esc(s['where'])}</td>"
        f"<td class='mono'>{esc(s['location'])}</td></tr>"
        for s in d["secrets"]) or "<tr><td colspan=5 class='muted'>No secrets detected.</td></tr>"

    auth = d["auth"]
    scheme_rows = "".join(
        f"<tr><td class='mono'>{esc(h)}</td><td>{esc(', '.join(v))}</td></tr>"
        for h, v in auth.get("schemes", {}).items()) or \
        "<tr><td colspan=2 class='muted'>None detected.</td></tr>"
    session_rows = "".join(
        f"<tr><td class='mono'>{esc(s['credential'])}</td>"
        f"<td>{esc(', '.join(s['hosts']))}</td><td>{esc(s['requests'])}</td></tr>"
        for s in auth.get("sessions", [])) or \
        "<tr><td colspan=3 class='muted'>No sessions reconstructed.</td></tr>"

    sm_blocks = []
    for host, info in d["sitemap"].items():
        rows = "".join(
            f"<tr><td class='mono'>{esc(e['path'])}</td>"
            f"<td>{esc(', '.join(e['methods'].keys()))}</td>"
            f"<td class='mono'>{esc(', '.join(str(s) for s in sum(e['methods'].values(), [])))}</td></tr>"
            for e in info["endpoints"])
        sm_blocks.append(
            f"<h3>{esc(host)} <span class='muted'>({info['count']} endpoints)</span></h3>"
            f"<table><tr><th>Path</th><th>Methods</th><th>Status</th></tr>{rows}</table>")
    sitemap_html = "".join(sm_blocks) or "<p class='muted'>No endpoints.</p>"

    refl = d["reflected_parameters"]
    refl_html = ("<ul>" + "".join(
        f"<li class='mono'>{esc(r['name'])} → reflected at {esc(', '.join(r['reflected']))}</li>"
        for r in refl) + "</ul>") if refl else "<p class='muted'>None.</p>"

    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(d['engine'])} Report</title>
<style>
 :root{{--bg:#0b1220;--card:#121a2b;--fg:#e2e8f0;--muted:#94a3b8;--accent:#38b7f2;--line:#243049}}
 *{{box-sizing:border-box}}
 body{{margin:0;font-family:ui-sans-serif,system-ui,Segoe UI,Roboto,Arial;background:var(--bg);color:var(--fg)}}
 .wrap{{max-width:1100px;margin:0 auto;padding:28px}}
 h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;border-bottom:1px solid var(--line);padding-bottom:6px;margin-top:34px}}
 h3{{font-size:14px;margin:18px 0 6px}}
 .muted{{color:var(--muted);font-size:12px}}
 .mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}}
 .cards{{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}}
 .card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;min-width:120px}}
 .card .n{{font-size:24px;font-weight:700;color:var(--accent)}}
 .pill{{margin-right:10px;white-space:nowrap}}
 table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden;margin:8px 0;font-size:13px}}
 th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
 th{{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase}}
 tr:last-child td{{border-bottom:none}}
 .hdr{{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid var(--accent);padding-bottom:10px}}
</style></head><body><div class="wrap">
<div class="hdr"><div><h1>{esc(d['engine'])}</h1>
<div class="muted">v{esc(d['engine_version'])} · generated {esc(gen)}</div></div>
<div class="muted">scope: {esc(', '.join(d['scope_hosts']) or '—')}</div></div>

<div class="cards">
 <div class="card"><div class="n">{srf.get('hosts',0)}</div><div class="muted">Hosts</div></div>
 <div class="card"><div class="n">{srf.get('endpoints',0)}</div><div class="muted">Endpoints</div></div>
 <div class="card"><div class="n">{srf.get('parameters',0)}</div><div class="muted">Parameters</div></div>
 <div class="card"><div class="n">{len(d['secrets'])}</div><div class="muted">Credentials seen</div></div>
 <div class="card"><div class="n">{d['flow_count']}</div><div class="muted">Flows</div></div>
</div>
<div style="margin:10px 0 0">{counts_row}</div>

<h2>Findings</h2>
<table><tr><th>Sev</th><th>Issue</th><th>Location</th><th>Evidence</th></tr>{find_rows}</table>

<h2>Credential inventory <span class="muted">(values masked; findings above cover the risky placements)</span></h2>
<table><tr><th>Kind</th><th>Name</th><th>Value</th><th>Where</th><th>Location</th></tr>{secret_rows}</table>

<h2>Authentication</h2>
<h3>Schemes by host</h3>
<table><tr><th>Host</th><th>Schemes</th></tr>{scheme_rows}</table>
<h3>Reconstructed sessions</h3>
<table><tr><th>Credential</th><th>Hosts</th><th>Requests</th></tr>{session_rows}</table>

<h2>Reflected parameters <span class="muted">(active-test candidates)</span></h2>
{refl_html}

<h2>Site map</h2>
{sitemap_html}
</div></body></html>"""
