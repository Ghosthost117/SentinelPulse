"""Render a self-contained HTML assessment; escape every inventory string."""
from html import escape
from . import __version__


def render(report):
    def h(v):
        return escape(str(v), quote=True)
    def score(v):
        return 'N/A' if v is None else f'{v:.1f}'
    cards = []
    for d in report['dimensions']:
        value = d['score'] if d['score'] is not None else 0
        rows = ''.join(f"<tr><td>{h(c['name'])}</td><td>{'Pass' if c['passed'] else 'Gap'}</td><td>{h(c['evidence'])}</td></tr>" for c in d['checks'])
        cards.append(f"<article><h3>{h(d['name'])}</h3><strong>{score(d['score'])}</strong><div class='track'><div style='width:{value:.1f}%'></div></div><p>{d['passed']} / {d['total']} checks passed</p><details><summary>View evidence</summary><table><tbody>{rows}</tbody></table></details></article>")
    findings = ''.join(f"<tr><td><span class='{h(f['priority'])}'>{h(f['priority'].upper())}</span></td><td>{h(f['area'])}<br><b>{h(f['subject'])}</b></td><td>{h(f['evidence'])}</td><td>{h(f['action'])}</td><td>{h(f['horizon'])}</td></tr>" for f in report['findings'])
    counts = ''.join(f"<div><strong>{report['priority_counts'].get(k,0)}</strong><span>{k.title()} priority findings</span></div>" for k in ('high','medium','low'))
    comparison = ''
    if 'comparison' in report:
        c = report['comparison']
        def delta(v):
            return 'N/A' if v is None else f'{v:+.1f}'
        dims = ''.join(f"<tr><td>{h(d['name'])}</td><td>{score(d['before'])}</td><td>{score(d['after'])}</td><td>{delta(d['delta'])}</td><td>{d['before_total']} → {d['after_total']}</td></tr>" for d in c['dimensions'])
        changes = ''.join(f"<tr><td>{h(x['dimension'])}</td><td>{h(x['check'])}</td><td>{h(x['status'])}</td><td>{h(x['before']['evidence']) if x['before'] else '—'}</td><td>{h(x['after']['evidence']) if x['after'] else '—'}</td></tr>" for x in c['check_changes'])
        notes = ''.join(f"<li>{h(n)}</li>" for n in c['notes'])
        comparison = f"<h2>Snapshot comparison</h2><article><p>{h(c['baseline_as_of'])} → {h(c['current_as_of'])}</p><strong>{delta(c['overall_delta'])} points</strong><p>Overall: {score(c['overall_before'])} → {score(c['overall_after'])}</p><ul>{notes}</ul></article><div class='tablewrap'><table><thead><tr><th>Dimension</th><th>Before</th><th>After</th><th>Δ points</th><th>Check count</th></tr></thead><tbody>{dims}</tbody></table></div><h3 style='margin-top:20px'>Changed checks</h3><div class='tablewrap'><table><thead><tr><th>Dimension</th><th>Check</th><th>Change</th><th>Before evidence</th><th>After evidence</th></tr></thead><tbody>{changes or '<tr><td colspan=5>No check transitions.</td></tr>'}</tbody></table></div>"
    provenance = ''
    if 'provenance' in report:
        p = report['provenance']
        provenance = f"<h2>Assessment provenance</h2><article><p>Methodology {h(p['methodology_version'])} · Schema {h(p['schema_version'])}</p><p>Inventory SHA-256: <code>{h(p['inventory_sha256'])}</code></p><p>Scope SHA-256: <code>{h(p['scope_sha256'])}</code></p><small>Canonical JSON fingerprints support reproducibility, not source authentication.</small></article>"
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SentinelPulse assessment</title><style>
    :root{{color-scheme:light;--ink:#16283b;--muted:#526578;--teal:#087f75;--line:#dce5ed;}}*{{box-sizing:border-box}}body{{margin:0;background:#f1f5f8;color:var(--ink);font:15px/1.55 system-ui,sans-serif}}main{{max-width:1200px;margin:auto;padding:32px}}header{{background:#10283b;color:white;padding:34px;border-radius:16px}}header p{{color:#c0d3df}}.eyebrow{{font-size:12px;letter-spacing:2px;text-transform:uppercase;color:#75d4c4}}h1{{font-size:38px;margin:8px 0}}h2{{margin-top:32px}}h3{{font-size:16px;margin:0 0 8px}}.metrics,.grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:16px 0}}.metrics>div,article{{background:white;border:1px solid var(--line);border-radius:12px;padding:20px}}strong{{font-size:32px;display:block;line-height:1.2}}header strong{{font-size:54px;color:#75d4c4}}.metrics span,article p,small{{color:var(--muted)}}.track{{height:8px;background:#e0e9ef;border-radius:6px;margin:12px 0;overflow:hidden}}.track div{{height:100%;background:var(--teal)}}.tablewrap{{overflow:auto;background:white;border:1px solid var(--line);border-radius:12px}}table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{padding:12px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}}th{{background:#e8f0f4}}summary{{cursor:pointer;color:var(--teal);font-weight:600}}.high{{color:#a32632;font-weight:bold}}.medium{{color:#875b00;font-weight:bold}}.low{{color:#526578;font-weight:bold}}code{{overflow-wrap:anywhere}}footer{{margin-top:30px;color:var(--muted)}}@media(max-width:780px){{main{{padding:14px}}.metrics,.grid{{grid-template-columns:1fr}}h1{{font-size:30px}}}}@media print{{body{{background:white}}main{{padding:0}}article{{break-inside:avoid}}}}</style></head><body><main>
    <header><div class="eyebrow">SentinelPulse / Detection health assessment</div><h1>{h(report['workspace'])}</h1><p>Snapshot: {h(report['as_of'])} · Source: {h(report['source_type'])} · v{__version__}</p><strong>{score(report['overall'])} / 100</strong><p>Equal-weighted scoped control score, not a probability of protection.</p></header>
    <div class="metrics">{counts}</div><p>{report['inventory']['active_rules']} enabled rules of {report['inventory']['rules']} inventoried · {report['inventory']['sources']} telemetry sources · {report['inventory']['automations']} automation scenarios inventoried</p>
    <h2>Six assessment dimensions</h2><div class="grid">{''.join(cards)}</div>{comparison}<h2>Prioritized remediation roadmap</h2><div class="tablewrap"><table><thead><tr><th>Priority</th><th>Area / subject</th><th>Evidence</th><th>Recommended action</th><th>Horizon</th></tr></thead><tbody>{findings}</tbody></table></div>
    {provenance}<footer>Offline inventory assessment. Missing evidence is scored as a gap; empty dimensions are N/A and suppress the overall score. Findings are control observations, not confirmed incidents. ATT&amp;CK mappings and test attestations are not independently verified. No live Sentinel access or changes.</footer></main></body></html>'''
