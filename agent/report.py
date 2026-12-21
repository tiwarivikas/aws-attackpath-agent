"""Assemble one self-contained HTML report (inline CSS, no scripts, printable)."""
import html
from collections import defaultdict

from agent import cost, diagram, history, score

OUTLINE = {
    1: "Header", 2: "Executive summary", 12: "Changes since the last scan", 3: "Critical attack paths", 4: "Key findings",
    5: "Broad permissions", 6: "Internet-facing endpoints", 7: "Data stores and external access",
    8: "Detection and logging coverage", 9: "Full baseline results", 10: "Remediation plan",
    11: "Method and limits", 13: "How to read this report", 14: "Run statistics",
}

LABEL = {12: "2b", 13: "12", 14: "13"}  # display numbers; the agent writes sections by their key

READ_ME = """
<p>This report was made by a read-only scan. It looked at settings and permissions only. Nothing in the account was changed.</p>
<table>
<tr><th>Part</th><th>What it tells you</th></tr>
<tr><td>Security Readiness Score</td><td>0-100: how ready the account is for a future attack. 40 points for the incident readiness
checklist, 35 for attack paths, 15 for findings, 10 for no active threats. Same formula on every scan, so it can be compared over time.
Grades: A 85+, B 70+, C 55+, D 40+, F below 40.</td></tr>
<tr><td>Changes since the last scan</td><td>What was fixed, what is new, and whether the score went up or down, compared with the previous scan.</td></tr>
<tr><td>Attack path map</td><td>Each line is one way in from the internet: entry point → the server or function an attacker lands on →
the role it can use → what that role reaches → how data could leave. Red is critical, orange high, yellow medium, grey safe.
Boxes on many lines are choke points: one fix cuts every line through them.</td></tr>
<tr><td>Severity</td><td><b>Critical</b>: reachable from the internet and leads to admin, other workloads or sensitive data, or a secret is exposed.
<b>High</b>: one missing control away from critical. <b>Medium</b>: makes an attack easier or harder to investigate. <b>Low</b>: hygiene.</td></tr>
<tr><td>Safe fix</td><td>The first step that can be undone, such as turning off a key instead of deleting it.</td></tr>
<tr><td>Sources</td><td>Prowler (open-source checks), GuardDuty (threats), Security Hub (controls), Inspector (software flaws),
IAM Access Analyzer (outside access), CloudTrail (who did what), and IAM policy simulation.</td></tr>
<tr><td>Run statistics</td><td>Time taken, Bedrock tokens and approximate cost of this scan, at the end of the report.</td></tr>
<tr><td>Trends dashboard</td><td><code>dashboard.html</code> in the account's report folder shows every scan over time.</td></tr>
</table>
<p>Findings were checked with direct API calls before they were reported. See section 11 for what was not covered.</p>
"""

CSS = """
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#1b1f24;margin:0;background:#f6f7f9}
main{max-width:1180px;margin:0 auto;padding:24px 32px;background:#fff}
.layout{display:flex;align-items:flex-start;max-width:1460px;margin:0 auto}
.layout main{flex:1;min-width:0;margin:0}
nav.toc{position:sticky;top:0;align-self:flex-start;width:250px;flex:0 0 250px;height:100vh;overflow-y:auto;
 box-sizing:border-box;padding:20px 14px 20px 18px;background:#232f3e;color:#d5dbe3;font-size:13px}
nav.toc .t{color:#fff;font-weight:700;font-size:14px;margin-bottom:2px}
nav.toc .sub{color:#9aa5b1;font-size:11px;margin-bottom:12px}
nav.toc a{display:flex;gap:8px;align-items:baseline;color:#d5dbe3;text-decoration:none;padding:5px 8px;border-radius:5px}
nav.toc a:hover,nav.toc a:focus{background:#37475a;color:#fff;outline:none}
nav.toc a .n{color:#9aa5b1;min-width:22px;font-variant-numeric:tabular-nums}
nav.toc a .c{margin-left:auto;font-size:11px;font-weight:700;border-radius:9px;padding:0 6px;color:#fff}
nav.toc .group{color:#9aa5b1;font-size:10px;text-transform:uppercase;letter-spacing:.08em;margin:12px 8px 4px}
nav.toc .top{margin-top:14px;border-top:1px solid #37475a;padding-top:10px}
h2{scroll-margin-top:12px}
@media (max-width:900px){.layout{display:block}nav.toc{position:static;width:auto;max-height:none}}
h1{font-size:24px;margin:0 0 4px} h2{font-size:19px;border-bottom:2px solid #232f3e;padding-bottom:4px;margin-top:36px}
h3{font-size:16px;margin-top:22px}
.conf{background:#b00020;color:#fff;font-weight:700;padding:4px 10px;display:inline-block;border-radius:3px;letter-spacing:.08em}
.meta{width:auto}.meta td{padding:2px 14px 2px 0;border:0}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}
th,td{border:1px solid #d5d9de;padding:5px 7px;text-align:left;vertical-align:top}
th{background:#eef1f4}
code{background:#f1f3f5;padding:1px 4px;border-radius:3px;font-size:12px;word-break:break-all}
pre{background:#f1f3f5;padding:8px;overflow:auto;font-size:12px}
.sev{font-weight:700;padding:1px 6px;border-radius:3px;color:#fff}
.critical{background:#7d0016}.high{background:#c4370c}.medium{background:#b88200}.low{background:#4a6a8a}
.informational,.info{background:#888}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid #d5d9de;border-radius:6px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:24px}
details{margin:4px 0}summary{cursor:pointer}
@media print{body{background:#fff}main{padding:0}details{display:block}nav.toc{display:none}.layout{display:block}}
"""


def _baseline(findings: list[dict]) -> str:
    fails = [f for f in findings if f["status"] == "FAIL"]
    if not fails:
        return "<p>No Prowler results were collected. See section 11.</p>"
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    groups = defaultdict(list)
    for f in fails:
        groups[(f["severity"], f["check_id"], f["title"])].append(f)
    out = [f"<p>{len(fails)} failed checks across {len(groups)} Prowler checks. "
           "Scanner results; Critical and High items in section 4 were confirmed with direct API calls.</p>"]
    for (sev, cid, title), rows in sorted(groups.items(), key=lambda kv: (order.get(kv[0][0], 9), -len(kv[1]))):
        items = "".join(
            f"<tr><td>{html.escape(r['region'] or '')}</td><td><code>{html.escape(r['resource'] or '')}</code></td>"
            f"<td>{html.escape(r['detail'])}</td></tr>" for r in rows[:300])
        more = f"<p>...and {len(rows) - 300} more</p>" if len(rows) > 300 else ""
        out.append(
            f"<details><summary><span class='sev {html.escape(sev)}'>{html.escape(sev)}</span> "
            f"<code>{html.escape(cid or '')}</code> {html.escape(title or '')} ({len(rows)})</summary>"
            f"<table><tr><th>Region</th><th>Resource</th><th>Detail</th></tr>{items}</table>{more}</details>")
    return "".join(out)


def _services(native: list[dict], coverage: list[dict]) -> str:
    e = html.escape
    srcs = ["guardduty", "securityhub", "inspector", "accessanalyzer"]
    sevs = ["critical", "high", "medium", "low", "informational"]
    counts = defaultdict(int)
    for f in native:
        counts[(f["source"], f["severity"])] += 1
    head = "".join(f"<th>{s}</th>" for s in sevs)
    rows = "".join(f"<tr><td>{src}</td>" + "".join(f"<td>{counts[(src, s)] or ''}</td>" for s in sevs)
                   + f"<td>{sum(counts[(src, s)] for s in sevs)}</td></tr>" for src in srcs)
    out = [f"<h3>AWS security services: active findings</h3><table><tr><th>Source</th>{head}<th>Total</th></tr>{rows}</table>"]
    regions = sorted({c["region"] for c in coverage})
    if regions:
        cell = {(c["source"], c["region"]): c for c in coverage}
        hdr = "".join(f"<th>{e(r)}</th>" for r in regions)
        body = ""
        for src in srcs:
            tds = ""
            for r in regions:
                c = cell.get((src, r))
                if not c:
                    tds += "<td></td>"
                elif c["status"] == "ok":
                    tds += f"<td>{c['findings']}</td>"
                else:
                    tds += f"<td title='{e(c['status'])}'>off / error</td>"
            body += f"<tr><td>{src}</td>{tds}</tr>"
        out.append(f"<details><summary>Collection by Region</summary><table><tr><th>Source</th>{hdr}</tr>{body}</table></details>")
    by_type = defaultdict(list)
    for f in native:
        by_type[(f["severity"], f["source"], f.get("type") or "", f.get("title") or "")].append(f)
    order = {s: i for i, s in enumerate(sevs)}
    for (sev, src, typ, title), items in sorted(by_type.items(), key=lambda kv: (order.get(kv[0][0], 9), -len(kv[1])))[:400]:
        lis = "".join(f"<tr><td>{e(i.get('region') or '')}</td><td><code>{e(str(i.get('resource') or ''))}</code></td>"
                      f"<td>{e(str(i.get('last_seen') or ''))}</td><td>{e(i.get('detail') or '')}</td></tr>" for i in items[:200])
        out.append(f"<details><summary><span class='sev {e(sev)}'>{e(sev)}</span> {e(src)} <code>{e(typ)}</code> "
                   f"{e(title[:140])} ({len(items)})</summary><table><tr><th>Region</th><th>Resource</th>"
                   f"<th>Last seen</th><th>Detail</th></tr>{lis}</table></details>")
    return "".join(out)


def _prowler_status(results: list[dict]) -> str:
    bad = [r for r in results if r["status"] != "ok"]
    ok = len(results) - len(bad)
    rows = "".join(f"<tr><td>{html.escape(r['service'])}</td><td>{r['status']}</td></tr>" for r in bad)
    table = f"<table><tr><th>Prowler service</th><th>Status</th></tr>{rows}</table>" if bad else ""
    return f"<h3>Scanner run</h3><p>Prowler: {ok} of {len(results)} services finished.</p>{table}"


GROUPS = [("Start here", [2, 12, 3]), ("Details", [4, 5, 6, 7, 8]), ("Fix it", [10]),
          ("Reference", [9, 11, 13, 14])]


def _toc(sections: dict, summary: dict, paths: list, changes: dict | None, facts: dict) -> str:
    """Sidebar with every section. Plain links (no scripts), so it works offline and with the CSP."""
    e = html.escape
    s = summary or {}
    badge = {
        3: (sum(1 for p in paths if p.get("severity") == "critical"), "#7d0016"),
        4: ((s.get("critical") or 0) + (s.get("high") or 0), "#c4370c"),
    }
    if changes and not changes.get("first_scan"):
        d = changes["score"]["delta"]
        badge[12] = (f"{'+' if d > 0 else ''}{d}", "#2e7d32" if d > 0 else "#b00020" if d < 0 else "#5f6b7a")
    out = [f"<nav class='toc' aria-label='Report sections'><div class='t'>Attack path assessment</div>"
           f"<div class='sub'>{e(facts.get('account_id', ''))} · {e(facts.get('date', ''))}</div>"
           "<a href='#top'><span class='n'>↑</span>Score and summary</a>"]
    for group, nums in GROUPS:
        out.append(f"<div class='group'>{e(group)}</div>")
        for n in nums:
            sec = sections.get(n)
            title = sec["title"] if sec else OUTLINE[n]
            b = badge.get(n)
            chip = f"<span class='c' style='background:{b[1]}'>{e(str(b[0]))}</span>" if b and b[0] not in (0, "0") else ""
            out.append(f"<a href='#s{n}'><span class='n'>{e(str(LABEL.get(n, n)))}</span><span>{e(title)}</span>{chip}</a>")
    out.append("<div class='top'><a href='#top'><span class='n'>↑</span>Back to top</a></div></nav>")
    return "".join(out)


def _change_badge(ch: dict | None) -> str:
    if not ch or ch.get("first_scan"):
        return "<p style='color:#5f6b7a'>First scan of this account. Later scans will show the trend.</p>"
    v, s = ch["verdict"], ch["score"]
    f = ch.get("findings") or {}
    return (f"<p style='font-size:15px'><b style='color:{v['color']}'>{html.escape(v['word'])}</b> since the scan of "
            f"{html.escape(str(ch['previous_date']))}: score {s['before']} → {s['after']} "
            f"({'+' if s['delta'] >= 0 else ''}{s['delta']}), {len(f.get('fixed', []))} findings fixed, "
            f"{len(f.get('new', []))} new. <a href='#s12'>See what changed</a>.</p>")


def build(facts: dict, sections: dict, summary: dict, findings: list[dict],
          prowler_results: list[dict], native: list[dict], coverage: list[dict], prompt_meta: dict, status: str, paths: list[dict] | None = None,
          changes: dict | None = None, stats: dict | None = None) -> str:
    e = html.escape
    s = summary or {}
    cards = "".join(f"<div class='card'><span class='sev {k}'>{k}</span><b>{s.get(k, '–')}</b></div>"
                    for k in ("critical", "high", "medium", "low"))
    prompt_line = e(prompt_meta.get("source", ""))
    if prompt_meta.get("url"):
        prompt_line += f" <a href='{e(prompt_meta['url'])}'>{e(prompt_meta.get('sha', '')[:12])}</a>"
    else:
        prompt_line += f" {e(prompt_meta.get('sha', '')[:12])}"
    head = f"""
<p><span class="conf">CONFIDENTIAL</span> &nbsp; read-only scan</p>
<h1>AWS attack path assessment: {e(facts.get('account_id', ''))} {('(' + e(facts['alias']) + ')') if facts.get('alias') else ''}</h1>
{score.render(score.compute(summary, paths or []))}
{_change_badge(changes)}
<table class="meta">
<tr><td>Date</td><td>{e(facts.get('date', ''))}</td></tr>
<tr><td>Identity used</td><td><code>{e(facts.get('identity_arn', ''))}</code></td></tr>
<tr><td>Regions scanned</td><td>{e(', '.join(facts.get('regions', [])))}</td></tr>
<tr><td>Model</td><td>{e(facts.get('model', ''))} (thinking: {e(facts.get('thinking', '-'))})</td></tr>
<tr><td>Prompt version</td><td>{prompt_line}</td></tr>
<tr><td>Run status</td><td>{e(status)}</td></tr>
</table>
<div class="cards">{cards}<div class='card'>Critical paths<b>{s.get('critical_paths', '–')}</b></div>
<div class='card'>Incident readiness<b>{(str(s['readiness_score']) + '/15') if isinstance(s.get('readiness_score'), int) and s['readiness_score'] >= 0 else '–'}</b></div></div>
<p><b>{e(s.get('headline', ''))}</b></p>
{"<p class='sev critical'>Signs of an existing compromise were found. See section 2.</p>" if s.get('compromise_signs') else ""}
"""
    body = [head]
    for n, title in OUTLINE.items():
        if n == 1:
            continue
        if n == 9:
            body.append(f"<h2 id='s9'>{LABEL.get(9, 9)}. {title}</h2>{_services(native, coverage)}<h3>Prowler</h3>{_baseline(findings)}")
            continue
        sec = sections.get(n)
        inner = sec["html"] if sec else "<p><i>Not completed in this run.</i></p>"
        if n == 11:
            inner += _prowler_status(prowler_results)
        if n == 3:
            inner = diagram.render(paths or []) + inner
        if n == 12:
            inner = history.render_changes(changes or {"first_scan": True}) + (inner if sec else "")
        if n == 13:
            inner = READ_ME
        if n == 14:
            inner = cost.render(stats or {})
        body.append(f"<h2 id='s{n}'>{LABEL.get(n, n)}. {e(sec['title'] if sec else title)}</h2>{inner}")
    nav = _toc(sections, summary, paths or [], changes, facts)
    csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
    return (f"<!doctype html><html><head><meta charset='utf-8'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{csp}\"><title>CONFIDENTIAL – AWS attack path "
            f"assessment {e(facts.get('account_id', ''))}</title><style>{CSS}</style></head>"
            f"<body><div class='layout'>{nav}<main id='top'>{''.join(body)}</main></div></body></html>")
